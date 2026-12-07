#!/usr/bin/env python3
"""Judge a perf-gate archive against the repository's contract.

    check-perf-gate.py ARCHIVE.json [--contract PATH] [--exceptions PATH]
                       [--known-limitations PATH]

The archive (written by run-perf-gate.py) holds, per row id, the per-round
samples of each engine. The thresholds, modes, anchors and exceptions come
from the repository, never from the archive. For each row:

- the reference is the better median of the anchor (v0.9.0) and prev
  (v0.11.0); a row absent at the anchor is judged against prev alone;
- A/A is |median(copy) / median(cand) - 1|; the row may be worse than its
  reference by at most max(floor, 2 x A/A); an A/A above the class cap marks
  the row noisy (re-run it);
- a class in mode "gate" fails the run on a failing row unless the exceptions
  file names the row; a class in mode "record" prints what it would say;
- an optional factor N requires cand <= prev / N (better-is-lower rows), an
  optional ceiling an absolute bound on cand's median;
- a row the contract names but the archive lacks fails; so does a round count
  under the contract's minimum, unless the archive's scope is "diagnostic";
- rows run against the Xray-core client where cand is worse than it must be
  named in the known-limitations text when one is given (disclosure).

Exit status: 0 nothing failed, 1 something failed or the inputs are invalid.
"""
import argparse
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "scripts" / "perf-gate-contract.json"
EXCEPTIONS = ROOT / "scripts" / "perf-gate-exceptions.json"
MODES = {"gate", "record"}
DEFAULT_ENGINES = ("cand", "copy", "anchor", "prev")


class GateError(ValueError):
    """The contract, the exceptions or the archive cannot be judged."""


def load_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise GateError(f"{path}: {error}") from error


def check_classes(contract):
    """Refuse a gate class without numbers: nothing gates on an invented one."""
    for name, spec in contract["classes"].items():
        if spec.get("mode") not in MODES:
            raise GateError(f"class {name}: mode must be gate or record")
        if spec["mode"] == "gate" and (spec.get("floorPercent") is None or spec.get("capPercent") is None):
            raise GateError(f"class {name} is in mode gate but has no floorPercent/capPercent")


def expand(contract):
    """The contract's families as an ordered list of rows (dicts) keyed by id."""
    sets = contract["protocols"]
    absent = set(sets.get("absentAtAnchor", []))
    rows = {}
    for family in contract["families"]:
        for klass, members in family["classes"].items():
            if klass not in contract["classes"]:
                raise GateError(f"family {family['id']}: unknown class {klass}")
            protocols = []
            for member in members:
                protocols += sets[member] if isinstance(member, str) else member
            for protocol in protocols:
                memory = family.get("memoryClass", "standard")
                suffix = "" if memory == "standard" else f"-{memory}"
                row_id = f"{protocol}-{family['id']}{suffix}"
                if row_id in rows:
                    raise GateError(f"duplicate row {row_id}")
                engines = list(family.get("engines", DEFAULT_ENGINES))
                anchor = "anchor"
                if protocol in absent or "anchor" not in engines:
                    anchor = "prev"
                    engines = [e for e in engines if e != "anchor"]
                if family.get("xray"):
                    engines.append("xray")
                row = {"id": row_id, "protocol": protocol, "family": family["family"],
                       "group": family["id"], "class": klass, "metric": family["metric"],
                       "unit": family["unit"], "better": family["better"], "memoryClass": memory,
                       "engines": engines, "anchor": anchor, "factor": None, "ceiling": None,
                       "scenario": {k: family[k] for k in ("traffic", "scenario", "flows") if k in family}}
                row.update(contract.get("rowOverrides", {}).get(row_id, {}))
                rows[row_id] = row
    return rows


def load_exceptions(path, rows):
    if path is None or not Path(path).exists():
        return {}
    data = load_json(path)
    found = {}
    for index, entry in enumerate(data.get("exceptions", [])):
        missing = {"row", "reason", "reference", "decidedBy"} - set(entry)
        if missing:
            raise GateError(f"exception {index}: missing {sorted(missing)}")
        if entry["row"] not in rows:
            raise GateError(f"exception {index}: unknown row {entry['row']}")
        found[entry["row"]] = entry
    return found


def worse_percent(better, value, reference):
    """How much worse value is than reference, in percent (negative: better)."""
    if better == "lower":
        return (value / reference - 1) * 100
    return (1 - value / reference) * 100


def paired_ratio(cand, xray):
    if len(cand) == len(xray):
        return statistics.median(c / x for c, x in zip(cand, xray))
    return statistics.median(cand) / statistics.median(xray)


def fmt(value):
    return f"{value:,.1f}"


def judge(row, samples, klass, scope, min_rounds, exception):
    """One row's verdict: a dict with status and the one-line message."""
    out = {"id": row["id"], "class": row["class"], "mode": klass["mode"]}
    need = [e for e in row["engines"] if e != "xray"]
    lacking = [e for e in row["engines"] if not samples.get(e)]
    if not samples.get("cand") or (scope == "release" and lacking):
        out.update(status="MISSING", message=f"MISSING {row['id']}: no samples for {', '.join(lacking or ['cand'])}")
        return out
    if scope == "release":
        short = [e for e in need if len(samples[e]) < min_rounds]
        if short:
            out.update(status="MISSING",
                       message=f"MISSING {row['id']}: fewer than {min_rounds} rounds for {', '.join(short)}")
            return out
    medians = {e: statistics.median(v) for e, v in samples.items() if v}
    cand = medians["cand"]
    out["medians"] = medians
    candidates = [e for e in ("anchor", "prev") if e in medians and (e == "prev" or row["anchor"] == "anchor")]
    problems, notes = [], []
    if candidates:
        pick = min if row["better"] == "lower" else max
        ref_engine = pick(candidates, key=lambda e: medians[e])
        ref = medians[ref_engine]
        worse = worse_percent(row["better"], cand, ref)
        ratio = cand / ref * 100
        aa = abs(medians["copy"] / cand - 1) * 100 if "copy" in medians else None
        out.update(reference=ref_engine, ratio=ratio, worse=worse, aa=aa)
        floor, cap = klass.get("floorPercent"), klass.get("capPercent")
        aa_text = "n/a" if aa is None else f"{aa:.1f} %"
        detail = (f"{row['id']} {fmt(cand)} {row['unit']} = {ratio:.1f} % of {ref_engine} {fmt(ref)}")
        if floor is not None and aa is not None:
            limit = max(floor, 2 * aa)
            out["limit"] = limit
            bound = 100 + limit if row["better"] == "lower" else 100 - limit
            detail += f" (limit {bound:.1f} %, A/A {aa_text})"
            if cap is not None and aa > cap:
                problems.append(("NOISY", f"NOISY {detail}: A/A above the {cap} % cap, re-run"))
            elif worse > limit:
                problems.append(("FAIL", f"FAIL {detail}"))
        else:
            detail += f" (no threshold yet, A/A {aa_text})"
        notes.append(detail)
    factor = row.get("factor")
    if factor and "prev" in medians:
        bound = medians["prev"] / factor if row["better"] == "lower" else medians["prev"] * factor
        ok = cand <= bound if row["better"] == "lower" else cand >= bound
        if not ok:
            problems.append(("FAIL", f"FAIL {row['id']} {fmt(cand)} {row['unit']} misses the 1/{factor} "
                                     f"target of prev {fmt(medians['prev'])} (bound {fmt(bound)})"))
    ceiling = row.get("ceiling")
    if ceiling is not None and cand > ceiling:
        problems.append(("FAIL", f"FAIL {row['id']} {fmt(cand)} {row['unit']} above the ceiling {fmt(ceiling)}"))
    if "xray" in medians and row["metric"] != "latency_p95_us":
        ratio = paired_ratio(samples["cand"], samples["xray"])
        behind = ratio > 1 if row["better"] == "lower" else ratio < 1
        out["xray_ratio"] = ratio * 100
        out["disclose"] = bool(behind) and row["metric"] in ("instructions_per_gib", "throughput_mib_s")
    if problems:
        status, message = problems[0]
        if klass["mode"] == "record":
            out.update(status="RECORD", message="would " + message)
        elif exception:
            out.update(status="EXCEPTED", message=f"{message} [exception: {exception['reference']}, "
                                                  f"{exception['decidedBy']}]")
        else:
            out.update(status=status, message=message)
    else:
        out.update(status="PASS" if klass["mode"] == "gate" else "RECORD",
                   message=notes[0] if notes else f"{row['id']} {fmt(cand)} {row['unit']}")
    return out


def evaluate(archive, contract, exceptions_path=EXCEPTIONS, known_limitations=None):
    """All verdicts and whether the run fails. Raises GateError on bad input."""
    check_classes(contract)
    rows = expand(contract)
    exceptions = load_exceptions(exceptions_path, rows)
    scope = archive.get("scope")
    if scope not in ("release", "diagnostic"):
        raise GateError("archive scope must be release or diagnostic")
    measured = archive.get("rows")
    if not isinstance(measured, dict):
        raise GateError("archive rows must be an object")
    unknown = sorted(set(measured) - set(rows))
    if unknown:
        raise GateError(f"archive rows not in the contract: {unknown[:5]}")
    verdicts = []
    for row_id, row in rows.items():
        samples = measured.get(row_id)
        if samples is None:
            if scope == "diagnostic":
                continue
            verdicts.append({"id": row_id, "class": row["class"], "status": "MISSING",
                             "message": f"MISSING {row_id}: not in the archive"})
            continue
        for engine, values in samples.items():
            if engine not in contract["engines"] or not isinstance(values, list) or \
                    not all(isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 for v in values):
                raise GateError(f"{row_id}.{engine}: samples must be positive numbers of a known engine")
        klass = contract["classes"][row["class"]]
        verdicts.append(judge(row, samples, klass, scope, contract["minRounds"][row["family"]],
                              exceptions.get(row_id)))
    failed = [v for v in verdicts if v["status"] in ("FAIL", "NOISY", "MISSING")]
    disclose = sorted(v["id"] for v in verdicts if v.get("disclose"))
    undisclosed = []
    if known_limitations is not None:
        text = Path(known_limitations).read_text()
        undisclosed = [row_id for row_id in disclose if row_id not in text]
    return {"verdicts": verdicts, "failed": failed, "disclose": disclose, "undisclosed": undisclosed,
            "ok": not failed and not undisclosed, "scope": scope}


def report(result, out=sys.stdout):
    counts = {}
    for verdict in result["verdicts"]:
        counts[verdict["status"]] = counts.get(verdict["status"], 0) + 1
    for verdict in result["verdicts"]:
        if verdict["status"] in ("FAIL", "NOISY", "MISSING", "EXCEPTED"):
            print(verdict["message"], file=out)
    for verdict in result["verdicts"]:
        if verdict["status"] in ("PASS", "RECORD"):
            print("  " + verdict["message"], file=out)
    for row_id in result["disclose"]:
        print(f"DISCLOSE {row_id}: behind the Xray-core client", file=out)
    for row_id in result["undisclosed"]:
        print(f"FAIL {row_id}: behind the Xray-core client and not named in known-limitations", file=out)
    print(f"{result['scope']}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), file=out)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("archive", type=Path)
    p.add_argument("--contract", type=Path, default=CONTRACT)
    p.add_argument("--exceptions", type=Path, default=EXCEPTIONS)
    p.add_argument("--known-limitations", type=Path)
    a = p.parse_args(argv)
    try:
        result = evaluate(load_json(a.archive), load_json(a.contract), a.exceptions, a.known_limitations)
    except (GateError, KeyError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    report(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
