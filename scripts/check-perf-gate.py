#!/usr/bin/env python3
"""Judge a perf-gate archive against the repository's contract.

    check-perf-gate.py ARCHIVE.json [--contract PATH] [--exceptions PATH]
                       [--known-limitations PATH] [--require-release]

The archive (written by run-perf-gate.py) holds, per row id, the per-round
samples of each engine. The thresholds, modes, anchors and exceptions come
from the repository, never from the archive. For each row:

- the reference is the better median of the anchor (v0.9.0) and prev
  (the release before); a row absent at the anchor, by its protocol or by a row
  override, is judged against prev alone;
- A/A is |median(copy) / median(cand) - 1|; the row may be worse than its
  reference by at most its limit, max(floor, 2 x A/A); an A/A above the
  class cap marks the row noisy (re-run it) unless cand is better than its
  reference by more than 2 x A/A;
- a class in mode "gate" fails the run on a failing row; a row it cannot
  judge (no A/A control, no reference) is MISSING, never a pass; a class in
  mode "record" prints what it would say;
- a set factor N (cand <= prev / N where lower is better, cand >= N x prev
  where higher is better) and a set ceiling (an absolute bound on cand's
  median in the row's own unit, lower-is-better rows only) bind in every mode;
- an exception (scripts/perf-gate-exceptions.json) excuses one FAIL of one
  row for one release, and only within its bound: the worst percent of the
  reference (maxPercentOfReference) or the worst value (worstValue) it
  accepts. NOISY and MISSING are never excused. An exception whose row does
  not fail is stale, which fails a release run (--require-release);
- a row the contract names but the archive lacks fails; so does a round count
  under the contract's minimum for any engine, unless the archive's scope is
  "diagnostic" (release evidence requires scope "release");
- a row of a gate class run against the Xray-core client is behind it when
  worse by more than the row's limit; such rows must be named in the
  known-limitations text when one is given (a substring match); outside mode
  gate they are only printed.

Exit status: 0 nothing failed, 1 something failed or the inputs are invalid.
"""
import argparse
import json
import math
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "scripts" / "perf-gate-contract.json"
EXCEPTIONS = ROOT / "scripts" / "perf-gate-exceptions.json"
MODES = {"gate", "record"}
BETTER = {"lower", "higher"}
ENGINES = ("cand", "copy", "anchor", "prev", "xray")
DEFAULT_ENGINES = ("cand", "copy", "anchor", "prev")
OVERRIDE_KEYS = {"factor", "ceiling", "class", "anchor"}
EXCEPTION_KEYS = {"row", "release", "reason", "reference", "decidedBy"}
EXCEPTION_BOUNDS = ("maxPercentOfReference", "worstValue")
# A sanity bound on samples: no metric comes near it (instructions per round
# trip are about 3e5), and 1e300 must not pass as a number.
MAX_SAMPLE = 1e12
MIN_SAMPLE = 1e-6


class GateError(ValueError):
    """The contract, the exceptions or the archive cannot be judged."""


def load_json(path):
    try:
        return json.loads(Path(path).read_text(), parse_constant=reject_constant)
    except (OSError, ValueError) as error:
        raise GateError(f"{path}: {error}") from error


def reject_constant(name):
    raise ValueError(f"{name} is not a number")


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def positive(value, label):
    if not is_number(value) or value <= 0:
        raise GateError(f"{label} must be a positive finite number")
    return value


def text(value, label):
    if not isinstance(value, str) or not value.strip():
        raise GateError(f"{label} must be a non-empty string")
    return value


def mapping(value, label):
    if not isinstance(value, dict):
        raise GateError(f"{label} must be an object")
    return value


def check_classes(contract):
    """Refuse a gate class without numbers: nothing gates on an invented one."""
    for name, spec in mapping(contract.get("classes"), "contract.classes").items():
        mapping(spec, f"class {name}")
        if spec.get("mode") not in MODES:
            raise GateError(f"class {name}: mode must be gate or record")
        for key in ("floorPercent", "capPercent"):
            if spec.get(key) is not None:
                positive(spec[key], f"class {name}.{key}")
        if spec["mode"] == "gate" and (spec.get("floorPercent") is None or spec.get("capPercent") is None):
            raise GateError(f"class {name} is in mode gate but has no floorPercent/capPercent")


def validate_contract(contract):
    mapping(contract, "contract")
    check_classes(contract)
    text(contract.get("release"), "contract.release")
    rounds = mapping(contract.get("minRounds"), "contract.minRounds")
    for family, count in rounds.items():
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise GateError(f"contract.minRounds.{family} must be a positive integer")
    sets = mapping(contract.get("protocols"), "contract.protocols")
    for name, members in sets.items():
        if not isinstance(members, list) or not all(isinstance(m, str) and m for m in members):
            raise GateError(f"contract.protocols.{name} must be a list of names")
    families = contract.get("families")
    if not isinstance(families, list):
        raise GateError("contract.families must be a list")
    for family in families:
        mapping(family, "contract family")
        label = f"family {family.get('id')!r}"
        for key in ("id", "metric", "unit"):
            text(family.get(key), f"{label}.{key}")
        if family.get("family") not in rounds:
            raise GateError(f"{label}.family must be one of {sorted(rounds)}")
        if family.get("better") not in BETTER:
            raise GateError(f"{label}.better must be 'lower' or 'higher'")
        engines = family.get("engines", list(DEFAULT_ENGINES))
        if not isinstance(engines, list) or "cand" not in engines or not set(engines) <= set(DEFAULT_ENGINES):
            raise GateError(f"{label}.engines must list cand and only {list(DEFAULT_ENGINES)}")
        for klass, members in mapping(family.get("classes"), f"{label}.classes").items():
            if klass not in contract["classes"]:
                raise GateError(f"{label}: unknown class {klass}")
            if not isinstance(members, list):
                raise GateError(f"{label}.classes.{klass} must be a list")
            for member in members:
                if isinstance(member, str):
                    if member not in sets:
                        raise GateError(f"{label}: unknown protocol set {member}")
                elif not isinstance(member, list) or not all(isinstance(m, str) and m for m in member):
                    raise GateError(f"{label}.classes.{klass}: a member is a set name or a list of names")
    mapping(contract.get("rowOverrides", {}), "contract.rowOverrides")


def expand(contract):
    """The contract's families as an ordered dict of rows keyed by id."""
    validate_contract(contract)
    sets = contract["protocols"]
    absent = set(sets.get("absentAtAnchor", []))
    rows = {}
    for family in contract["families"]:
        for klass, members in family["classes"].items():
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
                rows[row_id] = {
                    "id": row_id, "protocol": protocol, "family": family["family"], "group": family["id"],
                    "class": klass, "metric": family["metric"], "unit": family["unit"],
                    "better": family["better"], "memoryClass": memory, "engines": engines, "anchor": anchor,
                    "factor": None, "ceiling": None,
                    "scenario": {k: family[k] for k in ("traffic", "scenario", "flows") if k in family}}
    for row_id, override in contract.get("rowOverrides", {}).items():
        if row_id not in rows:
            raise GateError(f"rowOverrides names no row: {row_id}")
        mapping(override, f"rowOverrides.{row_id}")
        unknown = set(override) - OVERRIDE_KEYS
        if unknown:
            raise GateError(f"rowOverrides.{row_id}: unknown keys {sorted(unknown)}")
        row = rows[row_id]
        if "class" in override and override["class"] not in contract["classes"]:
            raise GateError(f"rowOverrides.{row_id}: unknown class {override['class']!r}")
        if "anchor" in override:
            # One row the v0.9.0 build cannot run reliably: it is not run there
            # and is judged against prev alone, as a protocol absent at the anchor.
            if override["anchor"] != "prev":
                raise GateError(f"rowOverrides.{row_id}.anchor: only \"prev\" is allowed")
            row["engines"] = [e for e in row["engines"] if e != "anchor"]
        if override.get("factor") is not None:
            positive(override["factor"], f"rowOverrides.{row_id}.factor")
            if "prev" not in row["engines"]:
                raise GateError(f"rowOverrides.{row_id}: a factor needs the prev engine")
        if override.get("ceiling") is not None:
            positive(override["ceiling"], f"rowOverrides.{row_id}.ceiling")
            if row["better"] != "lower":
                raise GateError(f"rowOverrides.{row_id}: a ceiling applies to lower-is-better rows only")
        row.update(override)
    return rows


def load_exceptions(path, rows, release):
    """{row id: entry} of the entries for this release, every entry validated."""
    if path is None or not Path(path).exists():
        return {}, []
    data = mapping(load_json(path), "exceptions file")
    entries = data.get("exceptions", [])
    if not isinstance(entries, list):
        raise GateError("exceptions file: exceptions must be a list")
    found, other = {}, []
    for index, entry in enumerate(entries):
        label = f"exception {index}"
        mapping(entry, label)
        missing = EXCEPTION_KEYS - set(entry)
        if missing:
            raise GateError(f"{label}: missing {sorted(missing)}")
        for key in EXCEPTION_KEYS:
            text(entry[key], f"{label}.{key}")
        bounds = [key for key in EXCEPTION_BOUNDS if key in entry]
        if len(bounds) != 1:
            raise GateError(f"{label}: give exactly one bound of {list(EXCEPTION_BOUNDS)}")
        positive(entry[bounds[0]], f"{label}.{bounds[0]}")
        unknown = set(entry) - EXCEPTION_KEYS - set(EXCEPTION_BOUNDS)
        if unknown:
            raise GateError(f"{label}: unknown keys {sorted(unknown)}")
        if entry["row"] not in rows:
            raise GateError(f"{label}: unknown row {entry['row']}")
        if entry["release"] != release:
            other.append(entry)
            continue
        if entry["row"] in found:
            raise GateError(f"{label}: a second exception for {entry['row']}")
        found[entry["row"]] = entry
    return found, other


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


def excuses(exception, row, cand, ratio):
    """Whether the exception's bound covers this result."""
    if "worstValue" in exception:
        bound = exception["worstValue"]
        return cand <= bound if row["better"] == "lower" else cand >= bound
    if ratio is None:
        return False
    bound = exception["maxPercentOfReference"]
    return ratio <= bound if row["better"] == "lower" else ratio >= bound


def judge(row, samples, klass, scope, min_rounds, exception):
    """One row's verdict: a dict with status and the one-line message.

    Noise thresholds bind only in mode gate; a set factor or ceiling is an
    explicit number and binds in every mode. Only an exception excuses either.
    """
    gate = klass["mode"] == "gate"
    out = {"id": row["id"], "class": row["class"], "mode": klass["mode"]}
    lacking = [e for e in row["engines"] if not samples.get(e)]
    if not samples.get("cand") or (scope == "release" and lacking):
        out.update(status="MISSING", message=f"MISSING {row['id']}: no samples for {', '.join(lacking or ['cand'])}")
        return out
    if scope == "release":
        short = [e for e in row["engines"] if len(samples[e]) < min_rounds]
        if short:
            out.update(status="MISSING",
                       message=f"MISSING {row['id']}: fewer than {min_rounds} rounds for {', '.join(short)}")
            return out
    medians = {e: statistics.median(v) for e, v in samples.items() if v}
    cand = medians["cand"]
    out["medians"] = medians
    floor, cap = klass.get("floorPercent"), klass.get("capPercent")
    aa = abs(medians["copy"] / cand - 1) * 100 if "copy" in medians else None
    limit = max(floor, 2 * aa) if floor is not None and aa is not None else None
    out.update(aa=aa, limit=limit)
    aa_text = "n/a" if aa is None else f"{aa:.1f} %"
    noise, explicit, notes = [], [], []
    candidates = [e for e in ("anchor", "prev") if e in medians and (e == "prev" or row["anchor"] == "anchor")]
    ratio = None
    if gate and (aa is None or not candidates):
        why = "no A/A control (copy)" if aa is None else "no reference (anchor or prev)"
        out.update(status="MISSING", message=f"MISSING {row['id']}: a gate row cannot be judged with {why}")
        return out
    if candidates:
        pick = min if row["better"] == "lower" else max
        ref_engine = pick(candidates, key=lambda e: medians[e])
        ref = medians[ref_engine]
        worse = worse_percent(row["better"], cand, ref)
        ratio = cand / ref * 100
        out.update(reference=ref_engine, ratio=ratio, worse=worse)
        detail = f"{row['id']} {fmt(cand)} {row['unit']} = {ratio:.1f} % of {ref_engine} {fmt(ref)}"
        if limit is not None:
            bound = 100 + limit if row["better"] == "lower" else 100 - limit
            detail += f" (limit {bound:.1f} %, A/A {aa_text})"
            if cap is not None and aa > cap:
                # Noise matters only where it could change the verdict.
                if -worse > 2 * aa:
                    detail += f"; A/A above the {cap} % cap but better by more than 2 x A/A"
                else:
                    noise.append(("NOISY", f"NOISY {detail}: A/A above the {cap} % cap, re-run"))
            elif worse > limit:
                noise.append(("FAIL", f"FAIL {detail}"))
        else:
            detail += f" (no threshold yet, A/A {aa_text})"
        notes.append(detail)
    factor = row.get("factor")
    if factor is not None:
        prev = medians["prev"] if "prev" in medians else None
        if prev is None:
            explicit.append(("MISSING", f"MISSING {row['id']}: its factor needs prev samples"))
        elif row["better"] == "lower" and cand > prev / factor:
            explicit.append(("FAIL", f"FAIL {row['id']} {fmt(cand)} {row['unit']} misses the 1/{factor:g} "
                                     f"target of prev {fmt(prev)} (bound {fmt(prev / factor)})"))
        elif row["better"] == "higher" and cand < prev * factor:
            explicit.append(("FAIL", f"FAIL {row['id']} {fmt(cand)} {row['unit']} misses the {factor:g} x "
                                     f"target of prev {fmt(prev)} (bound {fmt(prev * factor)})"))
    ceiling = row.get("ceiling")
    if ceiling is not None and cand > ceiling:
        explicit.append(("FAIL", f"FAIL {row['id']} {fmt(cand)} {row['unit']} above the ceiling {fmt(ceiling)}"))
    if "xray" in medians and row["metric"] in ("instructions_per_gib", "throughput_mib_s"):
        xray_ratio = paired_ratio(samples["cand"], samples["xray"])
        behind = (xray_ratio - 1) * 100 if row["better"] == "lower" else (1 - xray_ratio) * 100
        out["xray_ratio"] = xray_ratio * 100
        if gate and limit is not None:
            out["disclose"] = behind > limit
        else:
            out["would_disclose"] = behind > (limit or 0)
    binding = explicit + (noise if gate else [])
    if binding:
        status, message = binding[0]
        excused = (exception is not None and all(s == "FAIL" for s, _ in binding)
                   and excuses(exception, row, cand, ratio))
        if excused:
            out.update(status="EXCEPTED", message=f"{message} [exception for {exception['release']}: "
                                                  f"{exception['reference']}, {exception['decidedBy']}]")
        else:
            out.update(status=status, message=message)
            if exception is not None:
                out["message"] += " [the exception does not cover this]"
    elif noise:
        out.update(status="RECORD", message="would " + noise[0][1])
    else:
        out.update(status="PASS" if gate else "RECORD",
                   message=notes[0] if notes else f"{row['id']} {fmt(cand)} {row['unit']}")
    if exception is not None and out["status"] not in ("EXCEPTED", "FAIL", "NOISY", "MISSING"):
        out["stale_exception"] = True
    return out


def check_samples(row_id, samples):
    mapping(samples, f"{row_id}")
    for engine, values in samples.items():
        if engine not in ENGINES:
            raise GateError(f"{row_id}: unknown engine {engine!r}")
        if not isinstance(values, list) or not all(is_number(v) and MIN_SAMPLE <= v < MAX_SAMPLE for v in values):
            raise GateError(f"{row_id}.{engine}: samples must be a list of positive finite numbers "
                            f"from {MIN_SAMPLE:g} below {MAX_SAMPLE:g}")


def evaluate(archive, contract, exceptions_path=EXCEPTIONS, known_limitations=None, require_release=False):
    """All verdicts and whether the run fails. Raises GateError on bad input."""
    rows = expand(contract)
    exceptions, other_releases = load_exceptions(exceptions_path, rows, contract["release"])
    mapping(archive, "archive")
    schema = archive.get("schemaVersion")
    if not isinstance(schema, int) or isinstance(schema, bool) or schema != 1:
        raise GateError("archive schemaVersion must be 1")
    scope = archive.get("scope")
    if scope not in ("release", "diagnostic"):
        raise GateError("archive scope must be release or diagnostic")
    if require_release and scope != "release":
        raise GateError("a diagnostic archive is never release evidence")
    measured = mapping(archive.get("rows"), "archive rows")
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
        check_samples(row_id, samples)
        klass = contract["classes"][row["class"]]
        verdicts.append(judge(row, samples, klass, scope, contract["minRounds"][row["family"]],
                              exceptions.get(row_id)))
    failed = [v for v in verdicts if v["status"] in ("FAIL", "NOISY", "MISSING")]
    disclose = sorted(v["id"] for v in verdicts if v.get("disclose"))
    would_disclose = sorted(v["id"] for v in verdicts if v.get("would_disclose"))
    stale = sorted(v["id"] for v in verdicts if v.get("stale_exception"))
    judged = {v["id"] for v in verdicts}
    stale += sorted(row_id for row_id in exceptions if row_id not in judged and scope == "release")
    undisclosed = []
    if known_limitations is not None:
        content = Path(known_limitations).read_text()
        undisclosed = [row_id for row_id in disclose if row_id not in content]
    ok = not failed and not undisclosed and not (require_release and stale)
    return {"verdicts": verdicts, "failed": failed, "disclose": disclose, "undisclosed": undisclosed,
            "would_disclose": would_disclose, "stale_exceptions": stale,
            "other_release_exceptions": [e["row"] for e in other_releases],
            "stale_fails": bool(require_release and stale), "ok": ok, "scope": scope}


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
    for row_id in result.get("would_disclose", []):
        print(f"would DISCLOSE {row_id}: behind the Xray-core client (not a gate class yet)", file=out)
    for row_id in result.get("stale_exceptions", []):
        prefix = "FAIL stale" if result.get("stale_fails") else "STALE"
        print(f"{prefix} exception {row_id}: the row does not fail", file=out)
    for row_id in result.get("other_release_exceptions", []):
        print(f"  exception for {row_id} is for another release: not applied", file=out)
    for row_id in result["undisclosed"]:
        print(f"FAIL {row_id}: behind the Xray-core client and not named in known-limitations", file=out)
    print(f"{result['scope']}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), file=out)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("archive", type=Path)
    p.add_argument("--contract", type=Path, default=CONTRACT)
    p.add_argument("--exceptions", type=Path, default=EXCEPTIONS)
    p.add_argument("--known-limitations", type=Path)
    p.add_argument("--require-release", action="store_true", help="refuse a diagnostic archive")
    a = p.parse_args(argv)
    try:
        result = evaluate(load_json(a.archive), load_json(a.contract), a.exceptions, a.known_limitations,
                          a.require_release)
    except (GateError, OSError, UnicodeDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    report(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
