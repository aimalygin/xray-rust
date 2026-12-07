"""Verdict logic of check-perf-gate.py on synthetic samples; no measurement."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("check_perf_gate", ROOT / "scripts/check-perf-gate.py")
assert SPEC and SPEC.loader
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)

CONTRACT = {
    "schemaVersion": 1,
    "release": "0.12.0",
    "engines": {"cand": "", "copy": "", "anchor": "", "prev": "", "xray": ""},
    "minRounds": {"T": 5, "M": 3},
    "classes": {
        "instr": {"mode": "gate", "floorPercent": 2, "capPercent": 3},
        "thr": {"mode": "record", "floorPercent": None, "capPercent": None},
        "mem": {"mode": "gate", "floorPercent": 2, "capPercent": 5},
        "recorded": {"mode": "record", "floorPercent": None, "capPercent": None},
    },
    "protocols": {"stream": ["socks", "vmess"], "absentAtAnchor": ["mkcp"]},
    "families": [
        {"id": "dl-instructions", "family": "T", "traffic": "download", "flows": 1,
         "metric": "instructions_per_gib", "unit": "Minstr/GiB", "better": "lower", "xray": True,
         "classes": {"instr": ["stream", ["mkcp"]]}},
        {"id": "dl-throughput", "family": "T", "traffic": "download", "flows": 1,
         "metric": "throughput_mib_s", "unit": "MiB/s", "better": "higher", "xray": True,
         "classes": {"thr": [["socks"]]}},
        {"id": "held-per-flow", "family": "M", "scenario": "held", "flows": 1000,
         "metric": "footprint_per_flow_kib", "unit": "KiB/flow", "better": "lower", "xray": False,
         "classes": {"mem": [["freedom"]]}},
        {"id": "held-per-flow", "family": "M", "scenario": "held", "flows": 1000, "memoryClass": "mobile",
         "metric": "footprint_per_flow_kib", "unit": "KiB/flow", "better": "lower", "xray": False,
         "engines": ["cand", "prev"], "classes": {"recorded": [["freedom"]]}},
    ],
    "rowOverrides": {},
}


def exception(row, **bound):
    """A valid exception entry for this release, bound defaulting to 110 % of the reference."""
    entry = {"row": row, "release": "0.12.0", "reason": "a reason", "reference": "#418", "decidedBy": "owner"}
    entry.update(bound or {"maxPercentOfReference": 110})
    return entry


def five(value, spread=0.0):
    return [value * (1 + spread * k) for k in (-2, -1, 0, 1, 2)]


def archive(**changes):
    rows = {
        "socks-dl-instructions": {"cand": five(5000), "copy": five(5010), "anchor": five(5100),
                                  "prev": five(5050), "xray": five(5500)},
        "vmess-dl-instructions": {"cand": five(4800), "copy": five(4800), "anchor": five(4900),
                                  "prev": five(4850), "xray": five(4700)},
        "mkcp-dl-instructions": {"cand": five(9000), "copy": five(9000), "prev": five(9000), "xray": five(20000)},
        "socks-dl-throughput": {"cand": five(1800), "copy": five(1790), "anchor": five(1850),
                                "prev": five(1700), "xray": five(1900)},
        "freedom-held-per-flow": {"cand": [3.8] * 3, "copy": [3.8] * 3, "anchor": [21.0] * 3, "prev": [21.5] * 3},
        "freedom-held-per-flow-mobile": {"cand": [3.9] * 3, "prev": [21.4] * 3},
    }
    for row_id, value in changes.items():
        if value is None:
            rows.pop(row_id)
        else:
            rows[row_id] = value
    return {"schemaVersion": 1, "scope": "release", "rows": rows}


def evaluate(data, contract=None, exceptions=None, limitations=None):
    with tempfile.TemporaryDirectory() as directory:
        path = None
        if exceptions is not None:
            path = Path(directory) / "exceptions.json"
            path.write_text(json.dumps({"schemaVersion": 1, "exceptions": exceptions}))
        known = None
        if limitations is not None:
            known = Path(directory) / "known.txt"
            known.write_text(limitations)
        return GATE.evaluate(data, contract or CONTRACT, path, known)


def by_id(result):
    return {v["id"]: v for v in result["verdicts"]}


class Expansion(unittest.TestCase):
    def test_rows_engines_and_anchor(self):
        rows = GATE.expand(CONTRACT)
        self.assertEqual(set(rows), {"socks-dl-instructions", "vmess-dl-instructions", "mkcp-dl-instructions",
                                     "socks-dl-throughput", "freedom-held-per-flow",
                                     "freedom-held-per-flow-mobile"})
        self.assertEqual(rows["mkcp-dl-instructions"]["anchor"], "prev")
        self.assertNotIn("anchor", rows["mkcp-dl-instructions"]["engines"])
        self.assertIn("xray", rows["socks-dl-instructions"]["engines"])
        self.assertEqual(rows["freedom-held-per-flow-mobile"]["memoryClass"], "mobile")
        self.assertEqual(rows["freedom-held-per-flow-mobile"]["engines"], ["cand", "prev"])

    def test_repository_contract_is_consistent(self):
        contract = json.loads((ROOT / "scripts/perf-gate-contract.json").read_text())
        GATE.check_classes(contract)
        rows = GATE.expand(contract)
        protocols = {r["protocol"] for r in rows.values() if r["family"] == "T"}
        for protocol in ("socks", "shadowsocks-aead", "shadowsocks2022", "vmess", "trojan", "vless-reality",
                         "xhttp-h1", "xhttp-h2", "xhttp-h3", "hysteria2", "wireguard", "mkcp", "masque"):
            self.assertIn(f"{protocol}-dl-instructions", rows)
            self.assertIn(protocol, protocols)
        self.assertEqual(rows["masque-dl-instructions"]["anchor"], "prev")
        self.assertEqual(rows["xhttp-h1-lat-p95"]["class"], "recorded")
        self.assertEqual(rows["mkcp-lat-p95"]["class"], "recorded")
        self.assertEqual(rows["http-fd-throughput"]["class"], "recorded")
        # The first A/A campaign set these classes to gate; the classes too noisy on the
        # Mac it ran on stay in record.
        self.assertEqual({name for name, c in contract["classes"].items() if c["mode"] == "gate"},
                         {"instr-stream", "instr-quic", "instr-other", "per-flow", "idle-footprint", "residue"})
        self.assertEqual(rows["mkcp-ul-instructions"]["class"], "recorded")
        for row_id in ("freedom", "xhttp-h2-packet-up", "hysteria2", "wireguard"):
            self.assertIn("ceiling", rows[f"{row_id}-burst-held-heap"])
            self.assertIn("ceiling", rows[f"{row_id}-burst-held-heap-mobile"])
        exceptions = json.loads((ROOT / "scripts/perf-gate-exceptions.json").read_text())
        found, _ = GATE.load_exceptions(ROOT / "scripts/perf-gate-exceptions.json", rows, contract["release"])
        self.assertEqual(found, {e["row"]: e for e in exceptions["exceptions"]
                                 if e["release"] == contract["release"]})


class Verdicts(unittest.TestCase):
    def test_clean_run_passes_and_reference_is_the_better_of_anchor_and_prev(self):
        result = evaluate(archive())
        self.assertTrue(result["ok"], result["failed"])
        verdict = by_id(result)["socks-dl-instructions"]
        self.assertEqual(verdict["status"], "PASS")
        self.assertEqual(verdict["reference"], "prev")  # 5050 < 5100, lower is better
        self.assertEqual(by_id(result)["socks-dl-throughput"]["reference"], "anchor")  # 1850 > 1700

    def test_row_absent_at_anchor_uses_prev(self):
        verdict = by_id(evaluate(archive()))["mkcp-dl-instructions"]
        self.assertEqual(verdict["reference"], "prev")

    def test_row_override_takes_one_row_off_the_anchor(self):
        contract = copy.deepcopy(CONTRACT)
        contract["rowOverrides"] = {"socks-dl-instructions": {"anchor": "prev"}}
        rows = GATE.expand(contract)
        self.assertEqual(rows["socks-dl-instructions"]["anchor"], "prev")
        self.assertNotIn("anchor", rows["socks-dl-instructions"]["engines"])
        self.assertIn("prev", rows["socks-dl-instructions"]["engines"])
        self.assertIn("anchor", rows["vmess-dl-instructions"]["engines"])
        contract["rowOverrides"] = {"socks-dl-instructions": {"anchor": "anchor"}}
        with self.assertRaises(GATE.GateError):
            GATE.expand(contract)

    def test_regression_against_the_ratchet_fails_with_one_line(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        result = evaluate(archive(**{"socks-dl-instructions": {**rows, "cand": five(5300), "copy": five(5310)}}))
        self.assertFalse(result["ok"])
        message = by_id(result)["socks-dl-instructions"]["message"]
        self.assertEqual(message, "FAIL socks-dl-instructions 5,300.0 Minstr/GiB = 105.0 % of prev 5,050.0 "
                                  "(limit 102.0 %, A/A 0.2 %)")

    def test_limit_is_twice_the_aa_above_the_floor(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        # A/A 1.4 % -> limit 2.8 %; cand is 2.5 % worse than prev: passes.
        changed = {**rows, "cand": five(5176.25), "copy": five(5176.25 * 1.014)}
        verdict = by_id(evaluate(archive(**{"socks-dl-instructions": changed})))["socks-dl-instructions"]
        self.assertEqual(verdict["status"], "PASS")
        self.assertAlmostEqual(verdict["limit"], 2.8, places=6)

    def test_noisy_cap(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        changed = {**rows, "copy": five(5200)}  # A/A 4 % > cap 3 %
        result = evaluate(archive(**{"socks-dl-instructions": changed}))
        self.assertEqual(by_id(result)["socks-dl-instructions"]["status"], "NOISY")
        self.assertFalse(result["ok"])

    def test_record_mode_never_fails(self):
        rows = archive()["rows"]["socks-dl-throughput"]
        contract = copy.deepcopy(CONTRACT)
        contract["classes"]["thr"] = {"mode": "record", "floorPercent": 5, "capPercent": 10}
        result = evaluate(archive(**{"socks-dl-throughput": {**rows, "cand": five(1000), "copy": five(1000)}}), contract)
        verdict = by_id(result)["socks-dl-throughput"]
        self.assertEqual(verdict["status"], "RECORD")
        self.assertTrue(verdict["message"].startswith("would FAIL socks-dl-throughput"))
        self.assertTrue(result["ok"])

    def test_gate_class_without_threshold_is_refused(self):
        contract = copy.deepcopy(CONTRACT)
        contract["classes"]["thr"]["mode"] = "gate"
        with self.assertRaisesRegex(GATE.GateError, "class thr is in mode gate but has no"):
            evaluate(archive(), contract)

    def test_exception_turns_a_failure_into_excepted(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        data = archive(**{"socks-dl-instructions": {**rows, "cand": five(5300), "copy": five(5300)}})
        result = evaluate(data, exceptions=[exception("socks-dl-instructions")])
        verdict = by_id(result)["socks-dl-instructions"]
        self.assertEqual(verdict["status"], "EXCEPTED")
        self.assertIn("[exception for 0.12.0: #418, owner]", verdict["message"])
        self.assertTrue(result["ok"])
        with self.assertRaisesRegex(GATE.GateError, "unknown row"):
            evaluate(data, exceptions=[exception("nope")])
        with self.assertRaisesRegex(GATE.GateError, "missing"):
            evaluate(data, exceptions=[{"row": "socks-dl-instructions"}])

    def test_exception_excuses_only_within_its_bound(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        # 297 % of prev against a bound of 110 %: still a failure.
        data = archive(**{"socks-dl-instructions": {**rows, "cand": five(15000), "copy": five(15000)}})
        result = evaluate(data, exceptions=[exception("socks-dl-instructions")])
        self.assertEqual(by_id(result)["socks-dl-instructions"]["status"], "FAIL")
        self.assertIn("does not cover", by_id(result)["socks-dl-instructions"]["message"])
        # A value bound.
        result = evaluate(data, exceptions=[exception("socks-dl-instructions", worstValue=15000)])
        self.assertEqual(by_id(result)["socks-dl-instructions"]["status"], "EXCEPTED")

    def test_exception_never_excuses_noise_and_is_for_one_release(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        noisy = archive(**{"socks-dl-instructions": {**rows, "copy": five(5200)}})
        result = evaluate(noisy, exceptions=[exception("socks-dl-instructions")])
        self.assertEqual(by_id(result)["socks-dl-instructions"]["status"], "NOISY")
        failing = archive(**{"socks-dl-instructions": {**rows, "cand": five(5300), "copy": five(5300)}})
        old = dict(exception("socks-dl-instructions"), release="0.11.0")
        result = evaluate(failing, exceptions=[old])
        self.assertEqual(by_id(result)["socks-dl-instructions"]["status"], "FAIL")
        self.assertEqual(result["other_release_exceptions"], ["socks-dl-instructions"])

    def test_exception_entries_are_validated(self):
        for bad, message in [
                ([exception("socks-dl-instructions"), exception("socks-dl-instructions")], "a second exception"),
                ([dict(exception("socks-dl-instructions"), reason="")], "non-empty string"),
                ([dict(exception("socks-dl-instructions"), decidedBy=" ")], "non-empty string"),
                ([dict(exception("socks-dl-instructions"), row=["x"])], "non-empty string"),
                ([{k: v for k, v in exception("socks-dl-instructions").items() if k != "maxPercentOfReference"}],
                 "exactly one bound"),
                ([dict(exception("socks-dl-instructions"), worstValue=5)], "exactly one bound"),
                ([dict(exception("socks-dl-instructions"), maxPercentOfReference="110")], "positive finite"),
                (["socks-dl-instructions"], "must be an object")]:
            with self.subTest(message=message), self.assertRaisesRegex(GATE.GateError, message):
                evaluate(archive(), exceptions=bad)
        with tempfile.TemporaryDirectory() as directory:
            for raw, message in [("[]", "must be an object"), ('{"exceptions": {"row": "x"}}', "must be a list")]:
                path = Path(directory) / "e.json"
                path.write_text(raw)
                with self.subTest(raw=raw), self.assertRaisesRegex(GATE.GateError, message):
                    GATE.evaluate(archive(), CONTRACT, path, None)

    def test_unset_factor_is_absent_and_a_set_factor_binds(self):
        self.assertTrue(evaluate(archive())["ok"])
        contract = copy.deepcopy(CONTRACT)
        contract["rowOverrides"] = {"freedom-held-per-flow": {"factor": 5}}
        self.assertTrue(evaluate(archive(), contract)["ok"])  # 3.8 <= 21.5 / 5
        contract["rowOverrides"] = {"freedom-held-per-flow": {"factor": 6}}
        result = evaluate(archive(), contract)
        self.assertFalse(result["ok"])
        self.assertIn("misses the 1/6 target of prev 21.5", by_id(result)["freedom-held-per-flow"]["message"])

    def test_absolute_ceiling(self):
        contract = copy.deepcopy(CONTRACT)
        contract["rowOverrides"] = {"freedom-held-per-flow": {"ceiling": 3.5}}
        result = evaluate(archive(), contract)
        self.assertIn("above the ceiling 3.5", by_id(result)["freedom-held-per-flow"]["message"])
        self.assertFalse(result["ok"])

    def test_missing_row_engine_or_rounds_fail(self):
        self.assertIn("not in the archive",
                      by_id(evaluate(archive(**{"vmess-dl-instructions": None})))["vmess-dl-instructions"]["message"])
        rows = archive()["rows"]["socks-dl-instructions"]
        no_anchor = {k: v for k, v in rows.items() if k != "anchor"}
        verdict = by_id(evaluate(archive(**{"socks-dl-instructions": no_anchor})))["socks-dl-instructions"]
        self.assertEqual(verdict["status"], "MISSING")
        short = {**rows, "prev": rows["prev"][:4]}
        verdict = by_id(evaluate(archive(**{"socks-dl-instructions": short})))["socks-dl-instructions"]
        self.assertIn("fewer than 5 rounds for prev", verdict["message"])
        # A protocol missing entirely fails every one of its rows.
        result = evaluate(archive(**{"socks-dl-instructions": None, "socks-dl-throughput": None}))
        self.assertEqual({v["id"] for v in result["failed"]}, {"socks-dl-instructions", "socks-dl-throughput"})

    def test_diagnostic_scope_judges_what_is_there(self):
        data = archive(**{"vmess-dl-instructions": None, "freedom-held-per-flow": None})
        data["scope"] = "diagnostic"
        data["rows"]["socks-dl-instructions"] = {k: v[:1] for k, v in data["rows"]["socks-dl-instructions"].items()}
        result = evaluate(data)
        self.assertTrue(result["ok"], result["failed"])
        self.assertNotIn("vmess-dl-instructions", by_id(result))

    def test_xray_disclosure(self):
        result = evaluate(archive())
        # vmess executes 2.1 % more instructions than Xray-core, above its 2 % limit; socks is
        # behind on MiB/s in a class with no threshold yet: printed, not enforced.
        self.assertEqual(result["disclose"], ["vmess-dl-instructions"])
        self.assertEqual(result["would_disclose"], ["socks-dl-throughput"])
        result = evaluate(archive(), limitations="socks-dl-throughput\n")
        self.assertEqual(result["undisclosed"], ["vmess-dl-instructions"])
        self.assertFalse(result["ok"])
        self.assertTrue(evaluate(archive(), limitations="vmess-dl-instructions: E4 pending")["ok"])

    def test_disclosure_tolerates_noise(self):
        rows = archive()["rows"]["vmess-dl-instructions"]
        # 1.1 % behind Xray-core, under the 2 % floor: not behind.
        result = evaluate(archive(**{"vmess-dl-instructions": {**rows, "xray": five(4750)}}), limitations="")
        self.assertEqual(result["disclose"], [])
        self.assertTrue(result["ok"])
        # A larger A/A widens the tolerance: copy 2.5 % off -> limit 5 %, 2.1 % behind passes.
        result = evaluate(archive(**{"vmess-dl-instructions": {**rows, "copy": five(4920)}}))
        self.assertNotIn("vmess-dl-instructions", result["disclose"])

    def test_factor_and_ceiling_bind_in_record_mode(self):
        contract = copy.deepcopy(CONTRACT)
        contract["classes"]["mem"]["mode"] = "record"
        contract["rowOverrides"] = {"freedom-held-per-flow": {"factor": 6}}
        result = evaluate(archive(), contract)
        self.assertEqual(by_id(result)["freedom-held-per-flow"]["status"], "FAIL")
        contract["rowOverrides"] = {"freedom-held-per-flow": {"ceiling": 3.5}}
        self.assertFalse(evaluate(archive(), contract)["ok"])
        result = evaluate(archive(), contract, exceptions=[exception("freedom-held-per-flow", worstValue=3.8)])
        self.assertEqual(by_id(result)["freedom-held-per-flow"]["status"], "EXCEPTED")
        self.assertTrue(result["ok"])

    def test_noisy_only_when_the_verdict_could_change(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        # A/A 4 % > cap 3 %, but cand is 20 % better than prev: more than 2 x A/A.
        changed = {**rows, "cand": five(4040), "copy": five(4201.6)}
        verdict = by_id(evaluate(archive(**{"socks-dl-instructions": changed})))["socks-dl-instructions"]
        self.assertEqual(verdict["status"], "PASS")
        self.assertIn("better by more than 2 x A/A", verdict["message"])

    def test_stale_exception_is_printed_and_fails_a_release_run(self):
        result = evaluate(archive(), exceptions=[exception("socks-dl-instructions")])
        self.assertTrue(result["ok"])
        self.assertEqual(result["stale_exceptions"], ["socks-dl-instructions"])
        out = io.StringIO()
        GATE.report(result, out)
        self.assertIn("STALE exception socks-dl-instructions", out.getvalue())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.json"
            path.write_text(json.dumps({"exceptions": [exception("socks-dl-instructions")]}))
            result = GATE.evaluate(archive(), CONTRACT, path, None, require_release=True)
        self.assertFalse(result["ok"])

    def test_release_evidence_refuses_a_diagnostic_archive(self):
        data = archive()
        data["scope"] = "diagnostic"
        with self.assertRaisesRegex(GATE.GateError, "never release evidence"):
            GATE.evaluate(data, CONTRACT, None, None, require_release=True)
        self.assertTrue(GATE.evaluate(archive(), CONTRACT, None, None, require_release=True)["ok"])

    def test_bad_archives_are_refused(self):
        data = archive()
        data["rows"]["socks-dl-instructions"]["cand"] = [0, 1]
        with self.assertRaises(GATE.GateError):
            evaluate(data)
        with self.assertRaisesRegex(GATE.GateError, "not in the contract"):
            evaluate(archive(**{"extra-row": {"cand": [1.0]}}))
        with self.assertRaisesRegex(GATE.GateError, "scope"):
            evaluate({**archive(), "scope": "final"})

    def test_report_prints_failures_first(self):
        rows = archive()["rows"]["socks-dl-instructions"]
        result = evaluate(archive(**{"socks-dl-instructions": {**rows, "cand": five(5300), "copy": five(5310)}}))
        out = io.StringIO()
        GATE.report(result, out)
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith("FAIL socks-dl-instructions"))
        self.assertTrue(lines[-1].startswith("release: "))


class GateRowsNeedTheirInputs(unittest.TestCase):
    def test_gate_row_without_copy_or_reference_is_missing(self):
        contract = copy.deepcopy(CONTRACT)
        contract["classes"]["recorded"] = {"mode": "gate", "floorPercent": 2, "capPercent": 5}
        data = archive(**{"freedom-held-per-flow-mobile": {"cand": [214.0] * 3, "prev": [21.4] * 3}})
        verdict = by_id(evaluate(data, contract))["freedom-held-per-flow-mobile"]
        self.assertEqual(verdict["status"], "MISSING")
        self.assertIn("no A/A control", verdict["message"])
        contract["families"][3]["engines"] = ["cand", "copy"]
        data = archive(**{"freedom-held-per-flow-mobile": {"cand": [214.0] * 3, "copy": [214.0] * 3}})
        verdict = by_id(evaluate(data, contract))["freedom-held-per-flow-mobile"]
        self.assertIn("no reference", verdict["message"])


class ContractValidation(unittest.TestCase):
    def refuse(self, change, message):
        contract = copy.deepcopy(CONTRACT)
        change(contract)
        with self.assertRaisesRegex(GATE.GateError, message):
            evaluate(archive(), contract)

    def test_direction_class_and_overrides(self):
        self.refuse(lambda c: c["families"][0].update(better="Lower"), "better must be")
        self.refuse(lambda c: c.update(rowOverrides={"no-such-row": {"factor": 5}}), "names no row")
        self.refuse(lambda c: c.update(rowOverrides={"socks-dl-instructions": {"class": "nope"}}), "unknown class")
        self.refuse(lambda c: c.update(rowOverrides={"socks-dl-instructions": {"engines": ["cand"]}}),
                    "unknown keys")
        self.refuse(lambda c: c["families"][0]["classes"].update(nope=["stream"]), "unknown class")
        self.refuse(lambda c: c["families"][0].update(family="X"), "family must be")
        self.refuse(lambda c: c.pop("release"), "release")

    def test_factor_and_ceiling_are_positive_numbers_where_they_apply(self):
        for factor in (0, -2, "5", float("inf"), True):
            self.refuse(lambda c, f=factor: c.update(rowOverrides={"freedom-held-per-flow": {"factor": f}}),
                        "positive finite")
        self.refuse(lambda c: c.update(rowOverrides={"socks-dl-throughput": {"ceiling": 1000}}),
                    "lower-is-better rows only")

        def no_prev(c):
            c["families"][2]["engines"] = ["cand", "copy", "anchor"]
            c["rowOverrides"] = {"freedom-held-per-flow": {"factor": 100}}
        self.refuse(no_prev, "needs the prev engine")
        self.refuse(lambda c: c["classes"]["instr"].update(floorPercent="2"), "positive finite")
        self.refuse(lambda c: c["classes"]["instr"].update(floorPercent=-100), "positive finite")

    def test_factor_on_a_higher_is_better_row(self):
        contract = copy.deepcopy(CONTRACT)
        contract["rowOverrides"] = {"socks-dl-throughput": {"factor": 1}}
        self.assertTrue(evaluate(archive(), contract)["ok"])  # 1800 >= 1 x 1700
        contract["rowOverrides"] = {"socks-dl-throughput": {"factor": 2}}
        verdict = by_id(evaluate(archive(), contract))["socks-dl-throughput"]
        self.assertEqual(verdict["status"], "FAIL")
        self.assertIn("misses the 2 x target of prev 1,700.0 (bound 3,400.0)", verdict["message"])


class ArchiveValidation(unittest.TestCase):
    def test_non_finite_and_huge_samples_and_xray_rounds(self):
        rows = archive()["rows"]["vmess-dl-instructions"]
        for value in (float("inf"), float("nan")):
            with self.subTest(value=value), self.assertRaisesRegex(GATE.GateError, "positive finite"):
                evaluate(archive(**{"vmess-dl-instructions": {**rows, "xray": [value] * 5}}))
        verdict = by_id(evaluate(archive(**{"vmess-dl-instructions": {**rows, "xray": [4700.0]}})))
        self.assertIn("fewer than 5 rounds for xray", verdict["vmess-dl-instructions"]["message"])
        # No metric comes near 1e12 (instructions per round trip are about 3e5).
        with self.assertRaisesRegex(GATE.GateError, "positive finite"):
            evaluate(archive(**{"vmess-dl-instructions": {**rows, "xray": [1e300] * 5}}))

    def test_shapes_become_errors(self):
        for change, message in [
                (lambda d: d["rows"].update({"socks-dl-instructions": [1, 2, 3]}), "must be an object"),
                (lambda d: d["rows"]["socks-dl-instructions"].update(cand=5000), "list of positive"),
                (lambda d: d["rows"]["socks-dl-instructions"].update(cand=[True] * 5), "list of positive"),
                (lambda d: d["rows"]["socks-dl-instructions"].update(ghost=[1.0]), "unknown engine"),
                (lambda d: d.update(rows=None), "must be an object"),
                (lambda d: d.update(schemaVersion=True), "schemaVersion must be 1")]:
            data = archive()
            change(data)
            with self.subTest(message=message), self.assertRaisesRegex(GATE.GateError, message):
                evaluate(data)
        with self.assertRaisesRegex(GATE.GateError, "archive must be an object"):
            evaluate([])

    def test_main_reports_errors_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a.json"
            for raw in ("[]", '{"schemaVersion": 1, "scope": "release", "rows": {"x": Infinity}}', "not json"):
                path.write_text(raw)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(GATE.main([str(path)]), 1)
                self.assertTrue(err.getvalue().startswith("error: "), err.getvalue())


if __name__ == "__main__":
    unittest.main()
