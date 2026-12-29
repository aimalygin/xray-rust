import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

from scripts.tests import test_v06_release_evidence as legacy
from scripts.tests import test_v011_release_evidence as v011_tests

SPEC = importlib.util.spec_from_file_location("v012_evidence", legacy.ROOT / "scripts/check-v012-release-evidence.py")
assert SPEC and SPEC.loader
V012 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V012)

PERF_GATE = "performance/perf-gate.json"
LIMITATIONS = "performance/known-limitations.txt"
ANDROID_GAPS = b"Android skipped wifi-cellular-wifi and xhttp-h3-network-change.\n"

RUN_SPEC = importlib.util.spec_from_file_location("run_perf_gate", legacy.ROOT / "scripts/run-perf-gate.py")
assert RUN_SPEC and RUN_SPEC.loader
RUN = importlib.util.module_from_spec(RUN_SPEC)
RUN_SPEC.loader.exec_module(RUN)


def builds(contract):
    """The collector's build records, as campaign_builds returns them."""
    record = lambda commit, tree, digest: {"commit": commit, "tree": tree, "sha256": digest * 64}
    return {"cand": record(legacy.REVISION, legacy.TREE, "a"), "copy": record(legacy.REVISION, legacy.TREE, "a"),
            "anchor": record(contract["builds"]["anchor"]["revision"], contract["builds"]["anchor"]["tree"], "b"),
            "prev": record(contract["builds"]["prev"]["revision"], contract["builds"]["prev"]["tree"], "c")}


def perf_gate(evidence=V012, scope="release"):
    """A complete archive built by the collector's own code: every contract row,
    every engine, the minimum rounds, with the reference that contract names
    (the collector's own pin is the current release's)."""
    contract = json.loads(evidence.CONTRACT.read_text())
    rows = {}
    for row_id, row in evidence.GATE.expand(contract).items():
        rounds = contract["minRounds"][row["family"]]
        rows[row_id] = {engine: [100.0] * rounds for engine in row["engines"]}
    complete = RUN.is_complete(evidence.GATE.expand(contract), rows, False, [], 1000, None)
    archive = RUN.build_archive(builds(contract), "d" * 64, rows, complete and scope == "release", evidence.CONTRACT)
    archive["engines"]["xray"]["commit"] = contract["reference"]["commit"]
    return json.loads(json.dumps(archive))


class V012ReleaseEvidenceTests(unittest.TestCase):
    write_zip = legacy.V06ReleaseEvidenceTests.write_zip
    # test_v013_release_evidence.py runs the same tests on 0.13's checker.
    CHECKER = V012

    def setUp(self):
        self.contract = json.loads(self.CHECKER.CONTRACT.read_text())

    def evidence(self):
        manifest, blobs = v011_tests.V011ReleaseEvidenceTests.evidence(self)
        artifacts = manifest["performance"]["artifacts"]
        manifest["performance"]["artifacts"] = [a for a in artifacts if a["kind"] not in (
            "release-comparison", "protocol-comparisons")]
        for path in (v011_tests.COMPARISON, "performance/protocol-comparisons.txt"):
            blobs.pop(path)
        manifest["performance"]["measurements"] = [
            m for m in manifest["performance"]["measurements"] if m["id"] in self.CHECKER.POLICY.measurement_comparisons]
        data = json.dumps(perf_gate(self.CHECKER)).encode()
        blobs[PERF_GATE] = data
        artifacts = manifest["performance"]["artifacts"]
        artifacts.append({"kind": "perf-gate", "path": PERF_GATE, "sha256": hashlib.sha256(data).hexdigest()})
        v011_tests.put(manifest, blobs, LIMITATIONS, ANDROID_GAPS)
        return manifest, blobs

    def reject_perf_gate(self, change, message, limitations=None):
        def mutate(manifest, blobs):
            document = perf_gate(self.CHECKER)
            change(document)
            v011_tests.put(manifest, blobs, PERF_GATE, json.dumps(document).encode())
            if limitations is not None:
                v011_tests.put(manifest, blobs, LIMITATIONS, limitations)
        with self.assertRaisesRegex(self.CHECKER.COMMON.ValidationError, message):
            self.CHECKER.validate_archive(self.write_zip(mutate), legacy.REVISION, legacy.TREE)

    def test_valid_exact_candidate(self):
        self.CHECKER.validate_archive(self.write_zip(), legacy.REVISION, legacy.TREE)

    def test_android_disclosure_tracks_omitted_transitions_on_each_backend(self):
        for word in (b"Android", b"wifi-cellular-wifi", b"xhttp-h3-network-change"):
            with self.subTest(word=word):
                self.reject_perf_gate(lambda d: None, "skipped Android transitions",
                                      ANDROID_GAPS.replace(word, b""))

        def include_transitions(manifest, blobs):
            android = next(d for d in manifest["devices"] if d["platform"] == "android")
            for scenario in android["scenarios"]:
                scenario["transitions"] = sorted(self.CHECKER.POLICY.transitions(scenario["id"])) or ["start-stop"]
            v011_tests.put(manifest, blobs, LIMITATIONS, b"Other limitations")
            return android

        self.CHECKER.validate_archive(self.write_zip(include_transitions), legacy.REVISION, legacy.TREE)

        def omit_one(manifest, blobs):
            android = include_transitions(manifest, blobs)
            scenario = next(s for s in android["scenarios"] if "wifi-cellular-wifi" in s["transitions"])
            scenario["transitions"].remove("wifi-cellular-wifi")

        with self.assertRaisesRegex(self.CHECKER.COMMON.ValidationError, "wifi-cellular-wifi"):
            self.CHECKER.validate_archive(self.write_zip(omit_one), legacy.REVISION, legacy.TREE)

    def test_a_diagnostic_archive_is_never_release_evidence(self):
        self.reject_perf_gate(lambda d: d.update(scope="diagnostic"), "never release evidence")

    def test_identity_and_contract(self):
        self.reject_perf_gate(lambda d: d["candidate"].update(revision="3" * 40), "candidate does not match")
        self.reject_perf_gate(lambda d: d.update(contract_sha256="0" * 64), "another contract")

    def test_engines_are_the_contract_builds(self):
        self.reject_perf_gate(lambda d: d["engines"]["anchor"].update(commit="4" * 40), "engines.anchor is not built")
        self.reject_perf_gate(lambda d: d["engines"]["prev"].update(commit="4" * 40), "engines.prev is not built")
        self.reject_perf_gate(lambda d: d["engines"]["cand"].update(commit="4" * 40), "engines.cand is not built")
        self.reject_perf_gate(lambda d: d["engines"]["copy"].update(sha256="e" * 64), "byte-identical copy")
        self.reject_perf_gate(lambda d: d["engines"]["prev"].update(sha256="b" * 64), "same binary twice")
        self.reject_perf_gate(lambda d: d["engines"].pop("xray"), "engines must be exactly")
        self.reject_perf_gate(lambda d: d.pop("engines"), "fields differ|missing")
        self.reject_perf_gate(lambda d: d.update(schemaVersion=True), "schemaVersion must be 1")

    def test_shapes_are_errors_not_tracebacks(self):
        self.reject_perf_gate(lambda d: d["rows"].update({"socks-dl-instructions": [1.0]}), "must be an object")
        self.reject_perf_gate(lambda d: d.update(rows=None), "must be an object")
        self.reject_perf_gate(lambda d: d["rows"]["vmess-dl-instructions"].update(xray=[100.0]),
                              "fewer than 5 rounds for xray")

        def infinity(manifest, blobs):
            raw = json.dumps(perf_gate(self.CHECKER)).replace("100.0", "Infinity", 1).encode()
            v011_tests.put(manifest, blobs, PERF_GATE, raw)
        with self.assertRaisesRegex(self.CHECKER.COMMON.ValidationError, "Infinity is not a number"):
            self.CHECKER.validate_archive(self.write_zip(infinity), legacy.REVISION, legacy.TREE)

    def test_the_collector_checks_its_release_archive_with_this_checker(self):
        archive = perf_gate(self.CHECKER)
        self.assertEqual(archive["scope"], "release")
        self.CHECKER.check_identity(archive, legacy.REVISION, legacy.TREE)
        self.CHECKER.validate_perf_gate(json.dumps(archive).encode(), legacy.REVISION, legacy.TREE, b"")

    def test_a_missing_row_fails(self):
        self.reject_perf_gate(lambda d: d["rows"].pop("socks-dl-instructions"), "MISSING socks-dl-instructions")

    def test_the_old_release_comparison_is_not_enough(self):
        def old(manifest, blobs):
            manifest["performance"]["artifacts"] = [
                a for a in manifest["performance"]["artifacts"] if a["kind"] != "perf-gate"]
            blobs.pop(PERF_GATE)
        with self.assertRaises(self.CHECKER.COMMON.ValidationError):
            self.CHECKER.validate_archive(self.write_zip(old), legacy.REVISION, legacy.TREE)

    def test_a_row_behind_xray_is_named_once_its_class_gates(self):
        def behind(row_id, value, limitations=None):
            def mutate(manifest, blobs):
                document = perf_gate(self.CHECKER)
                document["rows"][row_id]["xray"] = [value] * len(document["rows"][row_id]["xray"])
                v011_tests.put(manifest, blobs, PERF_GATE, json.dumps(document).encode())
                if limitations is not None:
                    v011_tests.put(manifest, blobs, LIMITATIONS, limitations)
            return self.write_zip(mutate)
        # Instructions on TCP streams gate: the row must be named in known-limitations.
        with self.assertRaisesRegex(self.CHECKER.COMMON.ValidationError,
                                    "does not name rows behind Xray-core: vmess-dl-instructions"):
            self.CHECKER.validate_archive(behind("vmess-dl-instructions", 90.0), legacy.REVISION, legacy.TREE)
        self.CHECKER.validate_archive(behind("vmess-dl-instructions", 90.0, ANDROID_GAPS + b"vmess-dl-instructions: slower\n"),
                              legacy.REVISION, legacy.TREE)
        # Throughput is still in mode record: such a row is only printed.
        self.assertEqual(self.contract["classes"]["throughput"]["mode"], "record")
        self.CHECKER.validate_archive(behind("vmess-dl-throughput", 110.0), legacy.REVISION, legacy.TREE)
        document = perf_gate(self.CHECKER)
        document["rows"]["vmess-dl-throughput"]["xray"] = [110.0] * len(document["rows"]["vmess-dl-throughput"]["xray"])
        self.assertEqual(self.CHECKER.GATE.evaluate(document, self.contract, None, None, require_release=True)["disclose"], [])
        contract = copy.deepcopy(self.contract)
        contract["classes"]["throughput"].update(mode="gate", floorPercent=5, capPercent=10)
        result = self.CHECKER.GATE.evaluate(document, contract, None, None, require_release=True)
        self.assertEqual(result["disclose"], ["vmess-dl-throughput"])


class PublishedArchiveTests(unittest.TestCase):
    def test_the_published_archive_still_validates(self):
        """0.13 moved the collector's contract; 0.12's copy keeps its bytes."""
        record = json.loads((legacy.ROOT / "docs/releases/v0.12.0-owner-decisions.json").read_text())
        V012.validate_archive(legacy.ROOT / "docs/releases/v0.12.0-device-evidence.zip",
                              record["candidateCommit"], record["candidateTree"])


if __name__ == "__main__":
    unittest.main()
