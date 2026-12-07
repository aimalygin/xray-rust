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
CONTRACT = json.loads(V012.CONTRACT.read_text())


def perf_gate(scope="release"):
    """A complete archive: every contract row, every engine, the minimum rounds."""
    rows = {}
    for row_id, row in V012.GATE.expand(CONTRACT).items():
        rounds = CONTRACT["minRounds"][row["family"]]
        rows[row_id] = {engine: [100.0] * rounds for engine in row["engines"]}
    return {"schemaVersion": 1, "scope": scope, "candidate": {"revision": legacy.REVISION, "tree": legacy.TREE},
            "contract_sha256": hashlib.sha256(V012.CONTRACT.read_bytes()).hexdigest(), "rows": rows}


class V012ReleaseEvidenceTests(unittest.TestCase):
    write_zip = legacy.V06ReleaseEvidenceTests.write_zip

    def evidence(self):
        manifest, blobs = v011_tests.V011ReleaseEvidenceTests.evidence(self)
        artifacts = manifest["performance"]["artifacts"]
        manifest["performance"]["artifacts"] = [a for a in artifacts if a["kind"] not in (
            "release-comparison", "protocol-comparisons")]
        for path in (v011_tests.COMPARISON, "performance/protocol-comparisons.txt"):
            blobs.pop(path)
        manifest["performance"]["measurements"] = [
            m for m in manifest["performance"]["measurements"] if m["id"] in V012.POLICY.measurement_comparisons]
        data = json.dumps(perf_gate()).encode()
        blobs[PERF_GATE] = data
        artifacts = manifest["performance"]["artifacts"]
        artifacts.append({"kind": "perf-gate", "path": PERF_GATE, "sha256": hashlib.sha256(data).hexdigest()})
        return manifest, blobs

    def reject_perf_gate(self, change, message, limitations=None):
        def mutate(manifest, blobs):
            document = perf_gate()
            change(document)
            v011_tests.put(manifest, blobs, PERF_GATE, json.dumps(document).encode())
            if limitations is not None:
                v011_tests.put(manifest, blobs, LIMITATIONS, limitations)
        with self.assertRaisesRegex(V012.COMMON.ValidationError, message):
            V012.validate_archive(self.write_zip(mutate), legacy.REVISION, legacy.TREE)

    def test_valid_exact_candidate(self):
        V012.validate_archive(self.write_zip(), legacy.REVISION, legacy.TREE)

    def test_a_diagnostic_archive_is_never_release_evidence(self):
        self.reject_perf_gate(lambda d: d.update(scope="diagnostic"), "never release evidence")

    def test_identity_and_contract(self):
        self.reject_perf_gate(lambda d: d["candidate"].update(revision="3" * 40), "candidate does not match")
        self.reject_perf_gate(lambda d: d.update(contract_sha256="0" * 64), "another contract")

    def test_a_missing_row_fails(self):
        self.reject_perf_gate(lambda d: d["rows"].pop("socks-dl-instructions"), "MISSING socks-dl-instructions")

    def test_the_old_release_comparison_is_not_enough(self):
        def old(manifest, blobs):
            manifest["performance"]["artifacts"] = [
                a for a in manifest["performance"]["artifacts"] if a["kind"] != "perf-gate"]
            blobs.pop(PERF_GATE)
        with self.assertRaises(V012.COMMON.ValidationError):
            V012.validate_archive(self.write_zip(old), legacy.REVISION, legacy.TREE)

    def test_rows_behind_xray_are_printed_until_their_class_gates(self):
        def behind(manifest, blobs):
            document = perf_gate()
            document["rows"]["vmess-dl-instructions"]["xray"] = [90.0] * 5
            v011_tests.put(manifest, blobs, PERF_GATE, json.dumps(document).encode())
        # Every class is in mode record until the first A/A campaign: nothing to disclose yet.
        V012.validate_archive(self.write_zip(behind), legacy.REVISION, legacy.TREE)
        contract = copy.deepcopy(CONTRACT)
        contract["classes"]["instr-stream"]["mode"] = "gate"
        document = perf_gate()
        document["rows"]["vmess-dl-instructions"]["xray"] = [90.0] * 5
        result = V012.GATE.evaluate(document, contract, None, None, require_release=True)
        self.assertEqual(result["disclose"], ["vmess-dl-instructions"])


if __name__ == "__main__":
    unittest.main()
