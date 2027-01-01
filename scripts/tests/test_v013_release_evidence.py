import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

from scripts.tests import test_v06_release_evidence as legacy
from scripts.tests import test_v012_release_evidence as v012_tests

SPEC = importlib.util.spec_from_file_location("v013_evidence", legacy.ROOT / "scripts/check-v013-release-evidence.py")
assert SPEC and SPEC.loader
V013 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V013)
RUN = v012_tests.RUN


class V013ReleaseEvidenceTests(v012_tests.V012ReleaseEvidenceTests):
    """Every check of 0.12's evidence, on 0.13's checker and contract."""
    CHECKER = V013

    def test_the_contract_names_this_release_and_its_predecessor(self):
        self.assertEqual(self.contract["release"], "0.13.1")
        record = json.loads((legacy.ROOT / "docs/releases/v0.13.0-owner-decisions.json").read_text())
        self.assertEqual(self.contract["builds"]["prev"], {
            "version": "0.13.0", "revision": record["candidateCommit"], "tree": record["candidateTree"]})
        old = json.loads(V013.V012.CONTRACT.read_text())
        self.assertEqual(self.contract["builds"]["anchor"], old["builds"]["anchor"])
        # What 0.12's A/A campaign set stays: classes, rows, ceilings.
        for key in ("minRounds", "classes", "protocols", "families", "rowOverrides"):
            self.assertEqual(self.contract[key], old[key], key)

    def test_the_collector_reads_this_contract_and_its_reference(self):
        self.assertEqual(RUN.release.CONTRACT, V013.CONTRACT)
        self.assertEqual(RUN.CONTRACT_PATH, V013.CONTRACT)
        self.assertEqual(RUN.bench.REFERENCE, self.contract["reference"]["commit"])

    def test_an_archive_of_the_previous_release_is_refused(self):
        archive = json.dumps(v012_tests.perf_gate(v012_tests.V012)).encode()
        with self.assertRaisesRegex(V013.COMMON.ValidationError, "another contract"):
            V013.validate_perf_gate(archive, legacy.REVISION, legacy.TREE, b"")

    def test_minor_13_selects_this_profile(self):
        def profile(version):
            result = subprocess.run(["bash", str(legacy.ROOT / "scripts/release-evidence-profile.sh"), version],
                                    capture_output=True, text=True)
            return result.returncode, result.stdout.strip()
        for version in ("0.13.0", "v0.13.0", "v0.13.0-rc.1", "0.13.12"):
            self.assertEqual(profile(version), (0, "v013"), version)
        self.assertEqual(profile("0.12.1"), (0, "v012"))
        for version in ("0.14.0", "0.130.0", "0.1.3", "0.13", "0.13.01", "1.13.0"):
            self.assertNotEqual(profile(version)[0], 0, version)

    def test_the_release_boundary_and_the_workflow_name_this_checker(self):
        dispatcher = (legacy.ROOT / "scripts/check-release-evidence.sh").read_text()
        self.assertIn('v013) python3 "$ROOT/scripts/check-v013-release-evidence.py" "$@" ;;', dispatcher)
        workflows = legacy.ROOT / ".github/workflows"
        previous = (workflows / "v012-release-evidence.yml").read_text()
        self.assertEqual((workflows / "v013-release-evidence.yml").read_text(),
                         previous.replace("v012", "v013").replace("v0.12", "v0.13"))


if __name__ == "__main__":
    unittest.main()
