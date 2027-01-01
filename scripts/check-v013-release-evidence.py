#!/usr/bin/env python3
"""Validate v0.13 evidence; prior release exceptions never satisfy this gate.

v0.12's checks (check-v012-release-evidence.py) against 0.13's contract,
scripts/perf-gate-contract.json: the previous release is the published v0.13.0
(for 0.13.0 it was v0.12.0) and the reference client is Xray-core v26.12.22. The device part is still
v0.11's (docs/v013-release-evidence.md).
"""
import importlib.util
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("v012_evidence", ROOT / "scripts" / "check-v012-release-evidence.py")
assert SPEC and SPEC.loader
V012 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V012)
COMMON, GATE = V012.COMMON, V012.GATE
CONTRACT = ROOT / "scripts" / "perf-gate-contract.json"


class V013Policy(V012.V012Policy):
    label = "v0.13"


POLICY = V013Policy()


def check_identity(archive, revision: str, tree: str) -> None:
    """run-perf-gate.py calls this on its own release archive before it writes it."""
    V012.check_identity(archive, revision, tree, CONTRACT)


def validate_perf_gate(data: bytes, revision: str, tree: str, limitations: bytes) -> dict:
    return V012.validate_perf_gate(data, revision, tree, limitations, CONTRACT)


def validate_archive(path: Path, revision: str, tree: str) -> None:
    V012.validate_archive(path, revision, tree, POLICY, CONTRACT)


def main() -> int:
    if len(sys.argv) != 4:
        print(f"usage: {sys.argv[0]} <evidence.zip> <expected-revision> <expected-tree>", file=sys.stderr)
        return 2
    try:
        validate_archive(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (OSError, ValueError, COMMON.ValidationError, zipfile.BadZipFile) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"v0.13 evidence validated for {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
