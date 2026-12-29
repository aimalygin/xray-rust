#!/usr/bin/env python3
"""Validate v0.12 evidence; prior release exceptions never satisfy this gate.

The device part is v0.11's contract until the 0.12 release page sets its own
scenarios. The performance part replaces 0.11's release comparison and its
three measurements against Xray-core with the "perf-gate" artifact: the
archive run-perf-gate.py writes, judged here with the repository's contract
and exceptions (scripts/perf-gate-contract-v012.json, 0.12's own copy, and
perf-gate-exceptions.json), never with numbers carried by the archive. It must be a release-scope run of
this candidate against this contract, and every row behind the Xray-core
client must be named in known-limitations.
"""
import hashlib
import importlib.util
import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    assert spec and spec.loader
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


V011 = module("v011_evidence", "check-v011-release-evidence.py")
GATE = module("check_perf_gate", "check-perf-gate.py")
COMMON = V011.COMMON
# The archive names the SHA-256 of the contract it was collected against, so
# this copy keeps the bytes of the v0.12.0 tag. The collector reads the
# current release's perf-gate-contract.json.
CONTRACT = ROOT / "scripts" / "perf-gate-contract-v012.json"
EXCEPTIONS = ROOT / "scripts" / "perf-gate-exceptions.json"
MAX_PERF_GATE_BYTES = 4 * 1024 * 1024


class V012Policy(V011.V011Policy):
    label = "v0.12"
    performance_artifacts = COMMON.REQUIRED_PERFORMANCE_ARTIFACTS | {"known-limitations", "perf-gate"}
    measurement_comparisons = COMMON.MEASUREMENT_COMPARISONS


POLICY = V012Policy()


SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")


def check_identity(archive, revision: str, tree: str, contract_path: Path = CONTRACT) -> None:
    """The archive's fields and identity: this candidate, this contract, and
    the engines the contract names. run-perf-gate.py calls this on its own
    release archive before it writes it."""
    archive = COMMON.require_object(archive, "perf-gate")
    COMMON.require_fields(archive, {"schemaVersion", "scope", "candidate", "contract_sha256", "engines", "rows"},
                          "perf-gate")
    if type(archive["schemaVersion"]) is not int or archive["schemaVersion"] != 1:
        COMMON.fail("perf-gate.schemaVersion must be 1")
    if archive["scope"] != "release":
        COMMON.fail("perf-gate: a diagnostic archive is never release evidence")
    if archive["candidate"] != {"revision": revision, "tree": tree}:
        COMMON.fail("perf-gate.candidate does not match the release commit and tree")
    if archive["contract_sha256"] != hashlib.sha256(contract_path.read_bytes()).hexdigest():
        COMMON.fail("perf-gate was collected against another contract")
    contract = json.loads(contract_path.read_text())
    engines = COMMON.require_object(archive["engines"], "perf-gate.engines")
    if set(engines) != set(GATE.ENGINES):
        COMMON.fail(f"perf-gate.engines must be exactly {sorted(GATE.ENGINES)}")
    for name, engine in engines.items():
        label = f"perf-gate.engines.{name}"
        engine = COMMON.require_object(engine, label)
        COMMON.require_fields(engine, {"commit", "sha256"}, label)
        if not isinstance(engine["commit"], str) or not COMMIT.match(engine["commit"]):
            COMMON.fail(f"{label}.commit must be a full commit id")
        if not isinstance(engine["sha256"], str) or not SHA256.match(engine["sha256"]):
            COMMON.fail(f"{label}.sha256 must be a SHA-256")
    expected = {"cand": revision, "copy": revision, "anchor": contract["builds"]["anchor"]["revision"],
                "prev": contract["builds"]["prev"]["revision"], "xray": contract["reference"]["commit"]}
    for name, commit in expected.items():
        if engines[name]["commit"] != commit:
            COMMON.fail(f"perf-gate.engines.{name} is not built from {commit}")
    if engines["copy"]["sha256"] != engines["cand"]["sha256"]:
        COMMON.fail("perf-gate.engines.copy is not a byte-identical copy of the candidate")
    if len({engines[name]["sha256"] for name in ("cand", "anchor", "prev", "xray")}) != 4:
        COMMON.fail("perf-gate.engines name the same binary twice")


def validate_perf_gate(data: bytes, revision: str, tree: str, limitations: bytes,
                       contract_path: Path = CONTRACT) -> dict:
    if len(data) > MAX_PERF_GATE_BYTES:
        COMMON.fail("perf-gate exceeds 4 MiB")
    try:
        archive = json.loads(data, object_pairs_hook=COMMON.reject_duplicate_keys,
                             parse_constant=GATE.reject_constant)
    except (UnicodeDecodeError, ValueError) as error:
        COMMON.fail(f"invalid perf-gate: {error}")
    check_identity(archive, revision, tree, contract_path)
    try:
        limitations.decode()
    except UnicodeDecodeError:
        COMMON.fail("known-limitations must be UTF-8 text")
    with tempfile.TemporaryDirectory() as directory:
        known = Path(directory) / "known-limitations.txt"
        known.write_bytes(limitations)
        try:
            result = GATE.evaluate(archive, json.loads(contract_path.read_text()), EXCEPTIONS, known,
                                   require_release=True)
        except GATE.GateError as error:
            COMMON.fail(f"perf-gate: {error}")
    if result["failed"]:
        COMMON.fail("perf-gate: " + "; ".join(v["message"] for v in result["failed"][:5]))
    if result["stale_fails"]:
        COMMON.fail("perf-gate: stale exceptions: " + ", ".join(result["stale_exceptions"]))
    if result["undisclosed"]:
        COMMON.fail("known-limitations does not name rows behind Xray-core: " + ", ".join(result["undisclosed"]))
    return result


def validate_archive(path: Path, revision: str, tree: str, policy=POLICY, contract_path: Path = CONTRACT) -> None:
    COMMON.validate_archive(path, revision, tree, policy)
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        paths = {item["kind"]: item["path"] for item in manifest["performance"]["artifacts"]}
        limitations = archive.read(paths["known-limitations"])
        validate_perf_gate(archive.read(paths["perf-gate"]), revision, tree, limitations, contract_path)

    # The device policy permits omitting network changes on Android. A
    # transition measured on only one backend is still missing on the other.
    skipped = {
        transition
        for device in manifest["devices"] if device["platform"] == "android"
        for scenario in device["scenarios"]
        for transition in policy.transitions(scenario["id"]) - set(scenario["transitions"])
    }
    if skipped:
        words = set(re.findall(r"[a-z0-9_-]+", limitations.decode().lower()))
        missing = (skipped | {"android"}) - words
        if missing:
            COMMON.fail("known-limitations must disclose skipped Android transitions: "
                        + ", ".join(sorted(missing)))


def main() -> int:
    if len(sys.argv) != 4:
        print(f"usage: {sys.argv[0]} <evidence.zip> <expected-revision> <expected-tree>", file=sys.stderr)
        return 2
    try:
        validate_archive(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (OSError, ValueError, COMMON.ValidationError, zipfile.BadZipFile) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"v0.12 evidence validated for {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
