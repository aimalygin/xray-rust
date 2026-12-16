#!/usr/bin/env python3
"""Drive the two isolated .v012trial apps. Never allow traffic from other apps into the test."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import time

spec = importlib.util.spec_from_file_location(
    "matrix", Path(__file__).with_name("run-v09-android-device-matrix.py"))
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


def private_file(device, package, name, content):
    device.shell("run-as", package, "mkdir", "-p", "no_backup")
    device.shell("run-as", package, "sh", "-c", "cat > no_backup/" + name, data=content.encode())


def run(device, backend, setting, port, destination):
    stem = destination / f"{backend}-{setting}"
    print(stem.name, flush=True)
    private_file(device, device.host, "v012-samples", "")
    private_file(device, device.host, "v012-trial", setting)
    private_file(device, device.probe, "v012-results", "")
    private_file(device, device.probe, "v012-port", str(port))
    try:
        device.command(device.host, "connect", ("--es", "tun-backend", backend, "--ez", "probe-only", "true"))
        status = device.wait(device.host, lambda s: s.get("state") in ("running", "failed", "fatal"), 120)
        if status.get("state") != "running" or status.get("detail") != "probe-only":
            raise RuntimeError("expected probe-only tunnel: " + str(status))
        time.sleep(3)
        device.command(device.probe, "tun-trial")
        deadline = time.monotonic() + 340
        while time.monotonic() < deadline:
            time.sleep(2)
            result = device.shell("run-as", device.probe, "cat", "no_backup/v012-results")
            if "failed" in result or "complete" in result:
                break
        stem.with_suffix(".txt").write_text(result)
        print(result.strip(), flush=True)
        if not result.strip().endswith("complete"):
            raise RuntimeError("incomplete transfer")
    finally:
        try:
            samples = device.shell("run-as", device.host, "cat", "no_backup/v012-samples")
            stem.with_suffix(".csv").write_text(samples)
        finally:
            device.stop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--backend", choices=matrix.BACKENDS, action="append")
    parser.add_argument("--setting", choices=("1500-6", "4000-2", "1500-2", "4000-6"), action="append")
    args = parser.parse_args()
    envelope = json.loads(args.fixture.read_text())
    case, = envelope["cases"]
    if case["label"] != "xhttp-h2":
        raise ValueError("requires the XHTTP H2 TUN fixture")
    args.output.mkdir(mode=0o700)
    device = matrix.Device(os.environ["ANDROID_SERIAL"], os.getenv("ADB", "adb"),
                           ".v012trial", args.output / "events.jsonl")
    device.grant_notifications()
    device.install(case, False)
    for backend in args.backend or matrix.BACKENDS:
        for setting in args.setting or ["1500-6", "4000-2", "1500-2", "4000-6"]:
            run(device, backend, setting, envelope["tcpPort"], args.output)


if __name__ == "__main__":
    main()
