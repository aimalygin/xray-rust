#!/usr/bin/env python3
"""Summarize candidate trials locally without addresses, process IDs or profile data."""
import json
import math
import os
from pathlib import Path
import re
import runpy
import statistics
import subprocess

root = Path(os.environ["CANDIDATE"])
phone = Path(os.environ["PHONE"])
out = Path(os.environ["REL"]) / "evidence/trials"
def git(*args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

rev = os.environ["REV"]
assert git("rev-parse", "HEAD") == rev and not git("status", "--porcelain")
assert git("remote", "get-url", "--push", "origin") == "https://github.com/aimalygin/xray-rust.git"
assert (phone / "results").is_dir()
out.mkdir(exist_ok=True)
summary = runpy.run_path(str(root / "scripts/summarize-v012-tun-trial.py"))
def export(name, data):
    (out / name).write_text(json.dumps(data, indent=2, allow_nan=False) + "\n")

settings = {(1500, 2), (1500, 6), (4000, 2), (4000, 6)}
sessions, failures, controls = [], [], []
for path in sorted((phone / "results/ios").glob("trial-*/attempt-*")):
    name = path.parent.name
    identity = name + "/" + path.name
    assert not any((path / "fixture" / f).exists() for f in ("v07-probe.json", "server.json"))
    file = path / "result.json"
    if not file.exists():
        failures.append({"session": identity, "reason": "no complete result"})
        continue
    log = json.loads(file.read_text())
    if log[-1].get("result") != "passed" or log[-1].get("event") != "complete":
        failures.append({"session": identity, "events": [
            {k: e[k] for k in ("event", "stage", "time", "code", "domain", "result", "footprint",
                                       "at", "latency", "dropped", "droppedPackets", "thermal", "seconds", "bytes") if k in e}
            for e in log if e["event"] in ("failure", "complete", "tun-sample", "tun-result", "tun-ping-failed", "tun-ready","sample")]})
        continue
    summary_file = path / "export.log"
    summary_file.write_text("".join("XRAY_V07_DEVICE " + json.dumps(e) + "\n" for e in log))
    info = summary["apple"](summary_file)
    info["session"] = identity
    info["profile"] = "VLESS REALITY XHTTP auto" if "reality" in name else (
        "VLESS TLS XHTTP H2 stream-one" if "fanout" in name else "VLESS TLS XHTTP H2 stream-up")
    info["sameRuntime"] = len({r["runtime"] for r in log if "runtime" in r}) == 1
    assert info["sameRuntime"]
    results = [e for e in log if e["event"] == "tun-result"]
    for row, stage in zip(info["rows"], results, strict=True):
        samples = [e for e in log if e.get("stage") == stage["stage"]]
        row.update(stage=stage["stage"], thermal=stage["thermal"], endFootprintBytes=stage["footprint"],
                   failedLatencyProbes=sum(e["event"] == "tun-ping-failed" for e in samples),
                   recoveryFootprintBytes=[e["footprint"] for e in samples if e["event"] == "sample"],
                   series=[{k: e.get(k) for k in ("at","latency","footprint","dropped")}
                           for e in samples if e["event"] == "tun-sample"])
        assert row["samples"] == len(row["series"])
    sessions.append(info)
for file in sorted((phone / "results").glob("trial-*-ping-*.txt")):
    raw = file.read_text().splitlines()
    times = [float(m.group(1)) for line in raw if (m := re.search(r"time=([0-9.]+) ms", line))]
    controls.append({"run":file.stem,"replies":len(times),"timeouts":sum("timeout" in l.lower() for l in raw),
                     "medianMs":statistics.median(times) if times else None,"maxMs":max(times,default=None)})
for path in sorted((phone / "results/android").glob("trial-*/attempt-*")):
    assert not any((path / "fixture" / f).exists() for f in ("v07-probe.json", "server.json"))
    for file in sorted((path / "data").glob("*.txt")):
        identity = path.parent.name + "/" + path.name + "/" + file.stem
        try:
            info = summary["android"](file)
        except (ValueError, OSError):
            failures.append({"session":identity, "reason":"incomplete or invalid samples"})
            continue
        info.update(session=identity, profile="VLESS TLS XHTTP H2 stream-up")
        sessions.append(info)
for platform, backend in [("ios","file-descriptor"), ("android","file-descriptor"), ("android","packet-pump")]:
    assert {(x["mtu"], x["workers"]) for x in sessions if x["platform"] == platform and
            x["backend"] == backend and x["profile"].endswith("stream-up")} == settings, (platform,backend)
for kind in ("REALITY", "stream-one"):
    batch = [x for x in sessions if kind in x["profile"]]
    assert len(batch) >= 3
    rows = [r for x in batch for r in x["rows"]]
    lat = sorted(s["latency"]*1000 for r in rows for s in r["series"])
    print(kind, "sessions", len(batch), "batches", len(rows), "speed median",
          statistics.median(r["mibPerSecond"] for r in rows), "latency N, median, p95, max, >1s",
          len(lat), statistics.median(lat), lat[math.ceil(.95*len(lat))-1], max(lat),
          sum(ms > 1000 for ms in lat), "probe failures",sum(x["pingFailures"] for x in batch),
          "peak MiB", max(x["lifetimePeakFootprintBytes"] or 0 for x in batch)/2**20)
export("measurements.json", {"candidateCommit":rev, "candidateTree":git("rev-parse","HEAD^{tree}"),
    "scope":"Private Wi-Fi. Synthetic iPhone REALITY. The affected Ookla profile was unavailable. Times in series are seconds from each stage start and seconds per fresh TCP exchange. Failed probes end that stage's monitor, so gaps are not zero latency.",
    "sessions":sessions, "incomplete":failures, "routerControl":controls})
print("sessions",len(sessions),"failures",len(failures),"drops",sum(x["dropped"] for x in sessions))
