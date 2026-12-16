#!/usr/bin/env python3
"""Turn a completed phone trial into shareable measurements without device or runtime identifiers."""
import argparse
import csv
import json
import math
from pathlib import Path
import statistics

MIB = 1024 * 1024


def measurement(direction, flows, count, seconds, cpu_ms, **extra):
    if not all(math.isfinite(v) and v > 0 for v in (seconds, count, cpu_ms)):
        raise ValueError("invalid timing or byte count")
    return dict(direction=direction, flows=flows, bytes=count, seconds=seconds,
                mibPerSecond=round(count / MIB / seconds, 3),
                cpuMsPerGiB=round(cpu_ms * 1024 * MIB / count), **extra)


def android(path):
    lines = path.read_text().splitlines()
    if len(lines) != 5 or lines[0] != "started" or lines[-1] != "complete":
        raise ValueError("incomplete Android trial")
    with path.with_suffix(".csv").open() as source:
        samples = [list(map(int, row)) for row in csv.reader(source)]
    if not samples or any(len(row) != 10 for row in samples):
        raise ValueError("missing or malformed service samples")
    backend, mtu, workers = path.stem.rsplit("-", 2)
    if backend not in ("file-descriptor", "packet-pump"):
        raise ValueError("unknown backend")
    for sample in samples:
        if sample[1] != samples[0][1] or sample[4:6] != [int(mtu), int(workers)]:
            raise ValueError("process or settings changed")
    for a, b in zip(samples, samples[1:]):
        if b[0] <= a[0] or b[2] < a[2] or b[6] < a[6]:
            raise ValueError("clock or counter reset")
    if (samples[-1][8] > 0) != (backend == "file-descriptor"):
        raise ValueError("TUN read calls disagree with the selected backend")

    def cpu_at(timestamp):
        for a, b in zip(samples, samples[1:]):
            if a[0] <= timestamp <= b[0]:
                if b[0] - a[0] > 1000:
                    raise ValueError("gap at transfer boundary")
                return a[2] + (b[2] - a[2]) * (timestamp - a[0]) / (b[0] - a[0])
        raise ValueError("transfer outside sample interval")

    rows = []
    for line, expected in zip(lines[1:-1], [("up", 1), ("up", 64), ("down", 8)]):
        direction, flows, start, end = line.split(",")
        if (direction, int(flows)) != expected:
            raise ValueError("unexpected transfer order")
        start, end = int(start), int(end)
        rows.append(measurement(direction, int(flows), 32 * MIB, (end - start) / 1000,
                                cpu_at(end) - cpu_at(start)))
    return dict(platform="android", backend=backend, mtu=int(mtu), workers=int(workers),
                sampledPeakRssBytes=max(s[3] for s in samples), dropped=samples[-1][-1], rows=rows)


def apple(path):
    prefix = "XRAY_V07_DEVICE "
    events = [json.loads(line[len(prefix):]) for line in path.read_text().splitlines() if line.startswith(prefix)]
    if not events or events[-1]["event"] != "complete" or events[-1]["result"] != "passed":
        raise ValueError("incomplete iOS trial")
    ready, = [e for e in events if e["event"] == "tun-ready"]
    mtu, workers = map(int, ready["trial"].split("-"))
    rows = []
    results = [e for e in events if e["event"] == "tun-result"]
    specs = [("down", 96)] * 3 if len(results) == 3 else [("up", 1), ("up", 64)] + [("down", 8)] * 3
    if len(specs) != len(results):
        raise ValueError("missing transfer")
    for index, (result, (direction, flows)) in enumerate(zip(results, specs)):
        stage = f"{mtu}-{workers}-{index}-{direction}-{flows}"
        if result["stage"] != stage or result["bytes"] != (96 if flows == 96 else 32) * MIB:
            raise ValueError("unexpected stage or byte count")
        before, after = result["before"], result["after"]
        for snapshot in (before, after):
            if (snapshot["mtu"], snapshot["workers"], snapshot["pid"]) != (mtu, workers, ready["values"]["pid"]):
                raise ValueError("process or settings changed")
        cpu = sum(after[k] - before[k] for k in ("userSeconds", "systemSeconds"))
        latency = [e["latency"] * 1000 for e in events if e["event"] == "tun-sample" and e["stage"] == stage]
        rows.append(measurement(direction, flows, result["bytes"], result["seconds"], cpu * 1000,
                                idleMs=round(result["idle"] * 1000, 2), samples=len(latency),
                                loadedMedianMs=round(statistics.median(latency), 2) if latency else None,
                                loadedMaxMs=round(max(latency), 2) if latency else None))
    return dict(platform="ios", backend="file-descriptor", mtu=mtu, workers=workers,
                sampledPeakFootprintBytes=max(e.get("footprint", 0) for e in events),
                lifetimePeakFootprintBytes=results[-1]["after"].get("peakFootprint") or None,
                pingFailures=sum(e["event"] == "tun-ping-failed" for e in events),
                dropped=results[-1]["dropped"], rows=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    results = []
    for path in args.files:
        try:
            results.append((apple if path.suffix == ".log" else android)(path))
        except (ValueError, KeyError, OSError) as exc:
            parser.error(f"{path.name}: {exc}")
    print(json.dumps(results, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
