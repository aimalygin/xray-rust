#!/usr/bin/env python3
"""Per run, case and backend: how long traffic took to pass after Wi-Fi came back, from events.jsonl and the probe's log."""
import json, re, sys
from pathlib import Path
for run in map(Path, sys.argv[1:]):
    ev = [json.loads(l) for l in (run / "device/events.jsonl").read_text().splitlines()]
    log = sorted({(float(m[1]), m[2]) for f in (run / "device").glob("logcat-*.log") for l in f.read_text(errors="replace").splitlines()
                  if (m := re.match(r"\s*(\d+\.\d+)\s.*?XrayDevice(?:Gate|Probe): (.*)", l))})
    print("==", run.parent.name, run.name)
    start = ev[0]["hostTime"]
    for e in ev:
        if e["kind"] == "case-fail": print("  FAIL", e["case"], e["backend"], e["error"][:200])
        if e["kind"] == "wifi-drop":
            back = [t for t, x in log if "rebind-requested" in x and start <= t <= e["hostTime"]]
            t0 = back[-1] if back else None
            res = [(t, x) for t, x in log if t0 and t0 <= t <= e["hostTime"] and "kind=" in x]
            first = {k: next((round(t - t0, 1) for t, x in res if f"kind={k} result=passed" in x), None) for k in ("http", "udp")}
            lost = sum("result=failed" in x for t, x in res)
            settled = max([round(t - t0, 1) for t, x in res if "result=failed" in x], default=0)
            print(f"  {e['case']:14}{e['backend']:16}{e['drop']:11} first tcp {first['http']} udp {first['udp']} | failed after network {lost}, last at {settled} | rebinds {e['rebindRequests']} same runtime {e['sameRuntime']}")
        if e["kind"] in ("wifi-drop",): start = e["hostTime"]
