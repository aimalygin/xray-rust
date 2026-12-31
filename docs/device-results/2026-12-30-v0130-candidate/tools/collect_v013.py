#!/usr/bin/env python3
"""Collect the runs outside the archive's contract: load trials, upload bursts, the Safari page and held downloads."""
import json, os
from pathlib import Path
R = Path(os.environ["REL"]); I = R / "phones/results/ios"; J = R / "phones/results"
def rows(run):
    f = I / run / "attempt-1/result.json"
    return json.loads(f.read_text()) if f.exists() else []
def pick(row, *keys):
    return {k: row[k] for k in keys if k in row}
def server(run):
    import re
    return "Xray-core v" + re.search(r"Xray (\d+\.\d+\.\d+)", (I / run / "attempt-1/fixture/server.log").read_text(errors="replace"))[1]
def stage(row):
    return {**pick(row, "stage", "bytes", "seconds", "idle", "footprint", "thermal", "dropped"),
            "lifetimePeakFootprint": row.get("after", {}).get("peakFootprint")}
trials = {run: {"stages": [stage(x) for x in rows(run) if x["event"] == "tun-result"],
                "samples": [pick(x, "stage", "at", "latency", "footprint", "dropped") for x in rows(run) if x["event"] == "tun-sample"],
                "failedPings": sum(x["event"] == "tun-ping-failed" for x in rows(run)), "result": rows(run)[-1].get("result")}
          for run in ("trial-tls-1500-6", "trial-tls-fanout-1500-6", "wgtrial-1500-6", "wgtrial-fanout-1500-6")}
def bursts(label, name, runs, core):
    out = []
    for i in runs:
        flows = [json.loads(l) for l in (J / f"{label}-{name}-{i}.jsonl").read_text().splitlines()]
        out.append({"core": core, "server": "slow reader" if label == "slow" else "fast reader", "launch": i,
                    "burstSeconds": [round(x["seconds"], 3) for x in rows(f"{label}-{name}-{i}") if x["event"] == "tun-result"],
                    "peakFootprint": max(x["after"].get("peakFootprint", 0) for x in rows(f"{label}-{name}-{i}") if x["event"] == "tun-result"),
                    "serverPausesOver2400ms": [{"flow": f["flow"], "byte": g[0], "seconds": g[1]} for f in flows for g in f["gaps"] if g[1] > 2.4]})
    return out
page = [json.loads(l) for l in (I / "page-check/attempt-1/page.jsonl").read_text().splitlines()]
dns = [r for r in page if r["event"] == "dns"]
held = {}
for run in sorted(p.name for p in I.glob("diag-hold*")):
    held[run.removeprefix("diag-")] = {"core": "0.12.0" if "012" in run else "0.13.0",
        "events": [pick(x, "event", "flow", "at", "latency", "seconds", "ok", "footprint", "peak", "dropped", "sameRuntime")
                   for x in rows(run) if x["event"].startswith("hold-")]}
data = {"scope": "Private Wi-Fi, one iPhone, VLESS TLS XHTTP H2 unless a name says wg. Load trials and the page ran the candidate's "
                 "application. Bursts and held downloads ran test applications around the same core or 0.12.0's; the recorded 0.13.0 "
                 "bursts also wrote packet headers to a file. The slow reader is a test server made to read slowly. singleBursts has one burst "
                 "of 64 uploads per session, all on the 0.13.0 core. The diag-tls-pcap sessions used the packet-recording build and are not "
                 "among the 15 sessions of the report. androidWifiDrops is the Samsung under the Device Gate application, with several "
                 "protocols. Times are seconds, sizes are bytes.",
        "loadTrials": trials,
        "uploadBursts": bursts("burst", "pcap", (1, 2, 3, 4), "0.13.0") + bursts("burst", "v0120", (1, 2, 3), "0.12.0")
                        + bursts("slow", "pcap", (1,), "0.13.0") + bursts("slow", "v0120", (1,), "0.12.0"),
        "singleBursts": {run: [{"seconds": round(x["seconds"], 3), "lifetimePeakFootprint": x["after"]["peakFootprint"],
                                "server": server(run)} for x in rows(run) if x["event"] == "tun-result" and "up-64" in x["stage"]]
                         for run in sorted(p.name for p in I.iterdir()) if run.startswith(("repro-", "diag-tls", "trial-tls-1500-6", "slow-cand"))},
        "page": {"report": next(r["report"] for r in page if r["event"] == "report"), "upstreamQueries": len(dns),
                 "upstreamNames": len({r["name"] for r in dns}), "mostAtOnce": max(r["most"] for r in dns)},
        "heldDownloads": held}
def managed(n):
    r = [json.loads(l) for l in (I / f"page-managed-{n}/attempt-1/page.jsonl").read_text().splitlines()]
    q = [x for x in r if x["event"] == "dns"]
    return {"names": n, "burst": next(x["report"]["burst"] for x in r if x["event"] == "report"), "upstreamQueries": len(q),
            "mostAtOnce": max(x["most"] for x in q)}
data["dnsBurstsWithoutDnsOutbound"] = [managed(n) for n in (40, 50, 60)]
# Wi-Fi off and on under a running VPN on the Samsung. Not wifi-cellular-wifi: the phone has no cellular service.
# Times are seconds on the phone's clock since the application reported the new network to the core.
def wifi_drops(run):
    import re
    ev = [json.loads(l) for l in (run / "device/events.jsonl").read_text().splitlines()]
    log = sorted({(float(m[1]), m[2]) for f in (run / "device").glob("logcat-*.log")
                  for l in f.read_text(errors="replace").splitlines()
                  if (m := re.match(r"\s*(\d+\.\d+)\s.*?XrayDevice(?:Gate|Probe): (.*)", l))})
    out, start = [], ev[0]["hostTime"]
    for e in ev:
        if e["kind"] == "case-fail":
            out.append(pick(e, "case", "backend", "error"))
        if e["kind"] != "wifi-drop":
            continue
        back = [t for t, x in log if "rebind-requested" in x and start <= t <= e["hostTime"]][-1]
        seen = [(round(t - back, 1), x) for t, x in log if back <= t <= e["hostTime"] and "kind=" in x]
        out.append({**pick(e, "case", "backend", "drop", "offSeconds", "sameRuntime", "rebindRequests", "changeErrors",
                           "fatalTunErrors", "passedWhileOff"),
                    **{"first" + k.capitalize(): min(t for t, x in seen if f"kind={k} result=passed" in x) for k in ("http", "udp")},
                    "failedAfterNetwork": [t for t, x in seen if "result=failed" in x]})
        start = e["hostTime"]
    return out
extra = J / "android-extra"
# The fixture prints this once it has started both services again and seen them active.
data["remoteTestServicesRestored"] = {run: "restored both test services" in (J / run / "attempt-1/fixture.log").read_text(errors="replace")
    for run in ("ios/ios-wan-reality", "ios/ios-wan-hysteria2", "ios/ios-wan-xhttp-h3", "ios/ios-wan-wireguard-idle", "ios/ios-xicmp",
                "android/android-xicmp")}
data["androidWifiDrops"] = {"0.13.0": wifi_drops(extra / "pools/attempt-1") + wifi_drops(extra / "datagram/attempt-1"),
                            "0.12.0": wifi_drops(extra / "v0120/attempt-1")}
data["page"]["report"].pop("agent", None)
(R / "evidence/trials/measurements.json").write_text(json.dumps(data, indent=1) + "\n")
print({k: (len(v) if hasattr(v, "__len__") else v) for k, v in data.items()}, data["singleBursts"])
