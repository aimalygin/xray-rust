#!/usr/bin/env python3
"""Write the 0.13.0 report from the measured files. Text that needs the Samsung or the page check stays in {{MARKS}}."""
import json, os, statistics as st, subprocess, sys
from pathlib import Path
R = Path(os.environ["REL"]); E = R / "evidence"; med = lambda v: st.median(v)
sums = dict(reversed(l.split()) for l in (R / "phones/phone-SHA256SUMS").read_text().splitlines())
builds = {n: json.loads((R / f"perf/build/{n}.json").read_text())["sha256"] for n in ("cand", "harness", "anchor", "prev")}
run = json.loads((R / "perf/release/manifest.json").read_text())
gate = json.loads((R / "perf/release/perf-gate.json").read_text())["rows"]
sys.path.insert(0, str(R / "candidate/scripts"))
out = subprocess.run([sys.executable, "scripts/check-perf-gate.py", str(R / "perf/release/perf-gate.json")], cwd=R / "candidate",
                     capture_output=True, text=True).stdout
gated = [l.split()[1].rstrip(":") for l in out.splitlines() if l.startswith("DISCLOSE")]
recorded = [l.split()[2].rstrip(":") for l in out.splitlines() if l.startswith("would DISCLOSE")]
def unit(row):
    return "Minstr/GiB" if "instructions" in row else "MiB/s" if "throughput" in row else "µs" if "latency" in row else "KiB"
def table(rows):
    lines = ["| Row | Candidate median | Xray-core median | Unit | Paired candidate / Xray-core |", "| --- | ---: | ---: | --- | ---: |"]
    for row in rows:
        c, x = gate[row]["cand"], gate[row]["xray"]
        paired = med([a / b for a, b in zip(c, x)])
        lines.append(f"| `{row}` | {med(c):.5g} | {med(x):.5g} | {unit(row)} | {paired:.2%} |")
    return "\n".join(lines)
features = json.loads((R / "perf/features/performance.json").read_text())["measurements"]
frows = "\n".join(f"| `{m['id']}` | {med(m['samples']):.5g} | {'≥' if m['comparison'] == 'at-least' else '≤'} {m['threshold']:.5g} | {m['unit']} |" for m in features)
hashes = "\n".join([f"| `{k}` | `{v}` |" for k, v in sorted(sums.items())] + [f"| {k} | `{v}` |" for k, v in builds.items()]
                   + [f"| Xray-core `v26.12.22`, macOS | `{run['reference_sha256']}` |",
                      "| Xray-core `v26.12.22`, Linux, for the remote server | `" + __import__("hashlib").sha256((R / "references/xray-linux-amd64").read_bytes()).hexdigest() + "` |",
                      "| Xray-core `v26.11.9`, for `xmc` and three upload sessions | `" + subprocess.run(["shasum", "-a", "256", str(R / "references/xray-v26.11.9")], capture_output=True, text=True).stdout.split()[0] + "` |"])
aa = {r: abs(med(v["copy"]) / med(v["cand"]) - 1) for r, v in gate.items() if "copy" in v and r.endswith("instructions")}
worst = max(aa, key=aa.get)
for name, label in {"cand": "Candidate's command-line client (`cand`), macOS", "harness": "Candidate's `xray-bench` (`harness`), macOS",
                    "anchor": "v0.9.0 client (`anchor`), macOS", "prev": "v0.12.0 client (`prev`), macOS"}.items():
    assert hashes.count(f"| {name} |") == 1, name
    hashes = hashes.replace(f"| {name} |", f"| {label} |")
text = (E / "report/README.template.md").read_text()
for mark, value in {"HASHES": hashes, "GATED": table(gated), "RECORDED": table(recorded), "FEATURES": frows,
                    "MINUTES": str(round((run["finished_unix"] - run["started_unix"]) / 60)), "DISCARDED": str(run["discarded_attempts"]),
                    "AA": f"`{worst}`, {aa[worst]:.2%}"}.items():
    text = text.replace("{{" + mark + "}}", value)
(E / "report/README.md").write_text(text)
print("gated behind:", gated, "| recorded behind:", len(recorded), "| worst A/A", worst, round(aa[worst] * 100, 2), "| marks left:", sorted(set(__import__("re").findall(r"\{\{[A-Z_]+\}\}", text))))
