#!/usr/bin/env python3
"""Collect the T family of the v012 performance contract and judge it.

    run-perf-gate.py --campaign DIR --reference XRAY --output NEW_DIR [--build]
                     [--protocol P ...] [--traffic T ...] [--rounds N] [--smoke]

Five engines run every case on one SOCKS flow, in an order that rotates every
round: cand (the candidate), copy (a clone of the candidate's binary, the A/A
control), anchor (a build of v0.9.0), prev (a build of v0.11.0) and xray (the
pinned Xray-core client). The campaign directory holds bin/NAME and
build/NAME.json from build-isolated-release.py for cand, anchor, prev and
harness (the candidate's xray-bench); --build makes the missing ones, one
temporary build directory at a time. Every round starts a fresh pinned
Xray-core server with fresh keys that carries every compared protocol (the
release comparison's fixture plus VLESS over WebSocket and gRPC with TLS).

The harness reads the client's exact counters around the transfer window
(`"counters": true`); this script turns them into the contract's metrics and
writes perf-gate.json, then runs check-perf-gate.py on it. A run that covers
less than the whole contract, or uses --smoke, is written with the scope
"diagnostic": the checker judges the rows that are there and never treats
the archive as release evidence. The M family (memory) is not collected yet.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


gate = module("check_perf_gate", "check-perf-gate.py")
v011 = module("v011_comparison", "run-v011-release-comparison.py")
collector = v011.collector
comparison, bench, followup = collector.comparison, collector.bench, collector.followup

BUILDS = ("cand", "anchor", "prev", "harness")
ENGINES = ("cand", "copy", "anchor", "prev", "xray")
# traffic -> the contract families it yields.
TRAFFIC = {"download": ("dl-instructions", "dl-throughput"),
           "upload": ("ul-instructions", "ul-throughput"),
           "full-duplex": ("fd-throughput", "fd-peak-footprint", "fd-instructions"),
           "tcp-latency": ("lat-p95",),
           "udp": ("udp-instructions",)}
EXTRA = ("vless-ws-tls", "vless-grpc-tls")
REFERENCE_WIREGUARD = ["10.44.0.3/32", "fd44::3/128"]


def campaign_builds(campaign, contract, build):
    """The isolated builds, made if asked; anchor and prev must be the
    contract's tags, the harness the candidate's commit."""
    revs = {"cand": "HEAD", "harness": "HEAD", "anchor": contract["builds"]["anchor"]["revision"],
            "prev": contract["builds"]["prev"]["revision"]}
    found = {}
    for name in BUILDS:
        if build and not (campaign / "build" / (name + ".json")).exists():
            extra = ["--package", "xray-bench", "--binary", "xray-bench"] if name == "harness" else []
            subprocess.run([sys.executable, str(ROOT / "scripts/build-isolated-release.py"), "--rev", revs[name],
                            "--name", name, "--campaign", str(campaign), *extra], check=True)
        found[name] = collector.build(campaign, name)
    for name in ("anchor", "prev"):
        want = contract["builds"][name]
        if (found[name]["commit"], found[name]["tree"]) != (want["revision"], want["tree"]):
            raise ValueError(f"{name} is not the published v{want['version']} revision and tree")
    if found["harness"]["commit"] != found["cand"]["commit"]:
        raise ValueError("the harness must be built from the candidate's commit")
    copy_path = campaign / "bin" / "copy"
    if not copy_path.exists():
        # An APFS clone where available: a separate file with identical bytes.
        subprocess.run(["cp", "-c", str(Path(found["cand"]["path"])), str(copy_path)], check=False)
        if not copy_path.exists():
            shutil.copy2(found["cand"]["path"], copy_path)
    if bench.sha(copy_path) != found["cand"]["sha256"]:
        raise ValueError("the A/A copy differs from the candidate")
    found["copy"] = {**found["cand"], "path": str(copy_path.resolve())}
    return found


def extra_configs(protocol, directory, port):
    """VLESS over WebSocket or gRPC, both with pinned TLS, as the stream review's
    driver configured them."""
    directory.mkdir(mode=0o700)
    certificates, pin = comparison.certificate(directory, "v012-benchmark.test")
    alpn = ["http/1.1"] if protocol == "vless-ws-tls" else ["h2"]
    if protocol == "vless-ws-tls":
        network = {"network": "ws", "wsSettings": {"path": "/bench"}}
    else:
        network = {"network": "grpc", "grpcSettings": {"serviceName": "bench"}}
    stream = {**network, "security": "tls", "tlsSettings": {
        "serverName": "v012-benchmark.test", "fingerprint": "chrome", "alpn": alpn, "pinnedPeerCertSha256": pin}}
    server_stream = {**copy.deepcopy(network), "security": "tls",
                     "tlsSettings": {"alpn": alpn, "certificates": certificates}}
    client = {"outbounds": [{"protocol": "vless", "settings": {"vnext": [{
        "address": "127.0.0.1", "port": port, "users": [{"id": bench.UUID, "encryption": "none"}]}]},
        "streamSettings": stream}]}
    inbound = {"protocol": "vless", "listen": "127.0.0.1", "port": port,
               "settings": {"clients": [{"id": bench.UUID}], "decryption": "none"}, "streamSettings": server_stream}
    return client, inbound


def write_server(directory):
    """The release comparison's server and clients, with the two transports
    added, and a WireGuard peer of the Xray-core client's own (a WireGuard
    server refuses an initiation whose TAI64N stamp is not newer than the
    peer's last, and Xray-core stamps 27 s behind our stack)."""
    server, configs = v011.write_server(directory)
    for protocol in EXTRA:
        client, inbound = extra_configs(protocol, directory / protocol, bench.port())
        server["inbounds"].append(inbound)
        configs[protocol] = client
    wireguard = configs["wireguard"]
    secret, public = comparison.wireguard_keypair(directory / "reference-wg.pem")
    inbound = next(i for i in server["inbounds"] if i["protocol"] == "wireguard")
    peers = inbound["settings"]["peers"]
    peers.append({**peers[0], "publicKey": public, "allowedIPs": REFERENCE_WIREGUARD})
    reference = copy.deepcopy(wireguard["outbounds"][0])
    reference["settings"].update(secretKey=secret, address=REFERENCE_WIREGUARD)
    wireguard[comparison.REFERENCE_OUTBOUNDS] = [reference]
    return server, configs


# The release comparison's fixture context manager serves this fixture.
collector.write_server = write_server
collector.PROTOCOLS = set(v011.policy.COMPARISON_CARRIERS) | set(EXTRA)


def iterations(protocol, traffic, smoke):
    if smoke:
        return 64 if traffic in ("tcp-latency", "udp") else 256
    work = comparison.CARRIER_WORK.get(protocol, {})
    if traffic in ("tcp-latency", "udp"):
        return work.get("latency", 1000)
    return work.get("bulk", 4096)


def metrics(result, case):
    """The contract metrics one run yields, by family id."""
    counters = result.get("counters") or {}
    instructions = counters.get("instructions")
    gib = (result["bytes_sent"] + result["bytes_received"]) / 2**30
    per_gib = instructions / gib / 1e6 if instructions and gib else None
    out = {}
    for family in TRAFFIC[case["traffic"]]:
        if family.endswith("-instructions") and family != "udp-instructions":
            out[family] = per_gib
        elif family.endswith("-throughput"):
            out[family] = result["throughput_mib_s"]
        elif family == "fd-peak-footprint":
            out[family] = counters.get("lifetime_peak_footprint_kib") or result.get("peak_footprint_kib")
        elif family == "lat-p95":
            out[family] = (result.get("latency_us") or {}).get("p95")
        elif family == "udp-instructions":
            trips = case["iterations"] * case["connections"]
            out[family] = instructions / trips if instructions else None
    return out


def shares(result):
    """Time per performance level as a share of the window's CPU time."""
    levels = (result.get("counters") or {}).get("levels") or []
    total = sum(level["user_ns"] + level["system_ns"] for level in levels)
    if not total:
        return None
    return {level["name"] or str(level["level"]): round((level["user_ns"] + level["system_ns"]) / total, 3)
            for level in levels}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--campaign", type=Path, required=True)
    p.add_argument("--reference", type=Path, required=True, help="the pinned Xray-core binary")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--build", action="store_true", help="make the missing isolated builds first")
    p.add_argument("--protocol", action="append", help="diagnostic: only these protocols")
    p.add_argument("--traffic", action="append", choices=list(TRAFFIC), help="diagnostic: only these traffics")
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--smoke", action="store_true", help="diagnostic: a tiny work size")
    a = p.parse_args()
    contract_path = ROOT / "scripts/perf-gate-contract.json"
    contract = json.loads(contract_path.read_text())
    rows = gate.expand(contract)
    t_protocols = sorted({r["protocol"] for r in rows.values() if r["family"] == "T"})
    protocols = a.protocol or t_protocols
    if not set(protocols) <= set(t_protocols) or not 1 <= a.rounds <= 20:
        raise ValueError(f"protocols must be among {t_protocols}; 1..20 rounds")
    traffics = a.traffic or list(TRAFFIC)
    for variable in ("GOMAXPROCS", "TOKIO_WORKER_THREADS", "GOMEMLIMIT", "GOGC"):
        os.environ.pop(variable, None)
    os.umask(0o077)
    campaign = a.campaign.resolve()
    reference = a.reference.resolve(strict=True)
    builds = campaign_builds(campaign, contract, a.build)
    comparison.device.verify_reference(reference)
    paths = {name: Path(builds[name]["path"]) for name in ("cand", "copy", "anchor", "prev")}
    paths["xray"] = reference
    harness = Path(builds["harness"]["path"])
    engines_all = [*paths.values(), harness]
    if followup.inventory(engines_all) or comparison.ambient()["compiler_load_detected"]:
        raise RuntimeError("benchmark/compiler already running")
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cases = []
    for protocol in protocols:
        for traffic in traffics:
            families = [f for f in TRAFFIC[traffic] if f"{protocol}-{f}" in rows]
            if families:
                cases.append({"id": f"{protocol}-{traffic}", "protocol": protocol, "traffic": traffic,
                              "path": "socks", "connections": 1, "iterations": iterations(protocol, traffic, a.smoke),
                              "payload_size": 1200 if traffic == "udp" else 1024 if traffic == "tcp-latency" else 65536,
                              "families": families})
    hashes = {str(f): bench.sha(f) for f in [*engines_all, contract_path, Path(__file__).resolve(),
                                            Path(gate.__file__), Path(v011.__file__), Path(collector.__file__)]}
    manifest = {"schema_version": 1, "smoke": a.smoke, "rounds": a.rounds, "protocols": protocols,
                "traffics": traffics, "cases": cases, "builds": builds, "reference_sha256": bench.sha(reference),
                "reference_commit": bench.REFERENCE, "platform": platform.platform(), "file_hashes": hashes,
                "load_average_start": os.getloadavg(), "started_unix": time.time(), "runs": []}
    bench.save(out / "manifest.json", manifest)
    samples = {}
    for round_ in range(1, a.rounds + 1):
        if comparison.ambient()["compiler_load_detected"]:
            raise RuntimeError("compiler started during measurement; results retained")
        with collector.fixture(reference, out / f"server-{round_}") as (configs, server):
            for index, case in enumerate(cases):
                engines = [e for e in ENGINES if any(e in rows[f"{case['protocol']}-{f}"]["engines"]
                                                     for f in case["families"])]
                offset = (index + round_) % len(engines)
                order = engines[offset:] + engines[:offset]
                if round_ % 2 == 0:
                    order.reverse()
                for engine in order:
                    if server.poll() is not None:
                        raise RuntimeError("the reference server exited; results retained")
                    name = f"{case['id']}-{engine}-{round_}"
                    request = {k: case[k] for k in ("path", "traffic", "connections", "iterations", "payload_size")}
                    request.update(binary=str(paths[engine]), output=str(out / name), warmup=True, counters=True,
                                   config=comparison.client_config(configs[case["protocol"]],
                                                                   "reference" if engine == "xray" else "candidate"),
                                   client_preface=case["traffic"] not in ("tcp-latency", "udp"))
                    bench.save(out / (name + ".json"), request)
                    run = comparison.measured_execute([str(harness), "protocol-run", str(out / (name + ".json"))],
                                                      out / (name + ".log"))
                    remaining = [s for s in followup.inventory(engines_all) if int(s.split(None, 1)[0]) != server.pid]
                    run.update(case=case["id"], engine=engine, round=round_, output_relative=name,
                               remaining_engine_processes=remaining, load1=os.getloadavg()[0])
                    if run["returncode"] == 0:
                        result = json.loads((out / name / "result.json").read_text())
                        run["metrics"] = metrics(result, case)
                        run["level_shares"] = shares(result)
                        for family, value in run["metrics"].items():
                            row_id = f"{case['protocol']}-{family}"
                            if value and engine in rows[row_id]["engines"]:
                                samples.setdefault(row_id, {}).setdefault(engine, []).append(value)
                    manifest["runs"].append(run)
                    bench.save(out / "manifest.json", manifest)
                    print(name, run["returncode"], round(run["seconds"], 2), json.dumps(run.get("metrics")), flush=True)
                    if run["returncode"] or remaining or run["surviving_process_group"]:
                        manifest.update(status="fail", finished_unix=time.time())
                        bench.save(out / "manifest.json", manifest)
                        raise RuntimeError(f"run {name} failed or leaked a process; see {out / (name + '.log')}")
        if followup.inventory(engines_all):
            raise RuntimeError("server/engine survived fixture cleanup")
    if any(bench.sha(path) != expected for path, expected in hashes.items()):
        raise RuntimeError("input changed during measurement")
    complete = (not a.smoke and a.rounds >= contract["minRounds"]["T"]
                and all(r["id"] in samples for r in rows.values()))
    archive = {"schemaVersion": 1, "scope": "release" if complete else "diagnostic",
               "candidate": {"revision": builds["cand"]["commit"], "tree": builds["cand"]["tree"]},
               "contract_sha256": bench.sha(contract_path),
               "engines": {name: {"commit": builds[name]["commit"] if name in builds else bench.REFERENCE,
                                  "sha256": bench.sha(path)} for name, path in paths.items()},
               "rows": samples}
    bench.save(out / "perf-gate.json", archive)
    manifest.update(status="pass", finished_unix=time.time(), load_average_end=os.getloadavg())
    bench.save(out / "manifest.json", manifest)
    result = gate.evaluate(archive, contract)
    gate.report(result)
    print(out / "perf-gate.json")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
