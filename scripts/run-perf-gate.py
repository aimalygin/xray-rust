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
the archive as release evidence.

An ambient compiler spoils a sample, not the campaign: a run whose only fault
is a compiler seen during it is discarded (kept in manifest.json, its files
renamed NAME.discarded-N) and repeated once no compiler has been seen for 20 s
in a row, at most 5 attempts per run and 60 discarded attempts per campaign;
a compiler before the first run or a round waits the same way. A machine that
stays busy for 15 minutes, or any other fault, ends the campaign.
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
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


gate = module("check_perf_gate", "check-perf-gate.py")
memory = module("perf_gate_memory", "perf_gate_memory.py")
release = module("v012_evidence", "check-v012-release-evidence.py")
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
# Carriers only the memory rows use: VLESS over TLS (held flows) and VLESS over
# XHTTP H2 packet-up with the real scMaxEachPostBytes default (a burst).
MEMORY_EXTRA = ("vless-tls", "xhttp-h2-packet-up")
# M-burst: flows, MiB per flow, direction (design section 1); smoke shrinks the MiB.
BURSTS = {"freedom": (48, 256, "download"), "xhttp-h2-packet-up": (1, 256, "upload"),
          "hysteria2": (8, 64, "upload"), "wireguard": (8, 16, "upload")}
HELD = ("freedom", "vless-tls")
REFERENCE_WIREGUARD = ["10.44.0.3/32", "fd44::3/128"]
# A run beside a compiler is repeated once the machine is clear: no compiler
# for QUIET_SECONDS in a row, waited for at most QUIET_LIMIT_SECONDS.
QUIET_SECONDS = 20
QUIET_LIMIT_SECONDS = 15 * 60
MAX_ATTEMPTS = 5   # per (case, engine, round)
MAX_DISCARDED = 60  # per campaign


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
    """VLESS with pinned TLS over WebSocket, gRPC, raw TCP or XHTTP H2
    packet-up (no scMaxEachPostBytes key: the engines' own default)."""
    directory.mkdir(mode=0o700)
    certificates, pin = comparison.certificate(directory, "v012-benchmark.test")
    alpn = ["http/1.1"] if protocol == "vless-ws-tls" else ["h2"]
    network, server_network = {
        "vless-ws-tls": ({"network": "ws", "wsSettings": {"path": "/bench"}}, None),
        "vless-grpc-tls": ({"network": "grpc", "grpcSettings": {"serviceName": "bench"}}, None),
        "vless-tls": ({"network": "raw"}, None),
        "xhttp-h2-packet-up": ({"network": "xhttp", "xhttpSettings": {"path": "/bench", "mode": "packet-up"}},
                               {"network": "xhttp", "xhttpSettings": {"path": "/bench", "mode": "auto"}}),
    }[protocol]
    stream = {**network, "security": "tls", "tlsSettings": {
        "serverName": "v012-benchmark.test", "fingerprint": "chrome", "alpn": alpn, "pinnedPeerCertSha256": pin}}
    server_stream = {**copy.deepcopy(server_network or network), "security": "tls",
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
    for protocol in (*EXTRA, *MEMORY_EXTRA):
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
collector.PROTOCOLS = set(v011.policy.COMPARISON_CARRIERS) | set(EXTRA) | set(MEMORY_EXTRA)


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


def verify_reference(reference, go):
    """The pinned, clean v26.11.9 build, read with `go version -m`."""
    go = go or shutil.which("go")
    if not go or not Path(go).exists():
        raise RuntimeError("go not found: pass --go PATH (go version -m checks the Xray-core build identity)")
    info = subprocess.check_output([str(go), "version", "-m", str(reference)], text=True,
                                   env={**os.environ, "GOTOOLCHAIN": "local"})
    fields = [line.strip() for line in info.splitlines()]
    if f"build\tvcs.revision={bench.REFERENCE}" not in fields or "build\tvcs.modified=false" not in fields:
        raise ValueError("reference must have the exact, clean v26.11.9 build identity")


def order_for(engines, index, round_):
    offset = (index + round_) % len(engines)
    order = engines[offset:] + engines[:offset]
    return list(reversed(order)) if round_ % 2 == 0 else order


def m_cases(rows, held_flows, smoke):
    """The memory scenarios the contract's M rows need, each with its engines."""
    cases = []
    for memory_class, env in (("standard", {}), ("mobile", {"XRAY_TUN_PROFILE": "mobile"})):
        suffix = "" if memory_class == "standard" else "-mobile"
        def engines_of(ids):
            present = [rows[i]["engines"] for i in ids if i in rows]
            return [e for e in ENGINES if any(e in group for group in present)]
        ids = [f"client-idle-footprint{suffix}"]
        if engines_of(ids):
            cases.append({"id": "idle" + suffix, "scenario": "idle", "env": env, "rows": ids,
                          "engines": engines_of(ids)})
        for protocol in HELD:
            ids = [f"{protocol}-held-per-flow{suffix}", f"{protocol}-held-100-footprint{suffix}"]
            if engines_of(ids):
                counts = sorted({100, held_flows})
                cases.append({"id": f"{protocol}-held{suffix}", "scenario": "held", "protocol": protocol, "env": env,
                              "counts": counts, "rows": ids, "engines": engines_of(ids)})
        for protocol, (flows, mib, direction) in BURSTS.items():
            ids = [f"{protocol}-burst-peak-footprint{suffix}", f"{protocol}-burst-held-heap{suffix}"]
            if engines_of(ids):
                if smoke:
                    flows, mib = min(flows, 4), 4
                cases.append({"id": f"{protocol}-burst{suffix}", "scenario": "burst", "protocol": protocol,
                              "env": env, "flows": flows, "mib": mib, "direction": direction, "rows": ids,
                              "engines": engines_of(ids)})
    return cases


def m_run(case, binary, work, configs, address, kind="candidate"):
    """One memory scenario on one engine: {row id: value}. kind is "reference"
    for the Xray-core client, as in the T runs, so it gets the reference
    outbounds where a profile has them (WireGuard's own peer)."""
    outbounds = None
    if case.get("protocol") not in (None, "freedom"):
        outbounds = comparison.client_config(configs[case["protocol"]], kind)["outbounds"]
    if case["scenario"] == "idle":
        result = memory.idle(binary, work, env=case["env"])
        values = {case["rows"][0]: result["footprint_kib"]}
    elif case["scenario"] == "held":
        result = memory.held(binary, work, outbounds, case["counts"], address, env=case["env"])
        values = {case["rows"][0]: result["footprint_per_flow_kib"],
                  case["rows"][1]: result["steps"]["100"]["footprint_kib"]}
    else:
        result = memory.burst(binary, work, outbounds, case["flows"], case["mib"], case["direction"], address,
                              env=case["env"])
        values = {case["rows"][0]: result["peak_footprint_kib"], case["rows"][1]: result["live_heap_kib"]}
    return values, result


def keep_sample(samples, rows, row_id, engine, value):
    """Add one run's value to a contract row; an error message when the value
    cannot be a sample (missing, not finite, not positive)."""
    if row_id not in rows or engine not in rows[row_id]["engines"]:
        return None
    if not gate.is_number(value) or not gate.MIN_SAMPLE <= value < gate.MAX_SAMPLE:
        return f"{row_id} of {engine}: {value!r} is not a positive finite sample"
    samples.setdefault(row_id, {}).setdefault(engine, []).append(value)
    return None


def is_complete(rows, samples, smoke, failed_runs, held_flows, rounds_given):
    """Whether this run may be release evidence."""
    return (not smoke and not failed_runs and held_flows == 1000 and rounds_given is None
            and all(row_id in samples for row_id in rows))


def build_archive(builds, reference_sha256, samples, complete, contract_path):
    """The perf-gate archive, in the shape check-v012-release-evidence.py checks.
    builds: cand, copy, anchor and prev, each with commit, tree and sha256."""
    engines = {name: {"commit": builds[name]["commit"], "sha256": builds[name]["sha256"]}
               for name in ("cand", "copy", "anchor", "prev")}
    engines["xray"] = {"commit": bench.REFERENCE, "sha256": reference_sha256}
    return {"schemaVersion": 1, "scope": "release" if complete else "diagnostic",
            "candidate": {"revision": builds["cand"]["commit"], "tree": builds["cand"]["tree"]},
            "contract_sha256": bench.sha(contract_path), "engines": engines, "rows": samples}


def run_samples(rows, engine, values, protocol=None):
    """One run's values as ({row id: {engine: [value]}}, errors), stored nowhere
    yet: a run's samples count only once the run itself counts."""
    pending, errors = {}, []
    for key, value in values.items():
        error = keep_sample(pending, rows, f"{protocol}-{key}" if protocol else key, engine, value)
        if error:
            errors.append(error)
    return pending, errors


def merge_samples(samples, pending):
    for row_id, engines in pending.items():
        for engine, values in engines.items():
            samples.setdefault(row_id, {}).setdefault(engine, []).extend(values)


def wait_until_clear(ambient=None, clock=time.monotonic, sleep=time.sleep, quiet=QUIET_SECONDS,
                     limit=QUIET_LIMIT_SECONDS):
    """Seconds waited until the ambient check reports no compiler for `quiet`
    seconds in a row; RuntimeError once `limit` seconds pass without that."""
    ambient = ambient or comparison.ambient
    started, clear_since, seen = clock(), None, []
    while True:
        busy = ambient()["compiler_load_detected"]
        now = clock()
        if busy:
            clear_since, seen = None, busy
        elif clear_since is None:
            clear_since = now
        if clear_since is not None and now - clear_since >= quiet:
            return now - started
        if now - started >= limit:
            names = sorted({p.get("name", "?") for p in seen})
            raise RuntimeError(f"the machine never got quiet: no {quiet:g} s without a compiler in "
                               f"{limit / 60:g} min (last seen: {', '.join(names) or 'none'})")
        sleep(1)


class CompilerRetry:
    """An ambient compiler spoils a sample, not the campaign. A run whose only
    fault is compiler load seen during it is discarded (kept in the manifest,
    its files renamed NAME.discarded-N*) and run again once the machine is
    clear: at most `attempts` attempts per run and `budget` discarded attempts
    per campaign, past either the run fails as any failed run does. Any other
    fault wins over a compiler and fails at once."""

    def __init__(self, out, manifest, save, wait=wait_until_clear, attempts=MAX_ATTEMPTS, budget=MAX_DISCARDED):
        self.out, self.manifest, self.save, self.wait = out, manifest, save, wait
        self.attempts, self.budget = attempts, budget
        manifest.setdefault("discarded_attempts", 0)

    def quiet(self, at):
        """Wait for a clear machine; a campaign that never gets one fails."""
        try:
            waited = self.wait()
        except RuntimeError as error:
            self.manifest.update(status="fail", error=f"{at}: {error}", finished_unix=time.time())
            self.save()
            raise RuntimeError(f"{at}: {error}") from None
        self.manifest.setdefault("quiet_waits", []).append({"at": at, "seconds": round(waited, 1)})
        self.save()
        return waited

    def discard(self, run, name, number, compiler):
        renamed = f"{name}.discarded-{number}"
        for suffix in ("", ".json", ".log"):
            path = self.out / (name + suffix)
            if path.exists():
                path.rename(self.out / (renamed + suffix))
        run.update(discarded={"reason": "compiler load during the run", "compiler_load_detected": compiler},
                   output_relative=renamed)
        self.manifest["discarded_attempts"] += 1
        self.manifest["runs"].append(run)
        self.save()
        names = sorted({p.get("name", "?") for p in compiler})
        print(name, "discarded", f"attempt {number}: {', '.join(names)}", flush=True)

    def collect(self, name, attempt, finish):
        """attempt() -> (run, fault, compiler, keep): fault is anything other than
        compiler load, compiler the compiler processes seen, keep() stores the
        run's samples. finish(run, failed) records the counted attempt."""
        for number in range(1, self.attempts + 1):
            run, fault, compiler, keep = attempt()
            run["attempt"] = number
            if fault or not compiler:
                if not fault:
                    keep()
                return finish(run, fault)
            if number == self.attempts or self.manifest["discarded_attempts"] >= self.budget:
                run["error"] = (f"compiler load in {number} attempts of this run" if number == self.attempts else
                                f"compiler load after {self.budget} discarded attempts in this campaign")
                return finish(run, True)
            self.discard(run, name, number, compiler)
            self.quiet(f"after discarding {name} attempt {number}")


def observed(function, *args, **kwargs):
    """Run a memory measurement while sampling for a compiler once a second,
    as measured_execute does for the T runs: (result, compiler samples,
    observer errors)."""
    stopped, busy, errors = threading.Event(), [], []

    def observe():
        try:
            while True:
                busy.extend(comparison.ambient()["compiler_load_detected"])
                if stopped.wait(1):
                    break
        except Exception as error:  # noqa: BLE001 - reported as compiler activity
            errors.append(str(error))

    observer = threading.Thread(target=observe)
    observer.start()
    try:
        result = function(*args, **kwargs)
    finally:
        stopped.set()
        observer.join()
    return result, busy, errors


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--campaign", type=Path, required=True)
    p.add_argument("--reference", type=Path, required=True, help="the pinned Xray-core binary")
    p.add_argument("--go", type=Path, help="the go tool that reads the reference's build identity")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--build", action="store_true", help="make the missing isolated builds first")
    p.add_argument("--family", action="append", choices=("T", "M"), help="diagnostic: only these families")
    p.add_argument("--protocol", action="append", help="diagnostic: only these T protocols")
    p.add_argument("--traffic", action="append", choices=list(TRAFFIC), help="diagnostic: only these traffics")
    p.add_argument("--rounds", type=int, help="default: the contract's minimum per family")
    p.add_argument("--held-flows", type=int, default=1000, help="diagnostic when not 1000")
    p.add_argument("--smoke", action="store_true", help="diagnostic: a tiny work size")
    p.add_argument("--keep-going", action="store_true",
                   help="diagnostic: record a failed run and go on (a leaked process still stops the run)")
    a = p.parse_args()
    contract_path = ROOT / "scripts/perf-gate-contract.json"
    contract = json.loads(contract_path.read_text())
    rows = gate.expand(contract)
    families = a.family or ["T", "M"]
    t_protocols = sorted({r["protocol"] for r in rows.values() if r["family"] == "T"})
    protocols = a.protocol or t_protocols
    rounds = {f: a.rounds or contract["minRounds"][f] for f in ("T", "M")}
    if not set(protocols) <= set(t_protocols) or not all(1 <= n <= 20 for n in rounds.values()):
        raise ValueError(f"protocols must be among {t_protocols}; 1..20 rounds")
    if not 100 <= a.held_flows <= 2000:
        raise ValueError("--held-flows must be 100..2000")
    traffics = a.traffic or list(TRAFFIC)
    for variable in ("GOMAXPROCS", "TOKIO_WORKER_THREADS", "GOMEMLIMIT", "GOGC"):
        os.environ.pop(variable, None)
    os.umask(0o077)
    fd_limit = memory.raise_fd_limit()
    campaign = a.campaign.resolve()
    reference = a.reference.resolve(strict=True)
    builds = campaign_builds(campaign, contract, a.build)
    verify_reference(reference, a.go)
    paths = {name: Path(builds[name]["path"]) for name in ("cand", "copy", "anchor", "prev")}
    paths["xray"] = reference
    harness = Path(builds["harness"]["path"])
    engines_all = [*paths.values(), harness]
    if followup.inventory(engines_all):
        raise RuntimeError("benchmark already running")
    if comparison.ambient()["compiler_load_detected"]:
        print("a compiler is running; waiting for a quiet machine", flush=True)
        try:
            wait_until_clear()
        except RuntimeError as error:
            raise RuntimeError(f"before the first run: {error}") from None
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cases = []
    for protocol in protocols if "T" in families else []:
        for traffic in traffics:
            yielded = [f for f in TRAFFIC[traffic] if f"{protocol}-{f}" in rows]
            if yielded:
                cases.append({"id": f"{protocol}-{traffic}", "protocol": protocol, "traffic": traffic,
                              "path": "socks", "connections": 1, "iterations": iterations(protocol, traffic, a.smoke),
                              "payload_size": 1200 if traffic == "udp" else 1024 if traffic == "tcp-latency" else 65536,
                              "families": yielded})
    memory_cases = m_cases(rows, a.held_flows, a.smoke) if "M" in families else []
    hashes = {str(f): bench.sha(f) for f in [*engines_all, contract_path, Path(__file__).resolve(),
                                            Path(gate.__file__), Path(memory.__file__), Path(v011.__file__),
                                            Path(collector.__file__)]}
    manifest = {"schema_version": 1, "smoke": a.smoke, "rounds": rounds, "families": families,
                "protocols": protocols, "traffics": traffics, "cases": cases, "memory_cases": memory_cases,
                "held_flows": a.held_flows, "fd_limit": fd_limit, "builds": builds,
                "reference_sha256": bench.sha(reference), "reference_commit": bench.REFERENCE,
                "platform": platform.platform(), "file_hashes": hashes, "load_average_start": os.getloadavg(),
                "started_unix": time.time(), "runs": [], "discarded_attempts": 0}
    bench.save(out / "manifest.json", manifest)
    samples = {}
    retry = CompilerRetry(out, manifest, lambda: bench.save(out / "manifest.json", manifest))

    def values_of(run, values, protocol=None):
        """(keep, failed) for one run's values; a non-positive one fails the run."""
        pending, errors = run_samples(rows, run["engine"], values, protocol)
        if errors:
            run["error"] = "; ".join(errors)
        return (lambda: merge_samples(samples, pending)), bool(errors)

    def finish(run, name, failed):
        manifest["runs"].append(run)
        bench.save(out / "manifest.json", manifest)
        print(name, "fail" if failed else "ok", json.dumps(run.get("metrics")), flush=True)
        if failed and a.keep_going and not run.get("remaining_engine_processes") \
                and not run.get("surviving_process_group"):
            manifest.setdefault("failed_runs", []).append(name)
            return
        if failed:
            manifest.update(status="fail", finished_unix=time.time())
            bench.save(out / "manifest.json", manifest)
            detail = f" ({run['error']})" if run.get("error") else ""
            raise RuntimeError(f"run {name} failed or leaked a process{detail}; see {out / name}")

    address = memory.host_address()
    for round_ in range(1, max(rounds[f] for f in families) + 1):
        if comparison.ambient()["compiler_load_detected"]:
            print(f"a compiler is running before round {round_}; waiting for a quiet machine", flush=True)
            retry.quiet(f"before round {round_}")
        with collector.fixture(reference, out / f"server-{round_}") as (configs, server):
            for index, case in enumerate(cases if round_ <= rounds["T"] else []):
                engines = [e for e in ENGINES if any(e in rows[f"{case['protocol']}-{f}"]["engines"]
                                                     for f in case["families"])]
                for engine in order_for(engines, index, round_):
                    name = f"{case['id']}-{engine}-{round_}"

                    def t_attempt(case=case, engine=engine, name=name):
                        if server.poll() is not None:
                            raise RuntimeError("the reference server exited; results retained")
                        request = {k: case[k] for k in ("path", "traffic", "connections", "iterations",
                                                        "payload_size")}
                        request.update(binary=str(paths[engine]), output=str(out / name), warmup=True,
                                       counters=True, client_preface=case["traffic"] not in ("tcp-latency", "udp"),
                                       config=comparison.client_config(
                                           configs[case["protocol"]], "reference" if engine == "xray" else "candidate"))
                        bench.save(out / (name + ".json"), request)
                        run = comparison.measured_execute([str(harness), "protocol-run", str(out / (name + ".json"))],
                                                          out / (name + ".log"))
                        remaining = [s for s in followup.inventory(engines_all)
                                     if int(s.split(None, 1)[0]) != server.pid]
                        run.update(case=case["id"], engine=engine, round=round_, output_relative=name,
                                   remaining_engine_processes=remaining, load1=os.getloadavg()[0])
                        keep, bad = (lambda: None), False
                        if run["returncode"] == 0:
                            result = json.loads((out / name / "result.json").read_text())
                            run["metrics"] = metrics(result, case)
                            run["level_shares"] = shares(result)
                            keep, bad = values_of(run, run["metrics"], case["protocol"])
                        # A run measured beside a compiler is not evidence (as in the v0.10
                        # collector); CompilerRetry discards and repeats it.
                        fault = run["returncode"] or remaining or run["surviving_process_group"] or bad
                        return run, fault, run["ambient_cpu"]["compiler_load_detected"], keep

                    retry.collect(name, t_attempt, lambda run, failed, name=name: finish(run, name, failed))
            for index, case in enumerate(memory_cases if round_ <= rounds["M"] else []):
                for engine in order_for(case["engines"], index, round_):
                    name = f"m-{case['id']}-{engine}-{round_}"

                    def m_attempt(case=case, engine=engine, name=name):
                        run = {"case": case["id"], "engine": engine, "round": round_, "output_relative": name,
                               "load1": os.getloadavg()[0], "started_unix": time.time()}
                        keep, failed, compiler = (lambda: None), False, []
                        try:
                            (values, run["result"]), compiler, errors = observed(
                                m_run, case, paths[engine], out / name, configs, address,
                                "reference" if engine == "xray" else "candidate")
                            run["metrics"] = values
                            run["compiler_load_detected"] = compiler
                            keep, failed = values_of(run, values)
                            if errors:
                                # The observer itself failed: a fault, not a compiler.
                                run["error"] = "; ".join(filter(None, [
                                    run.get("error"), "environment observer failed: " + "; ".join(errors)]))
                                failed = True
                        except (OSError, RuntimeError, ValueError, KeyError) as error:
                            run["error"] = str(error)
                            failed = True
                        remaining = [s for s in followup.inventory(engines_all)
                                     if int(s.split(None, 1)[0]) != server.pid]
                        run["remaining_engine_processes"] = remaining
                        return run, failed or bool(remaining), compiler, keep

                    retry.collect(name, m_attempt, lambda run, failed, name=name: finish(run, name, failed))
        if followup.inventory(engines_all):
            raise RuntimeError("server/engine survived fixture cleanup")
    if any(bench.sha(path) != expected for path, expected in hashes.items()):
        raise RuntimeError("input changed during measurement")
    complete = is_complete(rows, samples, a.smoke, manifest.get("failed_runs"), a.held_flows, a.rounds)
    archive = build_archive(builds, bench.sha(reference), samples, complete, contract_path)
    if complete:
        # Refuse to leave a release archive the release checker would not read.
        release.check_identity(archive, builds["cand"]["commit"], builds["cand"]["tree"])
    bench.save(out / "perf-gate.json", archive)
    manifest.update(status="fail" if manifest.get("failed_runs") else "pass", finished_unix=time.time(),
                    load_average_end=os.getloadavg())
    for name in manifest.get("failed_runs", []):
        print("FAILED RUN", name)
    print(f"discarded attempts (compiler load): {manifest['discarded_attempts']}", flush=True)
    bench.save(out / "manifest.json", manifest)
    try:
        result = gate.evaluate(archive, contract)
    except gate.GateError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    gate.report(result)
    print(out / "perf-gate.json")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
