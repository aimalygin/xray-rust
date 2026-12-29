#!/usr/bin/env python3
"""Compare frozen full clients on the v0.8, v0.9 or v0.10 protocol profiles.

Common SOCKS ingress and Xray server; no TUN route changes. Compile beforehand.
Fresh clients, a fresh common server/key set per case/repeat, rotating order.
All failures, raw byte checks, startup CPU and cleanup results are retained.
``--suite v09`` measures SOCKS (password auth), HTTP CONNECT (Basic auth,
plain and TLS) and classic Shadowsocks AEAD; HTTP has no UDP case.
``--suite v010`` measures VLESS over mKCP and MASQUE over HTTP/3 against the
pinned Xray-core client alone: sing-box implements neither carrier.
``--suite v011`` measures the three carriers whose stacks 0.11 moved, VLESS
over REALITY with Vision, Hysteria2 and WireGuard, as their device fixtures
configure them, against the pinned Xray-core client.
"""
import argparse
import base64
import contextlib
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


bench = module("bench", "run-v07-performance.py")
followup = module("followup", "run-v07-performance-followup.py")
device = module("device", "run-v07-apple-protocol-fixture.py")
acceptance = module("acceptance", "run-v08-apple-acceptance-fixture.py")
PROFILES = {"trojan-tls": ("trojan", None),
            "ss2022-aes128": ("shadowsocks", "2022-blake3-aes-128-gcm"),
            "ss2022-aes256": ("shadowsocks", "2022-blake3-aes-256-gcm"),
            "ss2022-chacha20": ("shadowsocks", "2022-blake3-chacha20-poly1305"),
            "vmess-aes128": ("vmess", "aes-128-gcm"),
            "vmess-chacha20": ("vmess", "chacha20-poly1305"),
            "vmess-auto": ("vmess", "auto")}
V09_PROFILES = {"socks-auth": ("socks", None),
                "http-basic": ("http", None),
                "http-basic-tls": ("http", "tls"),
                "ss-aes128gcm": ("shadowsocks", "aes-128-gcm"),
                "ss-aes256gcm": ("shadowsocks", "aes-256-gcm"),
                "ss-chacha20": ("shadowsocks", "chacha20-poly1305"),
                "ss-xchacha20": ("shadowsocks", "xchacha20-poly1305")}
# The two carriers 0.10 adds, as the device fixture configures them.
V010_PROFILES = {"mkcp-vless": ("mkcp", None), "masque-h3": ("masque", None)}
# The three full-set carriers of 0.11 (docs/v0110-release.md).
V011_PROFILES = {"vless-reality": ("vless-reality", None), "hysteria2": ("hysteria2", None),
                 "wireguard": ("wireguard", None)}
SUITES = {"v08": PROFILES, "v09": V09_PROFILES, "v010": V010_PROFILES, "v011": V011_PROFILES}
ALL_PROFILES = {**PROFILES, **V09_PROFILES, **V010_PROFILES, **V011_PROFILES}
# The clients a suite measures, in their base order.
SUITE_CLIENTS = {"v08": ("candidate", "xray", "singbox"), "v09": ("candidate", "xray", "singbox"),
                 "v010": ("candidate", "xray"), "v011": ("candidate", "xray")}
SINGBOX = "56f91dfeabd6f4edbd437dfcc1e5b0ebc856b778"
# Release-evidence measurement id prefix -> the profiles it summarizes.
MEASUREMENT_GROUPS = {
    "v08": {"trojan": ["trojan-tls"],
            "shadowsocks2022": ["ss2022-aes128", "ss2022-aes256", "ss2022-chacha20"],
            "vmess": ["vmess-aes128", "vmess-chacha20", "vmess-auto"]},
    "v09": {"socks": ["socks-auth"], "http": ["http-basic", "http-basic-tls"],
            "shadowsocks-aead": ["ss-aes128gcm", "ss-aes256gcm", "ss-chacha20", "ss-xchacha20"]},
    "v010": {"mkcp": ["mkcp-vless"], "masque": ["masque-h3"]},
    "v011": {name: [name] for name in V011_PROFILES},
}
# REALITY's first decoy handshake, as in run-v07-performance.py.
SERVER_WARMUP_SECONDS = {"vless-reality": 8}
# Work per flow where the carrier, not the machine, sets the pace: 64 KiB
# writes for bulk traffic, round trips for latency. mKCP's default capacity
# holds a flow to a few MiB/s and its 50 ms interval holds a round trip near
# 100 ms on any host; MASQUE moves every flow through one user-space IP
# stack. The usual 256 MiB and 1000 round trips would outlast the driver's
# 120 seconds.
CARRIER_WORK = {"mkcp": {"bulk": 512, "latency": 200}, "masque": {"bulk": 1024}}


def iterations(profile, traffic, smoke):
    latency = traffic in ("tcp-latency", "udp")
    if smoke:
        return 10 if latency else 4
    work = CARRIER_WORK.get(ALL_PROFILES[profile][0], {})
    return work.get("latency", 1000) if latency else work.get("bulk", 4096)


def cases(profiles, smoke=False):
    # HTTP CONNECT carries no UDP, in Xray-core as here.
    return [{"id": f"{name}-socks-{traffic}-{count}", "profile": name, "path": "socks",
             "traffic": traffic, "connections": count,
             "payload_size": 1200 if traffic == "udp" else 1024 if traffic == "tcp-latency" else 65536,
             "iterations": iterations(name, traffic, smoke)}
            for name in profiles for count in (1, 8)
            for traffic in ("upload", "download", "full-duplex", "tcp-latency", "udp")
            if not (traffic == "udp" and ALL_PROFILES[name][0] == "http")]


def select_cases(available, requested):
    """Keep original indexes so a filtered block retains its client order."""
    if requested is not None:
        if len(set(requested)) != len(requested) or not set(requested) <= {c["id"] for c in available}:
            raise ValueError("duplicate or unknown case id")
    return [(index, case) for index, case in enumerate(available)
            if requested is None or case["id"] in requested]


def certificate(directory, name):
    """A fresh loopback certificate for ``name``: its files and its pin."""
    cert, key = directory / "tls.crt", directory / "tls.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=" + name, "-keyout", str(key),
                    "-out", str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    der = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
    return [{"certificateFile": str(cert), "keyFile": str(key)}], hashlib.sha256(der).hexdigest()


def tls(directory, stream, server_stream):
    """Chrome-shaped TLS pinned to a fresh loopback certificate (Trojan, HTTPS)."""
    certificates, pin = certificate(directory, "v08-benchmark.test")
    stream.update(security="tls", tlsSettings={"serverName": "v08-benchmark.test",
        "fingerprint": "chrome", "alpn": ["http/1.1"], "pinnedPeerCertSha256": pin})
    server_stream.update(security="tls", tlsSettings={"alpn": ["http/1.1"], "certificates": certificates})


def carrier_configs(carrier, directory, port):
    """The device fixture's own v0.10 case, on the loopback.

    The comparison and the device runs then measure one profile: plain VLESS
    over mKCP with Xray-core's default capacities, and MASQUE over HTTP/3
    with Basic authentication and a pinned certificate.
    """
    certificates, pin = certificate(directory, "v08-probe.test") if carrier == "masque" else (None, None)
    case = device.v010_case(carrier, "127.0.0.1", port, None, pin, certificates, None)
    client = {"log": {"loglevel": "error"}, "outbounds": case["outbounds"]}
    server = {"log": {"loglevel": "error"}, "inbounds": case["inbounds"],
              "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}
    return client, server


# A reference engine's run that times out is run again, at most twice, on the
# same server and in the same order position; the candidate's never is. Xray-core
# v26.11.9's client hung on Hysteria2 with eight UDP flows in about one repeat in
# five on 2026-11-30, while every candidate run passed. Each superseded attempt
# stays in the manifest's reference_timeout_retries.
REFERENCE_TIMEOUT_ATTEMPTS = 3
REFERENCE_TIMEOUT = "protocol benchmark exceeded"


# A config key the driver removes before any client sees the config: the
# reference engines' own outbounds, where they must differ from the candidate's.
REFERENCE_OUTBOUNDS = "referenceOutbounds"
REFERENCE_WIREGUARD_ADDRESSES = ["10.44.0.3/32", "fd44::3/128"]


def wireguard_keypair(pem):
    """A fresh X25519 key pair as WireGuard's base64 private and public keys."""
    subprocess.run(["openssl", "genpkey", "-algorithm", "X25519", "-out", str(pem)], check=True,
                   capture_output=True)
    raw = lambda *extra: base64.b64encode(subprocess.check_output(
        ["openssl", "pkey", "-in", str(pem), *extra, "-outform", "DER"])[-32:]).decode()
    return raw(), raw("-pubout")


# Where a profile gives each engine role its own WireGuard key: role -> outbounds.
ROLE_OUTBOUNDS = "roleOutbounds"


def wireguard_roles(client, server, roles, directory, first=10):
    """Gives each of `roles` its own WireGuard key, server peer and interface
    addresses, numbered from `first` (10.44.0.N and fd44::N), in the client
    config under ROLE_OUTBOUNDS. A WireGuard server refuses an initiation
    whose TAI64N timestamp is not newer than the last one from that peer.
    xray-rust before the TAI64N fix stamps on boringtun's base, 2^62 + 37,
    27 s ahead of wireguard-go's 2^62 + 10, which Xray-core and xray-rust
    since that fix use: on one shared key, a build of the later base is
    refused for 27 s after one of the earlier base, which a rotating order
    hits. So no two roles share a key, whichever base each one has."""
    inbound = next(i for i in server["inbounds"] if i["protocol"] == "wireguard")
    index = next(n for n, o in enumerate(client["outbounds"]) if o["protocol"] == "wireguard")
    peers = inbound["settings"]["peers"]
    by_role = {}
    for offset, role in enumerate(roles):
        number = first + offset
        addresses = [f"10.44.0.{number}/32", f"fd44::{number}/128"]
        secret, public = wireguard_keypair(directory / f"wg-{role}.pem")
        peers.append({**peers[0], "publicKey": public, "allowedIPs": addresses})
        outbounds = copy.deepcopy(client["outbounds"])
        outbounds[index]["settings"].update(secretKey=secret, address=addresses)
        by_role[role] = outbounds
    client[ROLE_OUTBOUNDS] = by_role


def role_config(config, role):
    """The config one engine role runs: its own outbounds where the profile
    gives roles their own WireGuard key, the profile's otherwise. A role the
    profile has no key for is an error, never a shared key. Xray-core's
    client gets VLESS in the flat form."""
    config = copy.deepcopy(config)
    roles = config.pop(ROLE_OUTBOUNDS, None)
    config.pop(REFERENCE_OUTBOUNDS, None)
    if roles is not None:
        if role not in roles:
            raise KeyError(f"no WireGuard key for role {role!r}")
        config["outbounds"] = roles[role]
    return flat_vless(config) if role == "xray" else config


def flat_vless(config):
    """The config with the one server of every VLESS outbound written flat in
    "settings". Xray-core refuses "vnext" since v26.12.22, and v0.9.0, the
    performance gate's anchor, reads nothing else: the profiles keep "vnext"
    and only the Xray-core client gets this form."""
    for outbound in config["outbounds"]:
        if outbound["protocol"] == "vless" and "vnext" in outbound["settings"]:
            server, = outbound["settings"].pop("vnext")
            user, = server["users"]
            outbound["settings"].update(address=server["address"], port=server["port"], **user)
    return config


def client_config(config, version):
    """The config one engine runs: the reference engines take their own
    outbounds when the profile names them; nobody sees the extra key."""
    config = copy.deepcopy(config)
    reference = config.pop(REFERENCE_OUTBOUNDS, None)
    if reference and version != "candidate":
        config["outbounds"] = reference
    return flat_vless(config) if version == "xray" else config


def full_set_configs(protocol, directory, port):
    """The device fixture's own full-set case, on the loopback: VLESS over
    REALITY with Vision (its decoy is www.google.com:443), Hysteria2 with
    ChromeParrot and a pinned certificate, and WireGuard."""
    if protocol == "vless-reality":
        acceptance.write_reality(directory, "127.0.0.1", 1, 2, 3, port=port, mode="smoke",
                                 probe_host="v011-benchmark.test")
    else:
        device.write_fixtures(directory, "127.0.0.1", 1, 2, 3, protocol=protocol, port=port)
    fixture_server = json.loads((directory / "server.json").read_text())
    case, = json.loads((directory / "v07-probe.json").read_text())["cases"]
    for name in ("server.json", "v07-probe.json"):
        (directory / name).unlink()
    outbound = json.loads(case["configJSON"])["outbounds"][0]
    client = {"log": {"loglevel": "error"}, "outbounds": [outbound]}
    if protocol == "wireguard":
        # The driver's origin and targets are this host's own addresses.
        outbound["settings"]["peers"][0]["allowedIPs"] = ["0.0.0.0/0", "::/0"]
        # The reference client has its own key, peer and interface addresses,
        # as `wireguard_roles` explains; this suite runs one xray-rust build.
        secret, public = wireguard_keypair(directory / "reference-wg.pem")
        inbound = next(i for i in fixture_server["inbounds"] if i["protocol"] == "wireguard")
        peers = inbound["settings"]["peers"]
        peers.append({**peers[0], "publicKey": public, "allowedIPs": REFERENCE_WIREGUARD_ADDRESSES})
        reference = copy.deepcopy(outbound)
        reference["settings"].update(secretKey=secret, address=REFERENCE_WIREGUARD_ADDRESSES)
        client[REFERENCE_OUTBOUNDS] = [reference]
    server = {"log": {"loglevel": "error"}, "inbounds": fixture_server["inbounds"],
              "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}
    return client, server


def configs(profile, directory, port):
    protocol, method = ALL_PROFILES[profile]
    if profile in V010_PROFILES:
        return carrier_configs(protocol, directory, port)
    if profile in V011_PROFILES:
        return full_set_configs(protocol, directory, port)
    settings = {"address": "127.0.0.1", "port": port}
    stream = {"network": "raw"}
    server_stream = {"network": "raw"}
    if protocol == "trojan":
        password = secrets.token_urlsafe(32)
        settings["password"] = password
        server_settings = {"clients": [{"password": password}]}
        tls(directory, stream, server_stream)
    elif protocol in ("socks", "http"):
        user, password = "bench-" + secrets.token_hex(6), secrets.token_urlsafe(32)
        settings.update({"user": user, "pass": password})
        server_settings = {"accounts": [{"user": user, "pass": password}]}
        if protocol == "socks":
            server_settings.update(auth="password", udp=True, ip="127.0.0.1")
        elif method == "tls":
            tls(directory, stream, server_stream)
    elif protocol == "shadowsocks" and not method.startswith("2022-"):
        password = secrets.token_urlsafe(24)
        settings.update(method=method, password=password)
        server_settings = {"method": method, "password": password, "network": "tcp,udp"}
    elif protocol == "shadowsocks":
        password = base64.b64encode(secrets.token_bytes(16 if method.endswith("aes-128-gcm") else 32)).decode()
        settings.update(method=method, password=password)
        server_settings = {"method": method, "password": password, "network": "tcp,udp"}
    else:
        user = str(uuid.uuid4())
        settings.update(id=user, security=method, alterId=0)
        server_settings = {"clients": [{"id": user}]}
    client = {"log": {"loglevel": "error"}, "outbounds": [{
        "protocol": protocol, "settings": settings, "streamSettings": stream}]}
    server = {"log": {"loglevel": "error"}, "inbounds": [{"protocol": protocol,
        "listen": "127.0.0.1", "port": port, "settings": server_settings, "streamSettings": server_stream}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}
    return client, server


@contextlib.contextmanager
def fixture(reference, directory, profile):
    directory.mkdir(parents=True, mode=0o700)
    client, server = configs(profile, directory, bench.port())
    bench.save(directory / "server.json", server)
    with (directory / "server.log").open("w") as log:
        child = subprocess.Popen([str(reference), "run", "-config", str(directory / "server.json")],
                                 stdout=log, stderr=log, env=bench.env())
        try:
            time.sleep(SERVER_WARMUP_SECONDS.get(profile, 1))
            if child.poll() is not None:
                raise RuntimeError("common server failed to start")
            yield client, child.pid
        finally:
            child.terminate()
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def ambient():
    lines = bench.command(["ps", "-axo", "pid=,pcpu=,comm="]).splitlines()
    busy = []
    for line in lines:
        fields = line.strip().split(None, 2)
        if len(fields) != 3:
            continue
        name = Path(fields[2]).name
        if (name in {"rustc", "cargo", "clang", "clang++", "go", "compile", "link", "xcodebuild", "swift-frontend"}
                or name == "ANECompilerService" and float(fields[1]) >= 5):
            busy.append({"pid": int(fields[0]), "cpu": float(fields[1]), "name": name})
    return {"compiler_load_detected": busy}


def measured_execute(args, log):
    stopped = threading.Event()
    samples, errors = [], []

    def observe():
        try:
            while True:
                samples.append({"unix": time.time(), **ambient()})
                if stopped.wait(1):
                    break
        except Exception as error:
            errors.append(str(error))

    observer = threading.Thread(target=observe)
    observer.start()
    try:
        result = bench.execute(args, log, ROOT)
    finally:
        stopped.set()
        observer.join()
    result["ambient_cpu"] = {
        "samples": samples, "observer_errors": errors,
        "compiler_load_detected": [p for s in samples for p in s["compiler_load_detected"]]}
    if errors:
        result.update(returncode=126, error="environment observer failed: " + "; ".join(errors))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs", type=Path, required=True, help="verified source/build identities and frozen paths")
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--suite", choices=list(SUITES), default="v08")
    p.add_argument("--profile", choices=list(ALL_PROFILES), action="append")
    p.add_argument("--case-id", action="append", help="select whole cases, preserving their original order indexes")
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--smoke", action="store_true")
    a = p.parse_args()
    if not 3 <= a.repeats <= 20 or (a.profile and len(set(a.profile)) != len(a.profile)):
        raise ValueError("3..20 repetitions and unique profiles required")
    if a.profile and not set(a.profile) <= set(SUITES[a.suite]):
        raise ValueError(f"profiles outside the {a.suite} suite")
    for variable in ("GOMAXPROCS", "TOKIO_WORKER_THREADS", "GOMEMLIMIT", "GOGC"):
        os.environ.pop(variable, None)
    os.umask(0o077)
    inputs = json.loads(a.inputs.read_text())
    clients = SUITE_CLIENTS[a.suite]
    if not set(clients) <= set(inputs):
        raise ValueError(f"the {a.suite} suite measures {', '.join(clients)}; the inputs lack one of them")
    paths = {k: Path(inputs[k]["path"]).resolve(strict=True) for k in (*clients, "harness")}
    for name, path in paths.items():
        if bench.sha(path) != inputs[name]["sha256"]:
            raise ValueError("binary changed: " + name)
    if inputs["xray"]["commit"] != device.REFERENCE or ("singbox" in clients and inputs["singbox"]["commit"] != SINGBOX):
        raise ValueError("reference source pin changed")
    device.verify_reference(paths["xray"])
    if followup.inventory(paths.values()) or ambient()["compiler_load_detected"]:
        raise RuntimeError("benchmark/compiler already running")
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    launcher = ROOT / "scripts/v08-reference-client.py"
    launchers = {}
    for mode in clients[1:]:
        target = out / (mode + "-client")
        shutil.copyfile(launcher, target)
        target.chmod(0o700)
        bench.save(Path(str(target) + ".json"), {"mode": mode, "suite": a.suite,
                   "binaries": {k: str(paths[k]) for k in clients[1:]}})
        launchers[mode] = target
    files = [*paths.values(), a.inputs.resolve(), Path(__file__).resolve(), launcher,
             Path(bench.__file__), Path(followup.__file__), Path(device.__file__), Path(acceptance.__file__)]
    hashes = {str(f): bench.sha(f) for f in files}
    patch = bench.command(["git", "diff", "--binary", "HEAD"], ROOT)
    (out / "source.patch").write_text(patch + "\n")
    indexed_cases = select_cases(cases(a.profile or SUITES[a.suite], a.smoke), a.case_id)
    selected = [case for _, case in indexed_cases]
    manifest = {"schema_version": 1, "suite": a.suite, "smoke": a.smoke, "diagnostic": False,
        "repeats": 1 if a.smoke else a.repeats, "cases": selected, "warmup": True,
        "versions": {k: {"binary": str(paths[k]), "engine_sha256": inputs[k]["sha256"]} for k in clients},
        "binary_builds": inputs, "file_hashes": hashes, "reference_commit": bench.REFERENCE,
        "source_commit": bench.command(["git", "rev-parse", "HEAD"], ROOT),
        "source_patch_sha256": bench.sha(out / "source.patch"), "platform": platform.platform(),
        "process_accounting": "real full client launched directly; verified TCP warmup; startup/lifetime CPU retained separately",
        "fixture_policy": "fresh common Xray server and keys per case/repeat; fresh clients in rotating order",
        "worker_policy": "stock defaults; inherited Go/Tokio worker and GC overrides cleared",
        "bulk_setup": "one verified client preface byte before server READY; excluded from payload count and transfer window for all clients",
        "scope": {"v08": "SOCKS TCP/UDP; no TUN comparison, transport extensions, Mux, AEAD-2017 or physical-device claims",
                  "v09": "SOCKS ingress; SOCKS/HTTP(S)/Shadowsocks AEAD-2017 outbounds; HTTP without UDP; "
                         "no TUN comparison, Mux or physical-device claims",
                  "v010": "SOCKS ingress; VLESS over mKCP at Xray-core's default capacities and MASQUE over HTTP/3; "
                          "pinned Xray-core client only (sing-box has neither carrier); "
                          "no TUN comparison, masks, Mux or physical-device claims",
                  "v011": "SOCKS ingress; VLESS over REALITY with Vision, Hysteria2 with ChromeParrot and WireGuard, "
                          "as the device fixtures configure them; pinned Xray-core client only; "
                          "no TUN comparison, Mux or physical-device claims"}[a.suite],
        "measurement_groups": MEASUREMENT_GROUPS[a.suite],
        "reference_timeout_policy": f"a timed-out reference run is run again, at most {REFERENCE_TIMEOUT_ATTEMPTS - 1} "
                                    "times, on the same server and order position; candidate runs never are",
        "started_unix": time.time(), "runs": [], "reference_timeout_retries": []}
    bench.save(out / "manifest.json", manifest)
    for index, case in indexed_cases:
        for repeat in range(1, manifest["repeats"] + 1):
            order = list(clients)
            offset = (index + repeat - 1) % len(order)
            order = order[offset:] + order[:offset]
            if repeat % 2 == 0:
                order.reverse()
            server_dir = out / f"{case['id']}-server-{repeat}"
            load = ambient()
            if load["compiler_load_detected"]:
                bench.save(out / "measurement-quality.json", load)
                raise RuntimeError("compiler started during measurement")
            with fixture(paths["xray"], server_dir, case["profile"]) as (config, server_pid):
                os.environ["BENCH_REFERENCE_CERT"] = str(server_dir / "tls.crt")
                for version in order:
                    for attempt in range(1, REFERENCE_TIMEOUT_ATTEMPTS + 1):
                        name = f"{case['id']}-{version}-{repeat}" + (f"-retry{attempt - 1}" if attempt > 1 else "")
                        request = {k: case[k] for k in ("path", "traffic", "connections", "iterations", "payload_size")}
                        request.update(binary=str(launchers.get(version, paths[version])),
                                       config=client_config(config, version),
                                       output=str(out / name), warmup=True, prepare_client=version != "candidate",
                                       client_preface=case["traffic"] not in ("tcp-latency", "udp"))
                        request_path = out / (name + ".json")
                        bench.save(request_path, request)
                        result = measured_execute([str(paths["harness"]), "protocol-run", str(request_path)],
                                                  out / (name + ".log"))
                        result["ambient_cpu"]["compiler_load_detected"].extend(load["compiler_load_detected"])
                        remaining = [s for s in followup.inventory(paths.values()) if int(s.split(None, 1)[0]) != server_pid]
                        result.update(case=case["id"], version=version, repeat=repeat, output_relative=name,
                                      remaining_engine_processes=remaining, client_order=order, attempt=attempt)
                        retry = (version != "candidate" and attempt < REFERENCE_TIMEOUT_ATTEMPTS
                                 and result["returncode"] != 0 and not remaining and not result["surviving_process_group"]
                                 and REFERENCE_TIMEOUT in (out / (name + ".log")).read_text(errors="replace"))
                        if retry:
                            result["superseded_by_retry"] = True
                            manifest["reference_timeout_retries"].append(result)
                        else:
                            manifest["runs"].append(result)
                        bench.save(out / "manifest.json", manifest)
                        print(name, result["returncode"], round(result["seconds"], 2), flush=True)
                        if remaining or result["surviving_process_group"] or (a.smoke and result["returncode"] and not retry):
                            manifest.update(status="fail", finished_unix=time.time())
                            bench.save(out / "manifest.json", manifest)
                            raise RuntimeError("failed smoke or leaked process; results retained")
                        if not retry:
                            break
            if followup.inventory(paths.values()):
                raise RuntimeError("server/engine survived fixture cleanup")
    if any(bench.sha(path) != expected for path, expected in hashes.items()):
        raise RuntimeError("input changed during measurement")
    manifest.update(finished_unix=time.time(), status="pass" if all(r["returncode"] == 0 for r in manifest["runs"]) else "fail")
    bench.save(out / "manifest.json", manifest)
    if manifest["status"] != "pass":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
