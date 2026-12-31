#!/usr/bin/env python3
"""Build the 0.13.0 evidence for a clean checkout of the candidate.

Use the candidate checkout, private phone stand, release measurements and a
new output path. The dry run checks LAN events only and writes no archive.
"""
import datetime, hashlib, importlib.util, json, math, os, pathlib, re, shutil, statistics, subprocess, sys, zipfile

if not __debug__:
    raise RuntimeError("assertions must be enabled")
R = pathlib.Path(os.environ["REL"]).resolve(strict=True)
CANDIDATE = os.environ["REV"]
assert re.fullmatch("[0-9a-f]{40}", CANDIDATE)
DRY = os.environ.get("V013_DRY") == "1"
STAND, PERF = R / "phones", R / "perf"
E, PUB = R / "evidence", pathlib.Path(os.environ["OUTPUT"]).resolve()
assert R in PUB.parents and not PUB.exists()
CLONE = pathlib.Path(os.environ["CANDIDATE"]).resolve(strict=True)
git = lambda *a: subprocess.run(["git", "-C", str(CLONE), *a], capture_output=True, text=True).stdout.strip()
REV, TREE = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
assert REV == CANDIDATE and TREE == os.environ["TREE"]
assert git("remote", "get-url", "origin") in {"https://github.com/aimalygin/xray-rust.git","git@github.com:aimalygin/xray-rust.git"}
assert not git("status", "--porcelain"), "the stand's candidate clone is not clean"
DATE = datetime.date.fromisoformat(os.environ["CAMPAIGN_DATE"])
NAME = f"{DATE}-v0130-candidate"
S, RELEASES = PUB / "docs/device-results" / NAME, PUB / "docs/releases"

spec = importlib.util.spec_from_file_location("check_v013", CLONE / "scripts/check-v013-release-evidence.py")
CHECK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CHECK)
POLICY = CHECK.POLICY
CHECK = CHECK.V012.V011

sha = lambda p: hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
IDENT = {"iosLib": sha(STAND / "apple/libxray_ffi.a"),
         "iosTunnel": sha(STAND / "apple/XrayClient.app/PlugIns/Tunnel.appex/Tunnel.debug.dylib"),
         "iosProjectionTunnel": sha(STAND / "apple/XrayClient-projection.app/PlugIns/Tunnel.appex/Tunnel.debug.dylib"),
         "androidLib": sha(STAND / "android/ffi/jniLibs/arm64-v8a/libxray_ffi.so"),
         "androidProbeApk": sha(STAND / "android/deviceprobe-debug.apk"),
         "androidHostApk": sha(STAND / "android/devicehost-debug.apk"),
         "hostCli": sha(PERF / "bin/cand"), "referenceXray": sha(pathlib.Path(os.environ["REF"]))}
phone_sums = {line.split()[0] for line in (STAND / "phone-SHA256SUMS").read_text().splitlines()}
assert len(phone_sums) == 6 and phone_sums == {v for k,v in IDENT.items() if k not in ("hostCli", "referenceXray")}
SHORT = REV[:8]
BUILD_IOS = f"{SHORT} (0.13.0 candidate): XrayClient Tunnel.debug.dylib {IDENT['iosTunnel'][:8]}…"
BUILD_PROJ = f"{SHORT} (0.13.0 candidate): projection build, Tunnel.debug.dylib {IDENT['iosProjectionTunnel'][:8]}…"
BUILD_ANDROID = (f"{SHORT} (0.13.0 candidate): Device Gate APK {IDENT['androidHostApk'][:8]}…, "
                 f"libxray_ffi.so arm64 {IDENT['androidLib'][:8]}…")

WAN_RUNS = ["ios-wan-reality", "ios-wan-hysteria2", "ios-wan-wireguard-idle", "ios-wan-xhttp-h3"]
VPS_RUNS = {"ios": ["ios-xicmp"], "android": ["android-xicmp"]}


def counted(platform):
    """The last attempt of every run: the queues stop at the first unexpected outcome, so it is the counted one."""
    runs = {}
    for run in sorted((STAND / "results" / platform).iterdir()):
        attempts = sorted(run.glob("attempt-*"), key=lambda p: int(p.name.split("-")[1]))
        if run.name != "diagnostics" and not run.name.startswith(("preflight-", "trial-", "wgtrial-", "burst-", "diag-", "repro-", "slow-", "page-")) and attempts:
            runs[run.name] = attempts[-1].name
    return runs


IOS, ANDROID = counted("ios"), counted("android")
if DRY:
    for run in WAN_RUNS:
        IOS.pop(run, None)
FAILED = [(platform, run, attempt.name)
          for platform, runs in (("ios", IOS), ("android", ANDROID)) for run, last in runs.items()
          for attempt in sorted((STAND / "results" / platform / run).glob("attempt-*")) if attempt.name != last]
OUTCOME = lambda platform, run, attempt: (STAND / "results" / platform / run / attempt / "outcome.txt").read_text().strip() \
    if (STAND / "results" / platform / run / attempt / "outcome.txt").exists() else "none"
for run, attempt in IOS.items():
    expected = "done:failed" if run == "ios-fakedns-negative" else "done:passed"
    assert OUTCOME("ios", run, attempt) == expected, (run, attempt, OUTCOME("ios", run, attempt))
for run, attempt in ANDROID.items():
    assert OUTCOME("android", run, attempt) in ("driver exit=0", "collector exit=0"), (run, attempt)

# ---------------------------------------------------------------- publication
publish, info = {}, {}  # published path -> source; published path -> (run, attempt, build)
for run, attempt in IOS.items():
    publish[f"ios/{run}-result.json"] = STAND / f"results/ios/{run}/{attempt}/result.json"
    info[f"ios/{run}-result.json"] = (run, attempt, BUILD_PROJ if "projection" in run else BUILD_IOS)
for run, attempt in ANDROID.items():
    publish[f"android/{run}/events.jsonl"] = STAND / f"results/android/{run}/{attempt}/device/events.jsonl"
    info[f"android/{run}/events.jsonl"] = (run, attempt, BUILD_ANDROID)
for path in sorted((STAND / "results").glob("wan-services-*.txt")):
    publish[f"wan/{path.name}"] = path
# Every failed attempt of a counted run: its own device output only, never fixture inputs or raw server logs.
for platform, run, attempt in FAILED:
    if platform == "ios":
        directory = STAND / f"results/ios/{run}/{attempt}"
        if (directory / "paused.txt").is_file():
            # Preserve the interrupted traffic log. The later cleanup-only
            # launch has no traffic and cannot stand in for the trial.
            source = directory / "interrupted.json"
            assert source.is_file()
            publish[f"failed/ios/{run}-{attempt}-interrupted.json"] = source
            publish[f"failed/ios/{run}-{attempt}-cleanup.json"] = directory / "cleanup-final.json"
        elif (directory / "result.json").is_file():
            publish[f"failed/ios/{run}-{attempt}-result.json"] = directory / "result.json"
        elif (directory / "result.partial.json").is_file():
            publish[f"failed/ios/{run}-{attempt}-partial.json"] = directory / "result.partial.json"
    else:
        source = STAND / f"results/android/{run}/{attempt}/device/events.jsonl"
        if source.exists():
            publish[f"failed/android/{run}-{attempt}/events.jsonl"] = source
if not DRY:
    publish["failed/README.md"] = E / "report/failed-README.md"
    for name in ["performance.json", "benchmark-raw.json", "build-manifest.json"]:
        publish[f"performance-features/{name}"] = PERF / "features" / name
    for name in ["perf-gate.json", "manifest.json"]:
        publish[f"perf-gate/{name}"] = PERF / "release" / name
    for rejected in sorted(PERF.glob("rejected-*")):
        gate = rejected / "release/perf-gate.json"
        assert json.loads(gate.read_text())["candidate"] == {"revision": REV, "tree": TREE}
        assert gate.resolve() != (PERF / "release/perf-gate.json").resolve()
        for name in ("perf-gate.json", "manifest.json"):
            publish[f"excluded/{rejected.name}/{name}"] = rejected / "release" / name
    for name in ["anchor", "prev", "cand", "harness"]:
        publish[f"performance-builds/{name}.json"] = PERF / f"build/{name}.json"
    trials = E / "trials"
    assert (trials / "measurements.json").is_file()
    for path in trials.glob("*.json"):
        publish["trials/" + path.name] = path
    for path in sorted((STAND / "preflight").glob("*")):
        publish["preflight/" + path.name] = path
for path in sorted((E / "tools").glob("*.py")):
    publish[f"tools/{path.name}"] = path
for path in sorted((STAND / "tools").rglob("*")):
    rel = path.relative_to(STAND / "tools")
    # fixture-v011 was the 602501cb stand's copy of candidate scripts; this stand runs the candidate's own.
    if (path.is_file() and not {"bin", "__pycache__", "fixture-v011"} & set(rel.parts) and path.suffix not in (".log", ".mp4")
            and path.name != "fixture-v011-sniff-dns.patch"):
        publish[f"tools/campaign/{rel.as_posix()}"] = path

HOME = str(pathlib.Path.home())
REDACT = [(str(pathlib.Path(os.environ["REF"]).resolve(strict=True)), "<reference-binary>"),
          (str(pathlib.Path(os.environ["REF"])), "<reference-binary>"), (str(CLONE), "<candidate-clone>"), (str(STAND), "<stand>"), (str(PERF), "<perf>"),
          (str(E), "<evidence>"), (str(PUB), "<publication>"), (str(R), "<release-dir>"),
          ("<repo>", "<repo>"), (HOME, "<home>")]
for engine in ("prev", "anchor"):
    manifest = json.loads((PERF / f"build/{engine}.json").read_text())
    assert sha(PERF / "bin" / engine) == manifest["sha256"]
    REDACT.insert(0, (manifest["path"], f"<frozen-build>/{engine}"))
vps = subprocess.run(["ssh", "-G", "xray-vps"], capture_output=True, text=True).stdout
vps = next(line.split()[1] for line in vps.splitlines() if line.startswith("hostname "))
FORBIDDEN = {"server address": vps, "account name": pathlib.Path.home().name,
             **json.loads((E / "private/identifiers.json").read_text())}
REDACT += [(value, f"<{label.lower().replace(' ', '-')}>") for label, value in FORBIDDEN.items()
           if label not in ("server address", "account name")]
PRIVATE = re.compile(r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
# The fixtures' credentials are erased when they stop; no UUID other than the fixed test ones (listed in
# private/allowed-uuids.json) and the iOS runtime instance ids may appear in a published file.
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
ALLOWED_UUIDS = {u.lower() for u in json.loads((E / "private/allowed-uuids.json").read_text())}

S.mkdir(parents=True)
RELEASES.mkdir(parents=True, exist_ok=True)
if not DRY:
    shutil.copyfile(E / "report/v0.13.0-owner-decisions.json", RELEASES / "v0.13.0-owner-decisions.json")
inventory = []


def sanitize(published, text):
    for old, new in REDACT:
        text = text.replace(old, new)
    for label, value in FORBIDDEN.items():
        assert value not in text, f"{label} in {published}"
    assert not PRIVATE.search(text), f"private address in {published}"
    # iOS probe rows name the tunnel runtime instance by a random UUID ("runtime"): not a credential.
    # The archive embeds validated device logs as JSON strings. Read their
    # escaped field quotes for this test without changing the content.
    fields = text.replace(chr(92) + chr(34), chr(34))
    runtimes = {u.lower() for u in re.findall(r'"runtime"\s*:\s*"([0-9a-fA-F-]{36})"', fields)}
    stray = {u.lower() for u in UUID.findall(text)} - ALLOWED_UUIDS - runtimes
    assert not stray, f"unknown UUID in {published}"
    return text


def put(published, source, text):
    data = source.read_bytes() if source else text.encode()
    text = sanitize(published, data.decode() if source else text)
    if published.endswith((".py", ".sh", ".md")) and text:
        text = text.rstrip("\n") + "\n"
    if published.endswith(".patch"):
        # An empty context line is accepted by git apply without the prefix.
        text = re.sub(r"(?m)^ $", "", text)
    target = S / published
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    inventory.append({"path": published, "sourcePath": sanitize(published, str(source)) if source else "(generated)",
                      "encoding": "redacted UTF-8", "sourceSHA256": hashlib.sha256(data).hexdigest(),
                      "publishedSHA256": hashlib.sha256(text.encode()).hexdigest()})


for published, source in sorted(publish.items()):
    put(published, source, None)

# ------------------------------------------- WireGuard idle restart: relay verdicts only
RESTART = {}


def relay_verdict(label, sources, since):
    out = subprocess.run([sys.executable, "scripts/check-v011-wireguard-restart.py", str(sources), str(since)],
                         cwd=CLONE, capture_output=True, text=True)
    verdict = json.loads(out.stdout) if out.stdout.strip().startswith("{") else {"output": out.stdout.strip()}
    RESTART[label] = {"exit": out.returncode, **verdict}
    return out.returncode == 0


if "ios-wan-wireguard-idle" in IOS:
    attempt = STAND / f"results/ios/ios-wan-wireguard-idle/{IOS['ios-wan-wireguard-idle']}"
    rows = json.loads((attempt / "result.json").read_text())
    idle = [x for x in rows if x.get("event") == "idle-start"]
    assert len(idle) == 1 and idle[0]["seconds"] == 420, "one seven-minute idle interval"
    assert relay_verdict("apple/ios-wan-wireguard-idle", attempt / "wireguard-sources.jsonl", idle[0]["time"])
put("wireguard-idle-restart.json", None, json.dumps(RESTART, indent=2) + "\n")

# ------------------------------------------------------------------- scenarios
load = lambda p: json.loads((S / p).read_text())
apple = {p: load(p) for p in publish if p.startswith("ios/") and p.endswith("-result.json")}
android = {p: [json.loads(l) for l in (S / p).read_text().splitlines() if l.strip()]
           for p in publish if p.startswith("android/") and p.endswith("events.jsonl")}


def stamp(row):
    if "hostTime" in row:
        return row["hostTime"]
    return datetime.datetime.fromisoformat(row["time"].replace("Z", "+00:00")).timestamp()


def duration(rows):
    times = [stamp(x) for x in rows if "hostTime" in x or "time" in x]
    assert len(times) > 1
    return max(1, math.ceil(max(times) - min(times)))


artifacts, used = {}, set()


def artifact(platform, kind, value=None, raw=None):
    path = f"{platform}/{kind}.json"
    payload = raw if raw is not None else (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
    artifacts[path] = payload
    return {"kind": kind, "path": path, "sha256": hashlib.sha256(payload).hexdigest()}


def source_payload(paths):
    used.update(paths)
    return {p: {"sha256": hashlib.sha256((S / p).read_bytes()).hexdigest(), "text": (S / p).read_text()}
            for p in sorted(paths)}


timeline = {"apple": {}, "android": {}}


def scenario(platform, ident, selections, proofs, scope):
    """proofs: transition -> predicate over the selected rows; each must match at least once."""
    records = apple if platform == "apple" else android
    evidence, seconds, selected = [], 0, []
    for path, predicate in selections:
        if DRY and path not in records:
            continue
        indexed = [(i, x) for i, x in enumerate(records[path]) if predicate(x)]
        assert indexed, (platform, ident, path)
        selected += [(path, x) for _, x in indexed]
        seconds += duration([x for _, x in indexed])
        evidence.append({"source": path, "run": info[path][0], "attempt": info[path][1], "build": info[path][2],
                         "eventIndexes": [i for i, _ in indexed], "first": stamp(indexed[0][1]),
                         "last": stamp(indexed[-1][1]), "durationSeconds": duration([x for _, x in indexed])})
    counts, sources = {}, {}
    for transition, proof in proofs.items():
        hits = [path for path, x in selected if proof(x)]
        counts[transition] = len(hits)
        if DRY and not hits:
            print(f"dry run: {platform} {ident} {transition} has no proof (WAN or VPS run)")
            continue
        assert hits, (platform, ident, transition)
        sources[transition] = sorted(set(hits))
    required = POLICY.device_transitions(platform, ident)
    # The policy names the transitions of the v0.13 scenarios; the shared ones (as in 0.9.0) carry their own proofs.
    assert required <= set(proofs) and (not required or required == set(proofs)), (platform, ident, sorted(required ^ set(proofs)))
    if platform == "android":
        assert not set(proofs) & {"wifi-cellular-wifi", "xhttp-h3-network-change"}, ident
    timeline[platform][ident] = {"scope": scope, "evidence": evidence, "transitions": list(proofs),
                                 "provingEventCounts": counts, "provingSources": sources}
    return {"id": ident, "durationSeconds": seconds, "transitions": list(proofs), "trafficResult": "pass", "result": "pass"}


ok = lambda x: x.get("result") == "passed"
ev = lambda name, extra=lambda x: True: (lambda x: x.get("event") == name and ok(x) and extra(x))
kind = lambda name, extra=lambda x: True: (lambda x: x.get("kind") == name and extra(x))
allrows = lambda x: True
V4, V6 = "198.51.100.7", "2001:db8::7"
domain = lambda x: str(x.get("host", "")).endswith(".test")
proto = lambda p: (lambda x: str(x.get("protocol", "")).split(":")[0] == p)
stage = lambda *stages: ev("transition-recovered", lambda x: x.get("stage") in stages)
L = "ios/"


def wan_complete(path, protocol):
    if DRY and path not in apple:
        return
    rows = apple[path]
    assert rows[-1]["event"] == "complete" and ok(rows[-1]), path
    for name in ("cellular", "wifi", "after-unlock"):
        assert any(stage(name)(x) and proto(protocol)(x) for x in rows), (path, name)
    assert any(x.get("event") == "lock-interval" and x.get("seconds", 0) >= 15 for x in rows), (path, "lock-interval")


smoke_proofs = lambda: {"ipv4-tcp": ev("tcp", lambda x: x.get("host") == V4), "ipv6-tcp": ev("tcp", lambda x: x.get("host") == V6),
                        "ipv4-udp": ev("udp", lambda x: x.get("transition") == "ipv4-udp"),
                        "ipv6-udp": ev("udp", lambda x: x.get("transition") == "ipv6-udp"),
                        "domain-destination": ev("tcp", domain), "routed-dns": ev("dns-anchor"),
                        "start-stop": ev("disconnected")}
asce = []
# The three carriers this release moved: LAN smoke, lifecycle and resources, then the owner-driven WAN run.
for p, lan, wan, label in [("vless-reality", "ios-reality", "ios-wan-reality", "vless-reality"),
                           ("hysteria2", "ios-full", "ios-wan-hysteria2", "hysteria2"),
                           ("wireguard", "ios-full", "ios-wan-wireguard-idle", "wireguard")]:  # its rows say "wireguard:idle"
    files = [L + f"{lan}-{m}-result.json" for m in ("smoke", "lifecycle", "resources")]
    wan_complete(L + f"{wan}-result.json", label)
    sel = [(f, proto(p)) for f in files] + [(L + f"{wan}-result.json", allrows)]
    proofs = {**smoke_proofs(),
              "cancel-active-flow": lambda x: x.get("event") == "connection-close-verified",
              "reconnect": lambda x: x.get("event") in ("traffic-after-close", "rapid-restart", "startup-cancelled") and ok(x),
              "wifi-cellular-wifi": stage("cellular", "wifi"), "lock-wake": stage("after-unlock"),
              "resource-recovery": ev("resource-complete")}
    scope = ("LAN smoke, lifecycle and resources on this candidate's build, plus the owner-driven iPhone WAN run "
             "(Wi-Fi to cellular to Wi-Fi, lock/wake) against the pinned Xray-core on the owner's VPS, on the same build. "
             "Cancellation means verified local connection closure.")
    if p == "wireguard":
        proofs["idle-device-restart"] = ev("idle-restart", lambda x: x.get("transition") == "idle-device-restart")
        scope += (" WireGuard's idle step runs after lock/wake in the WAN run: seven idle minutes with no flow, then TCP "
                  "and UDP of both families on the same runtime, and the relay saw a handshake from a new source after "
                  "the idle time began (wireguard-idle-restart.json; the relay log itself names addresses and is not "
                  "published).")
    asce.append(scenario("apple", p, sel, proofs, scope))
asce.append(scenario("apple", "tun-sniffing", [(L + "ios-sniff-result.json", allrows)],
                     {t: ev("sniff", lambda x, t=t: x.get("transition") == t) for t in sorted(CHECK.SNIFFING_TRANSITIONS)},
                     "This candidate's build, LAN. sniff:imported passes only through XrayPacketTunnelProvider's routeOnly "
                     "migration after its keychain read."))
asce.append(scenario("apple", "profile-import", [(L + "ios-import-result.json", allrows)],
                     {"vmess-link-plain": ev("link-import", lambda x: x.get("transition") == "vmess-link-plain"),
                      "xray-json-subscription": ev("disconnected", proto("xray-json-subscription")),
                      "invalid-input-redaction": ev("invalid-import-redaction")},
                     "This candidate's build, LAN: a base64 JSON vmess:// link without TLS, a full Xray JSON subscription "
                     "with traffic, and rejected/redacted malformed imports."))
wan_complete(L + "ios-wan-xhttp-h3-result.json", "xhttp-h3")
legacy = {p: (L + "ios-legacy-v010-result.json") for p in CHECK.V09_PROTOCOLS}
legacy |= {p: (L + "ios-v010-smoke-result.json") for p in CHECK.V010_CARRIERS}
legacy |= {p: (L + "ios-smoke-v010-result.json") for p in CHECK.V010_SMOKE - {"xicmp"}}
legacy["xicmp"] = L + "ios-xicmp-result.json"
asce.append(scenario("apple", "legacy-regression",
                     [(f, allrows) for f in sorted(set(legacy.values()))] + [(L + "ios-wan-xhttp-h3-result.json", allrows)],
                     {p: lambda x, p=p, f=f: ev("disconnected", proto(p))(x) for p, f in sorted(legacy.items())}
                     | {"xhttp-h3-network-change": lambda x: stage("cellular", "wifi")(x) and proto("xhttp-h3")(x)},
                     "Every carrier, mask and bridge 0.10.x shipped, one smoke pass each on this candidate's build: the "
                     "twelve 0.9.0 protocols, mKCP and MASQUE, and the seven 0.10 masks and bridges on the LAN; xicmp "
                     "against the pinned Xray-core xicmp server running as root on the owner's Linux VPS, with the "
                     "fixture's --vless-encryption; and XHTTP H3 keeping its connection across Wi-Fi to cellular to Wi-Fi "
                     "(WAN, owner-driven)."))
shared_proofs = {"tcp-udp-domain-routed-dns": ev("udp"), "active-close-and-recovery": ev("traffic-after-close")}
for p in ["vless-encryption", "ip-on-demand", "xhttp-download-session"]:
    sel = [(L + "ios-shared-result.json", lambda x, p=p: x.get("protocol") == p)]
    proofs = dict(shared_proofs)
    if p == "ip-on-demand":
        sel += [(L + f"ios-fakedns-{phase}-result.json", allrows) for phase in ["negative", "recovery"]]
        proofs["fakedns-positive-asis-negative-recovery"] = lambda x: x.get("event") == "dns-fakeip-anchor"
    asce.append(scenario("apple", p, sel, proofs,
                         "This candidate's build. The expected AsIs negative is retained as failed traffic "
                         "and evaluated as a successful negative control, not a successful flow."))
asce.append(scenario("apple", "cancellation",
                     [(L + f"ios-full-{m}-result.json", allrows) for m in ("lifecycle", "smoke")],
                     {"startup-cancel-restart": ev("startup-cancelled"), "rapid-restart": ev("rapid-restart"),
                      "active-local-connection-close-verified": lambda x: x.get("event") == "connection-close-verified"},
                     "This candidate's build. Local cancellation and recovery over Hysteria2 and WireGuard."))
asce.append(scenario("apple", "host-adapter-projection",
                     [(L + f"ios-projection-{p}-result.json", allrows) for p in ["file-descriptor", "packet-pump"]],
                     {"fd-and-packet-pump": ev("host-adapter-projection"),
                      "actual-tcp-udp-callback-counters": ev("host-adapter-projection",
                                                             lambda x: x["tcpCallbacks"] > 0 and x["udpCallbacks"] > 0)},
                     "This candidate's projection build: Debug provider observation hooks "
                     "(tools/campaign/ios-projection-build-v013.patch); native library unchanged."))

A = "android/"
traffic = lambda t: kind("traffic", lambda x, t=t: t in x.get("transitions", []))
six = ["ipv4-tcp", "ipv6-tcp", "ipv4-udp", "ipv6-udp", "domain-destination", "routed-dns"]
dsc = []
for p, runs in [("vless-reality", ["android-reality", "android-cancel-reality", "android-resources-reality"]),
                ("hysteria2", ["android-v07", "android-cancel-v07", "android-resources-v07"]),
                ("wireguard", ["android-v07", "android-cancel-v07", "android-resources-v07", "android-wg-idle"])]:
    for backend in ["file-descriptor", "packet-pump"]:
        cases = {p, "wireguard-idle"} if p == "wireguard" else {p}
        pred = lambda x, c=cases, b=backend: x.get("case") in c and x.get("backend") == b
        sel = [(A + f"{r}/events.jsonl", pred) for r in runs]
        proofs = {t: traffic(t) for t in six}
        proofs |= {"start-stop": kind("case-pass"),
                   "cancel-active-flow": kind("local-active-cancellation", lambda x: x["localCancellationPassed"]),
                   "reconnect": kind("cancel-start-recovery"),
                   "lock-wake": kind("lock-wake", lambda x: "lock-wake" in x.get("transitions", [])),
                   # The case passed only if its resources recovered and its traffic passed after the bursts.
                   "resource-recovery": kind("resource-case-complete",
                                             lambda x: x["resourcePassed"] is True and x["trafficPassed"] is True)}
        scope = ("This candidate's build on the Samsung, this TUN backend, LAN. Lock/wake: the screen off over adb for 60 s, "
                 "then TCP and UDP of both families on the same runtime. wifi-cellular-wifi is not tested on Android: the Samsung "
                 "has no cellular service (owner decision of 2026-12-30, both backends). Cancellation is local active closure with traffic recovery. "
                 "Resources: 240 HTTP and 480 UDP requests per burst, 32 at once, two cycles; the case's traffic must "
                 "pass after the bursts.")
        if p == "wireguard":
            proofs["idle-device-restart"] = kind("idle-restart", lambda x: "idle-device-restart" in x.get("transitions", [])
                                                 and x.get("relay", {}).get("fresh") is True)
            scope += (" WireGuard's idle step: seven idle minutes after lock/wake, then both families again on the same "
                      "runtime, with a handshake from a new relay source after the idle time began.")
        dsc.append(scenario("android", f"{p}-{backend}", sel, proofs, scope))
for t in CHECK.SNIFFING_TRANSITIONS:
    for backend in ["file-descriptor", "packet-pump"]:
        assert any(x["kind"] == "sniff" and t in x["transitions"] and x["passed"] is True and x["backend"] == backend
                   for x in android[A + "android-sniff/events.jsonl"]), (t, backend)
dsc.append(scenario("android", "tun-sniffing", [(A + "android-sniff/events.jsonl", allrows)],
                    {t: kind("sniff", lambda x, t=t: t in x.get("transitions", []) and x.get("passed") is True)
                     for t in sorted(CHECK.SNIFFING_TRANSITIONS)},
                    "This candidate's build, both TUN backends, LAN. sniff-imported passes only through XrayVpnService's "
                    "routeOnly migration of the configuration startXrayTunnel takes."))
dsc.append(scenario("android", "profile-import", [(A + "android-import/events.jsonl", allrows)],
                    {"vmess-link-plain": kind("link-import", lambda x: x.get("transition") == "vmess-link-plain"
                                              and x.get("passed") is True),
                     "xray-json-subscription": kind("case-pass", lambda x: x.get("case") == "xray-json-subscription"),
                     "invalid-input-redaction": kind("invalid-import-control", lambda x: x.get("passed") is True
                                                     and x.get("markerAbsentFromHostLog", True) is True)},
                    "This candidate's build: a base64 JSON vmess:// link without TLS, a full Xray JSON subscription on "
                    "both backends, and malformed-input rejection/redaction."))
CASES = {p: p for p in CHECK.V09_PROTOCOLS} | {"mkcp": "mkcp-vless", "masque": "masque-h3", "xdns": "xdns-mkcp",
                                               "realm": "realm-mkcp", "sudoku": "sudoku-tcp", "xmc": "xmc-tcp",
                                               "header-custom": "header-custom-tcp", "xdrive": "xdrive-s3",
                                               "vless-reverse": "vless-reverse-bridge", "xicmp": "xicmp-mkcp"}
RUN = {p: "android-legacy-v010" for p in CHECK.V09_PROTOCOLS} | {"mkcp": "android-v010", "masque": "android-v010",
                                                                 "xicmp": "android-xicmp"}
RUN |= {p: "android-smoke-v010" for p in CHECK.V010_SMOKE - {"xicmp"}}
for p, case in CASES.items():
    path = A + f"{RUN[p]}/events.jsonl"
    if DRY and path not in android:
        continue
    for backend in ["file-descriptor", "packet-pump"]:
        assert any(x["kind"] == "case-pass" and x.get("case") == case and x["backend"] == backend for x in android[path]), (p, backend)
dsc.append(scenario("android", "legacy-regression",
                    [(A + f"{r}/events.jsonl", lambda x, cs=set(CASES.values()): x.get("case") in cs) for r in sorted(set(RUN.values()))],
                    {p: kind("case-pass", lambda x, c=c: x.get("case") == c) for p, c in sorted(CASES.items())},
                    "Every carrier, mask and bridge 0.10.x shipped, on both Android backends and this candidate's build: "
                    "LAN, except xicmp against the pinned Xray-core xicmp server running as root on the owner's Linux VPS. "
                    "xhttp-h3-network-change is not tested on Android: the Samsung has no cellular service (owner decision of 2026-12-30, both backends)."))
for p in ["vless-encryption", "ip-on-demand", "xhttp-download-session"]:
    pred = lambda x, p=p: x.get("case") == p or (p == "ip-on-demand" and x["kind"].startswith("ip-"))
    proofs = {"both-tun-backends": kind("case-pass"), "tcp-udp-domain-routed-dns": kind("traffic"),
              "close-recovery": kind("close-recovery")}
    if p == "ip-on-demand":
        proofs["asis-negative-and-recovery"] = kind("ip-on-demand-recovery-control")
    dsc.append(scenario("android", p, [(A + "android-shared/events.jsonl", pred)], proofs,
                        "This candidate's build, physical Android traffic and controls."))
dsc.append(scenario("android", "cancellation",
                    [(A + f"{r}/events.jsonl", allrows) for r in ("android-cancel-tcp-v09", "android-cancel-udp-v09")],
                    {"local-active-close": kind("local-active-cancellation", lambda x: x["localCancellationPassed"]),
                     "remote-eof-within-bound": kind("local-active-cancellation", lambda x: x["remoteCloseBoundPassed"]),
                     "delayed-udp-cancel": kind("udp-active-cancelled"), "traffic-recovery": kind("udp-cancel-recovery")},
                    "In 0.9.0 form over the 0.9.0 protocols (SOCKS, HTTP, HTTPS, Shadowsocks AEAD): 16 local TCP "
                    "cancellations, remote EOF inside the bound in every one, and 8 delayed UDP cancellations with recovery. "
                    "The full set's cancellation runs feed cancel-active-flow of their own scenarios."))
dsc.append(scenario("android", "host-adapter-projection",
                    [(A + "android-shared/events.jsonl", lambda x: x["kind"] in ["host-adapter-projection", "projection-controls-complete"])],
                    {"included-uid-tcp-udp": kind("host-adapter-projection", lambda x: x.get("passed") is True),
                     "controls-complete": kind("projection-controls-complete")},
                    "Actual Android host admission counters and traffic controls."))
for platform, scenarios in (("apple", asce), ("android", dsc)):
    ids = {x["id"] for x in scenarios}
    assert ids == POLICY.scenarios(platform), (platform, sorted(ids ^ POLICY.scenarios(platform)))

# ------------------------------------------------------------------- resources
bounds, apple_samples = [], []
for path in [L + "ios-full-resources-result.json", L + "ios-reality-resources-result.json"]:
    res = apple[path]
    apple_samples += res
    for protocol in sorted({e["protocol"] for e in res if e.get("event") == "sample"}):
        samples = [e for e in res if e.get("event") == "sample" and e["protocol"] == protocol]
        baseline = next(e for e in samples if e["stage"] == "baseline")
        recover = [e for e in samples if e["stage"].startswith("recovery")]
        # As 0.10.0 and 0.10.1 (owner decision of 2026-11-15, standing): Apple RSS growth is bounded per protocol by
        # Android's rule, max(8 MiB, 25% of the RSS after the first cycle's recovery: the median of cycle 1's
        # recovery-8 stage); footprint and threads keep 8 MiB and 8.
        first = statistics.median(e["rss"] for e in samples if e["cycle"] == 1 and e["stage"] == "recovery-8")
        second = statistics.median(e["rss"] for e in samples if e["cycle"] == 2 and e["stage"] == "recovery-8")
        limits = {"rss": max(8388608, math.ceil(first * .25)), "footprint": 8388608, "threads": 8}
        growth = {k: max(0, max(e[k] for e in recover) - baseline[k]) for k in limits}
        bounds.append({"protocol": protocol, "source": path, "baseline": baseline, "growth": growth, "limits": limits,
                       "withinBounds": all(growth[k] <= v for k, v in limits.items()), "recoverySamples": len(recover),
                       "rssAfterFirstCycleRecovery": first, "rssAfterSecondCycleRecovery": second,
                       "rssGrowthBetweenCycleRecoveries": second - first,
                       "complete": any(e["event"] == "resource-complete" and ok(e) and e["protocol"] == protocol for e in res)})
assert {x["protocol"].split(":")[0] for x in bounds} == CHECK.FULL_PROTOCOLS and all(x["complete"] for x in bounds), bounds
APPLE_BOUNDS_FAILED = [{"protocol": x["protocol"], "growth": x["growth"], "limits": x["limits"]}
                       for x in bounds if not x["withinBounds"]]
android_resources = [x for r in ("android-resources-reality", "android-resources-v07")
                     for x in android[A + f"{r}/events.jsonl"] if x["kind"].startswith("resource")]
recover = [x for x in android_resources if x["kind"] == "resource-recovery"]
complete = [x for x in android_resources if x["kind"] == "resource-case-complete"]
assert len(recover) == 6 and all(x["passed"] for x in recover), recover
assert DRY or (len(complete) == 6 and all(x["resourcePassed"] and x["trafficPassed"] for x in complete)), complete
alim = {"residentMemoryGrowthBytes": max(x["limits"]["rss"] for x in bounds), "threadGrowth": 8, "fatalErrors": 0,
        "unrecoveredTransitions": 0}
aobs = {"residentMemoryGrowthBytes": max(x["growth"]["rss"] for x in bounds),
        "threadGrowth": max(x["growth"]["threads"] for x in bounds), "fatalErrors": 0, "unrecoveredTransitions": 0}
dlim = {"residentMemoryGrowthBytes": max(max(8388608, math.ceil(x["rss"][0] * .25)) for x in recover),
        "threadGrowth": 4, "fatalErrors": 0, "unrecoveredTransitions": 0}
dobs = {"residentMemoryGrowthBytes": max(0, max(x["rssGrowthBytes"] for x in recover)),
        "threadGrowth": max(0, max(x["threadGrowth"] for x in recover)), "fatalErrors": 0, "unrecoveredTransitions": 0}
(E / "report").mkdir(parents=True, exist_ok=True)
(E / "report/apple-bounds.json").write_text(json.dumps(bounds, indent=1) + "\n")


# ------------------------------------------------------------- README tables
def table(platform):
    lines = ["| Scenario | Transitions | Runs (attempt) | Build |", "| --- | --- | --- | --- |"]
    for ident, entry in timeline[platform].items():
        groups = {}
        for transition in entry["transitions"]:
            groups.setdefault(tuple(entry["provingSources"].get(transition, ["(dry run: none)"])), []).append(transition)
        for sources, transitions in groups.items():
            runs = ", ".join(f"`{info[s][0]}` ({info[s][1]})" if s in info else s for s in sources)
            builds = "; ".join(sorted({info[s][2] for s in sources if s in info}))
            lines.append(f"| `{ident}` | {', '.join(transitions)} | {runs} | {builds} |")
    return "\n".join(lines)


MiB = lambda b: f"{b / 1048576:.2f} MiB"
by = {x["protocol"].split(":")[0]: x for x in bounds}
summary = {"apple": [(k, v["growth"], v["limits"], v["rssGrowthBetweenCycleRecoveries"]) for k, v in sorted(by.items())],
           "android": [(x["case"], x["backend"], x["rssGrowthBytes"], x["threadGrowth"]) for x in recover]}
print(json.dumps({"appleScenarios": len(asce), "androidScenarios": len(dsc), "resources": summary,
                  "appleBoundsFailed": APPLE_BOUNDS_FAILED, "failedAttempts": FAILED}, indent=1, default=str))
if DRY:
    (E / "report/dry-apple-table.md").write_text(table("apple") + "\n")
    (E / "report/dry-android-table.md").write_text(table("android") + "\n")
    print("dry run: no archive written")
    sys.exit(0)
if APPLE_BOUNDS_FAILED:
    print(json.dumps({"stopped": "Apple resource growth outside the bounds; no archive written",
                      "failed": APPLE_BOUNDS_FAILED, "tree": str(S)}, indent=2))
    sys.exit(3)

readme = (E / "report/README.md").read_text().replace("{{APPLE_TABLE}}", table("apple")).replace("{{ANDROID_TABLE}}", table("android"))
put("README.md", None, readme)
inv = {"candidate": REV, "files": sorted(inventory, key=lambda x: x["path"]),
       "scope": "sanitized records of the 0.13.0 candidate's campaign; every counted device run used this candidate's build, "
                "and the comparison runs in trials/measurements.json name theirs; "
                "every failed attempt of a counted run retained"}
(S / "inventory.json").write_text(json.dumps(inv, indent=2) + "\n")

METHOD = ("Apple (this candidate's build): growth is the maximum recovery sample minus the pre-load baseline, per protocol, "
          "as in 0.9.0. Footprint is bounded at 8 MiB and threads at 8, the documented criterion the probe enforces ("
          + "; ".join(f"{k}: footprint +{MiB(v['growth']['footprint'])}, threads +{v['growth']['threads']}" for k, v in sorted(by.items()))
          + "). RSS growth is bounded per protocol by 0.10.0's rule (owner decision of 2026-11-15, standing): max(8 MiB, "
          "25% of the RSS after the first cycle's recovery, the median of cycle 1's recovery-8 stage) — "
          + "; ".join(f"{k}: grew {MiB(v['growth']['rss'])} against {MiB(v['limits']['rss'])}, and {MiB(max(0, v['rssGrowthBetweenCycleRecoveries']))} "
                      f"from the first cycle's recovery to the second's" for k, v in sorted(by.items()))
          + ". The manifest limit is the larger of the per-protocol limits, and each protocol is checked against its own. "
          "Android (this candidate): per-case max(8 MiB, 25% of the first recovery RSS) and 4 threads, fixed before "
          "measurement; the manifest limit is the maximum of those limits and each case was checked on its own. Android "
          "stress: 240 HTTP and 480 UDP requests per burst, 32 at once, for VLESS+REALITY, Hysteria2 and WireGuard on both "
          "backends, and a case passes only if its traffic passes after the bursts.")
DEVICE_OS = json.loads((E / "report/attempts.json").read_text())["os"]
devices = []
for platform, scenarios, limits, observed, model, osver, arch, logs in [
        ("apple", asce, alim, aobs, "iPhone 17 Pro Max (iPhone18,2)", DEVICE_OS["apple"], "arm64", apple),
        ("android", dsc, dlim, dobs, "Samsung SM-A145F", DEVICE_OS["android"], "arm64-v8a", android)]:
    selected = sorted({e["source"] for t in timeline[platform].values() for e in t["evidence"]})
    assert set(selected) == set(logs), (platform, sorted(set(logs) ^ set(selected)))
    profile = {"scope": "Resource growth on measured recovery windows. Zero fatal/unrecovered counts apply to accepted success "
                        "paths; failed attempts and negative controls are retained, not erased.",
               "limits": limits, "observed": observed, "method": METHOD,
               "evaluation": bounds if platform == "apple" else recover,
               "samples": apple_samples if platform == "apple" else android_resources}
    arts = [artifact(platform, "resource-profile", profile),
            artifact(platform, "sanitized-log", {"scope": "All counted attempts, including negative controls; failed attempts "
                                                          "are under failed/ in the report", "sources": source_payload(logs.keys())}),
            artifact(platform, "transition-timeline", timeline[platform])]
    devices.append({"platform": platform, "physical": True, "model": model, "osVersion": osver, "architecture": arch,
                    "durationSeconds": sum(duration(logs[f]) for f in selected), "scenarios": scenarios,
                    "limits": limits, "observed": observed, "artifacts": arts, "result": "pass"})

# ----------------------------------------------------------------- performance
features = load("performance-features/performance.json")
assert features["result"] == "pass"
measurements = features["measurements"]
assert sorted(m["id"] for m in measurements) == sorted(POLICY.measurement_comparisons)
paths = [f["path"] for f in inventory]
perfarts = [artifact("performance", "benchmark-raw", source_payload(
    ["performance-features/benchmark-raw.json"] + [p for p in paths if p.startswith("trials/")]))]
perfarts.append(artifact("performance", "build-manifest", source_payload(
    ["performance-features/build-manifest.json", "perf-gate/manifest.json"]
    + [f"performance-builds/{n}.json" for n in ("anchor", "prev", "cand", "harness")])))
perfarts.append(artifact("performance", "perf-gate", raw=(S / "perf-gate/perf-gate.json").read_bytes()))
used.add("perf-gate/perf-gate.json")
owner = json.loads((RELEASES / "v0.13.0-owner-decisions.json").read_text())
perfarts.append(artifact("performance", "known-limitations",
                         {"ownerDecision": owner, "report": (S / "README.md").read_text(), "inventory": inv,
                          "supportingEvidence": source_payload([p for p in paths if p not in used])}))
manifest = {"schemaVersion": 5, "candidate": {"revision": REV, "tree": TREE, "dirty": False}, "devices": devices,
            "performance": {"profile": "release", "clean": True, "measurements": measurements,
                            "artifacts": perfarts, "result": "pass"}, "result": "pass"}
artifacts["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
assert owner["candidateCommit"] == REV and owner["candidateTree"] == TREE
archive = RELEASES / "v0.13.0-device-evidence.zip"
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name, data in sorted(artifacts.items()):
        zinfo = zipfile.ZipInfo(name, date_time=(DATE.year, DATE.month, DATE.day, 0, 0, 0))
        zinfo.compress_type = zipfile.ZIP_DEFLATED
        zinfo.external_attr = 0o100644 << 16
        sanitize(name, data.decode())
        z.writestr(zinfo, data)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
(E / "schema5-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
check = subprocess.run([sys.executable, "scripts/check-v013-release-evidence.py", str(archive), REV, TREE],
                       cwd=CLONE, capture_output=True, text=True)
(E / "validation").mkdir(exist_ok=True)
(E / "validation/check-v013-release-evidence.txt").write_text(
    f"$ python3 scripts/check-v013-release-evidence.py <zip> {REV} {TREE}   (from the stand's clean candidate clone)\n"
    f"exit {check.returncode}\n{check.stdout}{check.stderr}")
descriptor = {"candidateCommit": REV, "candidateTree": TREE, "archive": archive.name, "archiveSHA256": digest,
              "schemaVersion": 5,
              "localValidation": ("passed with the candidate's unchanged check-v013-release-evidence.py"
                                  if check.returncode == 0 else "FAILED"),
              "workflowValidation": "pending", "publication": "pending validation and canonical artifacts",
              "scope": "Physical iPhone and Samsung runs under the v0.13 profile, every run on the 0.13.0 candidate's build: "
                       "the LAN runs of both phones, the iPhone's four owner-driven WAN runs (VLESS+REALITY, Hysteria2, "
                       "WireGuard with its idle restart, XHTTP H3) and both phones' xicmp runs against the owner's VPS; the "
                       "schema-5 feature metrics and the five-engine performance gate. Every failed attempt of a counted run is "
                       "retained. One failed diagnostic run was not kept, see failed/README.md in the report.",
              "workflowRun": "pending"}
(RELEASES / "v0.13.0-device-evidence.json").write_text(json.dumps(descriptor, indent=2) + "\n")
print(json.dumps({"archive": str(archive), "sha256": digest, "bytes": archive.stat().st_size, "check": check.returncode,
                  "checkOutput": (check.stdout + check.stderr).strip(), "publishedFiles": len(inventory) + 1,
                  "metrics": [(m["id"], round(statistics.median(m["samples"]), 2), m["comparison"], round(m["threshold"], 3))
                              for m in measurements]}, indent=2))

if check.returncode:
    sys.exit(check.returncode)
