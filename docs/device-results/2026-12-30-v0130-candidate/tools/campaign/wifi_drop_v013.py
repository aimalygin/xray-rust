#!/usr/bin/env python3
"""Supplementary Android check of 0.13.0: Wi-Fi goes away and comes back under a running VPN.

NOT wifi-cellular-wifi: the phone has no cellular service, so it has no network at all while Wi-Fi
is off, and the same Wi-Fi network returns. Uses the candidate's own driver for every adb step.
Per case and backend: baseline, a 5 s and a 30 s drop with no probe traffic, then a 15 s drop with
the probe running all through it. Traffic of both families must pass afterwards on the same runtime.
"""
import argparse, importlib.util, json, os, sys, time
from pathlib import Path

spec = importlib.util.spec_from_file_location("matrix", Path.cwd() / "scripts/run-v09-android-device-matrix.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
KEYS = ("http-passed", "http-failed", "udp-passed", "udp-failed")
num = lambda s, k: int(s.get(k, 0) or 0)


def offline(device):
    """True when Android has no validated or connected network but the VPN's own."""
    text = device.shell("dumpsys", "connectivity", check=False)
    line = next((l for l in text.splitlines() if l.startswith("Active default network:")), "")
    return line.strip()


def check(device, before, identity, drop, **values):
    after = device.status(device.host)
    same = after.get("state") == "running" and after.get("runtime-generation") == before.get("runtime-generation")
    device.emit("wifi-drop", **identity, drop=drop, sameRuntime=same,
                rebindRequests=num(after, "network-rebinds") - num(before, "network-rebinds"),
                changeErrors=num(after, "network-change-errors") - num(before, "network-change-errors"),
                fatalTunErrors=num(after, "fatal-tun-errors"), **values)
    if not same:
        raise RuntimeError("the VPN restarted or stopped: " + json.dumps(after))


def reconnect(device):
    started = time.monotonic()
    m.set_wifi(device, True)
    return round(time.monotonic() - started, 1)


def quiet(device, envelope, identity, seconds):
    before = device.status(device.host)
    m.set_wifi(device, False)
    state = offline(device)
    time.sleep(seconds)
    wifi = reconnect(device)
    started = time.monotonic()
    m.recover(device, envelope, True, identity, f"quiet-{seconds}s", transitions=[])
    ipv4 = round(time.monotonic() - started, 1)
    device.traffic(envelope, "ipv6", True, 2)
    check(device, before, identity, f"quiet-{seconds}s", offSeconds=seconds, defaultNetworkWhileOff=state,
          wifiReconnectSeconds=wifi, ipv4RecoveredSeconds=ipv4, bothFamiliesSeconds=round(time.monotonic() - started, 1))


def loaded(device, envelope, identity, seconds):
    before = device.status(device.host)
    device.command(device.probe, "reset")
    device.wait(device.probe, lambda s: s.get("http-passed") == "0" and s.get("udp-passed") == "0")
    device.command(device.probe, "start", ("--es", "http-url", f"http://{m.TARGETS['ipv4']}:{envelope['tcpPort']}/v08-probe",
                                           "--es", "udp-host", m.TARGETS["ipv4"], "--ei", "udp-port", str(envelope["udpPort"]),
                                           "--el", "interval-seconds", "1"))
    device.wait(device.probe, lambda s: num(s, "http-passed") >= 3 and num(s, "udp-passed") >= 3, 30)
    try:
        m.set_wifi(device, False)
        time.sleep(3)  # what was already answered
        down = device.status(device.probe)
        time.sleep(max(0, seconds - 3))
        still = device.status(device.probe)
        wifi = reconnect(device)
        started, back = time.monotonic(), device.status(device.probe)
        tcp = udp = None
        while time.monotonic() - started < 90 and (tcp is None or udp is None):
            now, at = device.status(device.probe), round(time.monotonic() - started, 1)
            tcp = at if tcp is None and num(now, "http-passed") > num(still, "http-passed") else tcp
            udp = at if udp is None and num(now, "udp-passed") > num(still, "udp-passed") else udp
            time.sleep(0.3)
        # Ten more seconds: what recovered must stay so.
        first = device.status(device.probe); time.sleep(10); last = device.status(device.probe)
    finally:
        device.probe_stop()
    delta = lambda a, b: {k: num(b, k) - num(a, k) for k in KEYS}
    device.traffic(envelope, "ipv6", True, 2)
    check(device, before, identity, f"loaded-{seconds}s", offSeconds=seconds, wifiReconnectSeconds=wifi,
          passedWhileOff=delta(down, still), sinceOffUntilReconnected=delta(down, back), tcpRecoveredSeconds=tcp,
          udpRecoveredSeconds=udp, tenSecondsAfter=delta(first, last))
    if tcp is None or udp is None:
        raise RuntimeError("the running probe did not recover within 90 s")
    if not (delta(first, last)["http-passed"] and delta(first, last)["udp-passed"]):
        raise RuntimeError("the probe recovered and stalled again")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--case", action="append", required=True)
    p.add_argument("--fixture", type=Path, required=True)
    p.add_argument("--work-dir", type=Path, required=True)
    a = p.parse_args()
    serial = os.environ["ANDROID_SERIAL"]
    if ":" in serial or "_adb-tls-connect" in serial:
        p.error("adb must be over USB: this turns Wi-Fi off")
    os.umask(0o077)
    envelope = json.loads(a.fixture.read_text())
    name = lambda c: c.get("caseId", c.get("label", c["format"]))
    cases = [c for want in a.case for c in envelope["cases"] if name(c) == want]
    if len(cases) != len(a.case):
        p.error("unknown case; the fixture has " + ", ".join(map(name, envelope["cases"])))
    a.work_dir.mkdir(parents=True)
    device = m.Device(serial, os.environ.get("ADB", "adb"), ".v012trial", a.work_dir / "events.jsonl")
    device.grant_notifications()
    time.sleep(max(0.0, a.fixture.stat().st_mtime + 10 - time.time()))
    device.emit("start", cases=[name(c) for c in cases])
    failed = 0
    try:
        for case in cases:
            for backend in m.BACKENDS:
                identity = {"case": name(case), "backend": backend}
                try:
                    device.stop(); device.command(device.host, "reset"); device.install(case, link=False)
                    device.start(backend); time.sleep(case.get("settleSeconds", 0))
                    device.traffic(envelope, "ipv4", True, 2)
                    quiet(device, envelope, identity, 5)
                    quiet(device, envelope, identity, 30)
                    loaded(device, envelope, identity, 15)
                    device.emit("case-pass", **identity)
                except Exception as error:
                    failed += 1
                    device.emit("case-fail", **identity, error=str(error))
                finally:
                    # Never leave the phone without Wi-Fi, whatever failed.
                    try: m.set_wifi(device, True)
                    except Exception as error: device.emit("cleanup-warning", error=str(error))
                    for step in (device.probe_stop, device.stop):
                        try: step()
                        except Exception as error: device.emit("cleanup-warning", error=str(error))
                    (a.work_dir / f"logcat-{name(case)}-{backend}.log").write_text(device.run(
                        "logcat", "-d", "-v", "epoch", "-s", "XrayDeviceGate:I", "XrayDeviceProbe:I", "*:S", check=False))
    finally:
        device.shell("svc", "wifi", "enable", check=False)
    device.emit("done", failed=failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
