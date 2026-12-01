"""One-time VPN consent for the .v011 Device Gate, before the queue: imports one case of a running
fixture, asks the Device Gate to connect (Android shows its VPN consent dialog, which the owner
accepts on the phone), waits up to ten minutes for the VPN to run, then disconnects.
usage: ANDROID_SERIAL=... ADB=... python3 prime_vpn_consent.py <v07-probe.json> <work dir>"""
import importlib.util, json, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location(
    "m", "<candidate-clone>/scripts/run-v09-android-device-matrix.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
import os
work = Path(sys.argv[2]); work.mkdir(parents=True, exist_ok=True)
dev = m.Device(os.environ["ANDROID_SERIAL"], os.environ["ADB"], ".v011", work / "events.jsonl")
dev.grant_notifications()
case = json.loads(Path(sys.argv[1]).read_text())["cases"][0]
dev.install(case, False)
dev.command(dev.host, "connect", ("--es", "tun-backend", "file-descriptor"))
value = dev.wait(dev.host, lambda s: s.get("state") in ("running", "failed", "fatal"), timeout=600)
print("state:", value.get("state"), flush=True)
dev.stop()
print(dev.shell("appops", "get", dev.host, "ACTIVATE_VPN"), flush=True)
