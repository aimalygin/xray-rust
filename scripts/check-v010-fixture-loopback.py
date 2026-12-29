#!/usr/bin/env python3
"""Host-only preflight of the v0.10 device fixtures before a phone is involved.

The checks of check-v09-fixture-loopback.py, for the v0.10 suites: each
generated client config runs in the candidate CLI with a local SOCKS ingress
instead of TUN, against the fixture's pinned Xray-core server on 127.0.0.1.
A case with ``settleSeconds`` waits that long first, as the device harnesses
do. The reverse bridge is the candidate CLI itself: its probe traffic enters
the portal, comes back down the tunnel and leaves through its own freedom.
The xicmp suite needs raw ICMP sockets for Xray-core's server: root, or Linux
with CAP_NET_RAW. This is not device evidence and never changes host routes.
"""
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fixture_loopback", ROOT / "scripts/check-v09-fixture-loopback.py")
loopback = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loopback)

loopback.SUITES = {
    # suite: (fixture script, extra fixture arguments)
    "v010": ("run-v07-apple-protocol-fixture.py", ["--protocol", "v010"]),
    "smoke-v010": ("run-v07-apple-protocol-fixture.py", ["--protocol", "smoke-v010"]),
    "xicmp": ("run-v07-apple-protocol-fixture.py", ["--protocol", "xicmp"]),
    "import-v010": ("run-v07-apple-protocol-fixture.py", ["--protocol", "import-v010"]),
    "legacy-v010": ("run-v08-apple-acceptance-fixture.py", ["--suite", "legacy-v010"]),
    "xhttp-h3-v010": ("run-v08-apple-acceptance-fixture.py", ["--suite", "xhttp-h3-v010"]),
}
# REALITY's first decoy handshake, as in run-v07-performance.py.
loopback.WARMUP_SUITES = ("legacy-v010",)
loopback.KEPT = {"server.log", "xdrive-standin.log"}
# The datagrams the Apple probe sends, unless a case names smaller ones.
loopback.UDP_PAYLOADS = (1392, 1372)

if __name__ == "__main__":
    # Go on to the fixture: --xdrive-standin <binary>, which it otherwise
    # builds, and --previous-reference-binary <xray>, which smoke-v010 needs,
    # with its pinned SHA-256.
    for option in ("--xdrive-standin", "--previous-reference-binary", "--previous-reference-sha256"):
        if option in sys.argv:
            at = sys.argv.index(option)
            loopback.FIXTURE_ARGUMENTS = [*loopback.FIXTURE_ARGUMENTS, *sys.argv[at:at + 2]]
            del sys.argv[at:at + 2]
    # --vless-encryption goes on too: the cases a public-server run uses.
    if "--vless-encryption" in sys.argv:
        sys.argv.remove("--vless-encryption")
        loopback.FIXTURE_ARGUMENTS = [*loopback.FIXTURE_ARGUMENTS, "--vless-encryption"]
    sys.exit(loopback.main())
