#!/usr/bin/env python3
"""The 0.12 TUN trial service (up/down/ping) behind the plain WireGuard case of the candidate's own fixture."""
import importlib.util
import os
import sys
from pathlib import Path

SCRIPTS = Path(os.environ.get("CANDIDATE_SCRIPTS", Path(__file__).resolve().parents[2] / "candidate/scripts"))
spec = importlib.util.spec_from_file_location("tun_fixture", SCRIPTS / "run-v012-tun-fixture.py")
tun = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tun)
if __name__ == "__main__":
    sys.argv = [sys.argv[0], "--protocol", "wireguard", *sys.argv[1:]]
    tun.fixture.tcp_echo = tun.trial
    tun.fixture.main()
