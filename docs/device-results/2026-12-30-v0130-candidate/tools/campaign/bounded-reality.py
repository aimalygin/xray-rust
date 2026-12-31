"""Run the 0.12 bounded transfer workload over VLESS REALITY XHTTP auto.
Run at the candidate root. No application traffic leaves the fixture.
"""
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("bounded", Path.cwd() / "scripts/run-v012-tun-fixture.py")
bounded = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bounded)


def configure(root, *args, **kwargs):
    bounded.apple.write_legacy(root, *args, only="vless-reality", **kwargs)
    server = json.loads((root / "server.json").read_text())
    envelope = json.loads((root / "v07-probe.json").read_text())
    case, = envelope["cases"]
    config = json.loads(case["configJSON"])
    inbound, = server["inbounds"]
    outbound, = config["outbounds"]
    for endpoint, user in ((inbound, inbound["settings"]["clients"][0]),
                           (outbound, outbound["settings"]["vnext"][0]["users"][0])):
        assert user.pop("flow") == "xtls-rprx-vision"
        assert endpoint["streamSettings"]["security"] == "reality"
        endpoint["streamSettings"].update(network="xhttp",
                                          xhttpSettings={"path": "/device-check", "mode": "auto"})
    case.pop("text", None)
    case["label"] = "xhttp-reality-auto"
    case["configJSON"] = json.dumps(config)
    assert server["outbounds"][0]["protocol"] == "blackhole"
    bounded.apple.save(root, server, envelope)


if __name__ == "__main__":
    bounded.fixture.tcp_echo = bounded.trial
    bounded.fixture.write_fixtures = configure
    bounded.fixture.SINGLE_CASE = True
    bounded.fixture.main()
