#!/usr/bin/env python3
"""Serve bounded TUN trials on the synthetic echo destination of the XHTTP H2 fixture."""
import argparse
import asyncio
import importlib.util
import json
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "apple_fixture", Path(__file__).with_name("run-v08-apple-acceptance-fixture.py"))
apple = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apple)
fixture = apple.fixture
BLOCK = b"*" * 65536
LENGTHS = {32 << 20, 512 << 10, 4 << 20, 1 << 20}


async def transfer(reader, writer):
    line = await reader.readuntil(b"\n")
    if line == b"ping\n":
        writer.write(b"ok")
    else:
        direction, size = line.split()
        length = int(size)
        if length not in LENGTHS:
            return
        if direction == b"up":
            for _ in range(length // len(BLOCK)):
                if await reader.readexactly(len(BLOCK)) != BLOCK:
                    return
            writer.write(b"ok")
        elif direction == b"down":
            for _ in range(length // len(BLOCK)):
                writer.write(BLOCK)
                await writer.drain()
    await writer.drain()


async def trial(reader, writer, byte_limit):
    try:
        await asyncio.wait_for(transfer(reader, writer), 90)
    except (TimeoutError, ValueError, ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()


def configure(root, *args, stream_one=False, **kwargs):
    apple.write_legacy(root, *args, only="xhttp-h2", **kwargs)
    if stream_one:
        path = root / "v07-probe.json"
        envelope = json.loads(path.read_text())
        case, = envelope["cases"]
        config = json.loads(case["configJSON"])
        config["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"] = "stream-one"
        case["configJSON"] = json.dumps(config)
        case.pop("text", None)
        path.write_text(json.dumps(envelope) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--stream-one", action="store_true")
    args, rest = parser.parse_known_args()
    sys.argv = [sys.argv[0], *rest]
    fixture.tcp_echo = trial
    fixture.write_fixtures = lambda *a, **kw: configure(*a, stream_one=args.stream_one, **kw)
    fixture.SINGLE_CASE = True
    fixture.main()
