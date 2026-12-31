#!/usr/bin/env python3
"""run-v012-tun-fixture.py that also logs when each upload's bytes arrive (diagnosis only, not evidence)."""
import asyncio
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

SCRIPTS = Path(os.environ.get("CANDIDATE_SCRIPTS", Path(__file__).resolve().parents[2] / "candidate/scripts"))
spec = importlib.util.spec_from_file_location("tun_fixture", SCRIPTS / "run-v012-tun-fixture.py")
tun = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tun)
LOG = open(os.environ["DIAG_LOG"], "a", buffering=1)
SLOW = float(os.environ.get("DIAG_SLOW", 0))
count = 0


async def trial(reader, writer, byte_limit):
    global count
    count += 1
    flow, start, got, last, gaps, line = count, time.time(), 0, time.time(), [], b""
    outcome, series = "closed", []
    try:
        async with asyncio.timeout(90):
            line = await reader.readuntil(b"\n")
            if line == b"ping\n":
                writer.write(b"ok")
                await writer.drain()
                return
            direction, size = line.split()
            size = int(size)
            if direction == b"up":
                while got < size:
                    data = await reader.read(min(16384 if SLOW else 65536, size - got))
                    if SLOW and data:
                        await asyncio.sleep(SLOW)
                    now = time.time()
                    if now - last > 0.5:
                        gaps.append((got, round(now - last, 2)))
                    last = now
                    if not data:
                        outcome = "eof"
                        return
                    got += len(data)
                    series.append((round(now - start, 3), len(data)))
                writer.write(b"ok")
            else:
                for _ in range(size // len(tun.BLOCK)):
                    writer.write(tun.BLOCK)
                    await writer.drain()
                    got += len(tun.BLOCK)
            await writer.drain()
            outcome = "sent"
            await reader.read(1)
            outcome = "client-closed"
    except BaseException as error:
        outcome = type(error).__name__
    finally:
        writer.close()
        if line != b"ping\n":
            LOG.write(json.dumps({"flow": flow, "request": line.decode("latin1").strip(), "start": start, "bytes": got,
                                  "lastByte": round(last - start, 2), "end": round(time.time() - start, 2),
                                  "gaps": gaps, "outcome": outcome,
                                  "series": series if last - start > 2.9 else []}) + "\n")


if __name__ == "__main__":
    parser = tun.argparse.ArgumentParser(add_help=False)
    parser.add_argument("--stream-one", action="store_true")
    args, rest = parser.parse_known_args()
    sys.argv = [sys.argv[0], *rest]
    tun.fixture.tcp_echo = trial
    tun.fixture.write_fixtures = lambda *a, **kw: tun.configure(*a, stream_one=args.stream_one, **kw)
    tun.fixture.SINGLE_CASE = True
    if old := os.environ.get("DIAG_REFERENCE"):
        # The previous reference server, checked against its own revision.
        check = tun.fixture.verify_reference
        tun.fixture.verify_reference = lambda binary, sha=None, revision=None: check(
            binary, sha, tun.fixture.PREVIOUS_REFERENCE)
        sys.argv[sys.argv.index("--reference-binary") + 1] = old
    tun.fixture.main()
