#!/usr/bin/env python3
"""A LAN page for two 0.13 checks behind the candidate's XHTTP H2 fixture: a DNS burst through a dns outbound and
videos paused for a minute. Every name under burst.test answers after 300 ms, so that the burst's queries overlap."""
import asyncio
import importlib.util
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = Path(os.environ.get("CANDIDATE_SCRIPTS", HERE.parents[1] / "candidate/scripts"))
spec = importlib.util.spec_from_file_location("tun_fixture", SCRIPTS / "run-v012-tun-fixture.py")
tun = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tun)
fixture = tun.fixture
VIDEO = Path(os.environ["PAGE_VIDEO"])
LOG = open(os.environ["PAGE_LOG"], "a", buffering=1)
PROFILE = os.environ.get("PAGE_RUNTIME_PROFILE")
echo = fixture.tcp_echo
START = time.time()


def note(**row):
    LOG.write(json.dumps({"at": round(time.time() - START, 3), **row}) + "\n")


async def http(reader, writer, first):
    peer = writer.get_extra_info("peername")[1]
    data = first
    while True:
        while b"\r\n\r\n" not in data:
            more = await reader.read(65536)
            if not more:
                return
            data += more
        head, data = data.split(b"\r\n\r\n", 1)
        lines = head.decode("latin1").split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        headers = {k.lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:])}
        length = int(headers.get("content-length", 0))
        while len(data) < length:
            data += await reader.readexactly(length - len(data))
        body, data = data[:length], data[length:]
        common = "Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\n"
        if path.startswith("/video.mp4"):
            size = VIDEO.stat().st_size
            start, end = 0, size - 1
            status = "200 OK"
            if value := headers.get("range"):
                a, b = value.removeprefix("bytes=").split("-", 1)
                start, end = int(a or 0), min(int(b), size - 1) if b else size - 1
                status, common = "206 Partial Content", common + f"Content-Range: bytes {start}-{end}/{size}\r\n"
            writer.write((f"HTTP/1.1 {status}\r\n{common}Accept-Ranges: bytes\r\nContent-Type: video/mp4\r\n"
                          f"Content-Length: {end - start + 1}\r\n\r\n").encode())
            sent, began, longest, longest_at = 0, time.time(), 0.0, 0
            try:
                with VIDEO.open("rb") as file:
                    file.seek(start)
                    while sent <= end - start:
                        block = file.read(min(65536, end - start + 1 - sent))
                        before = time.time()
                        writer.write(block)
                        await writer.drain()
                        if time.time() - before > longest:
                            longest, longest_at = time.time() - before, sent
                        sent += len(block)
            finally:
                note(event="video", conn=peer, path=path, range=[start, end], sent=sent,
                     seconds=round(time.time() - began, 2), longestWait=round(longest, 2), longestWaitAt=longest_at)
            continue
        if path.startswith("/small"):
            content, kind = b"x" * 2048, "application/octet-stream"
            note(event="small", host=headers.get("host"))
        elif path == "/report" and method == "POST":
            note(event="report", report=json.loads(body))
            content, kind = b"ok", "text/plain"
        elif path == "/" or path.startswith("/?"):
            note(event="page")
            content, kind = (HERE / "page/index.html").read_bytes(), "text/html; charset=utf-8"
        else:
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            continue
        writer.write(f"HTTP/1.1 200 OK\r\n{common}Content-Type: {kind}\r\nContent-Length: {len(content)}\r\n\r\n".encode()
                     + content)
        await writer.drain()


async def handler(reader, writer, byte_limit):
    first = await reader.read(8192)
    if not first.startswith((b"GET ", b"POST ")):
        if first:
            writer.write(first)
        await echo(reader, writer, byte_limit)
        return
    try:
        await http(reader, writer, first)
    except (ConnectionError, asyncio.IncompleteReadError, ValueError):
        pass
    finally:
        writer.close()


class BurstDNS(fixture.DNS):
    waiting = most = seen = 0

    def datagram_received(self, data, address):
        name, offset = [], 12
        while data[offset]:
            name.append(data[offset + 1:offset + 1 + data[offset]].decode("ascii").lower())
            offset += 1 + data[offset]
        if name[-2:] != ["burst", "test"]:
            super().datagram_received(data, address)
            return
        kind, = struct.unpack("!H", data[offset + 1:offset + 3])
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton("198.51.100.7") if kind == 1 else b""
        reply = data[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0) + data[12:offset + 5] + answer
        BurstDNS.waiting += 1
        BurstDNS.seen += 1
        BurstDNS.most = max(self.most, self.waiting)
        note(event="dns", name=".".join(name), type=kind, waiting=BurstDNS.waiting, most=BurstDNS.most)

        def send():
            BurstDNS.waiting -= 1
            self.transport.sendto(reply, address)
        asyncio.get_running_loop().call_later(0.3, send)


def configure(root, *args, **kwargs):
    tun.configure(root, *args, **kwargs)
    if os.environ.get("PAGE_DNS") == "managed":
        return  # the TUN answers from dns.servers itself; no dns outbound
    path = root / "v07-probe.json"
    envelope = json.loads(path.read_text())
    case, = envelope["cases"]
    config = json.loads(case["configJSON"])
    config["outbounds"].append({"tag": "dns-out", "protocol": "dns"})
    config["routing"]["rules"].insert(0, {"type": "field", "port": "53", "outboundTag": "dns-out"})
    case["configJSON"] = json.dumps(config)
    case.pop("text", None)
    path.write_text(json.dumps(envelope) + "\n")


if __name__ == "__main__":
    fixture.tcp_echo = handler
    fixture.DNS = BurstDNS
    fixture.write_fixtures = configure
    fixture.SINGLE_CASE = True
    fixture.main()
