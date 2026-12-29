#!/usr/bin/env python3
"""The M family of the performance contract: memory of one engine process.

Imported by run-perf-gate.py; run as `perf_gate_memory.py target-server` it is
the target the flows reach. Each scenario starts one engine (the client CLI,
or the Xray-core client) with a SOCKS inbound and one outbound, drives it on
the host's own address, and reads it from outside:

- footprint and lifetime peak footprint: proc_pid_rusage(RUSAGE_INFO_V4);
- live heap: `heap -s <pid>` (macOS; None when the tool reads nothing, e.g. a
  Go engine).

Scenarios (the design's M-idle, M-held, M-burst):

- idle: a typical client config, footprint 5 s after start;
- held: N then M idle flows in one process; footprint per flow at M, the
  total at N;
- burst: F flows move B MiB each in one direction; lifetime peak footprint,
  then live heap and footprint with the flows held open 15 s, then footprint
  15 s after they close.

Every child runs in a process group of its own and is killed with its group
on every exit path, start-up failures included.
"""
import contextlib
import ctypes
import json
import os
from pathlib import Path
import re
import resource
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

CHUNK = (b"xray-rust v012 memory pattern, not a TLS record. " * 22000)[: 1 << 20]
FOOTPRINT, LIFETIME_MAX_FOOTPRINT = 9, 30
HOLD_SECONDS = 15.0
IDLE_SECONDS = 5.0
SETTLE_SECONDS = 2.0
FLOW_TIMEOUT = 120.0


def rusage(pid):
    buf = (ctypes.c_uint64 * 64)()
    if ctypes.CDLL("/usr/lib/libproc.dylib").proc_pid_rusage(pid, 4, ctypes.byref(buf)) != 0:
        raise RuntimeError(f"proc_pid_rusage({pid}) failed")
    return buf


def footprint_kib(pid):
    return rusage(pid)[FOOTPRINT] // 1024


def peak_footprint_kib(pid):
    return rusage(pid)[LIFETIME_MAX_FOOTPRINT] // 1024


def live_heap_kib(pid):
    """All malloc zones' live bytes by `heap -s`, in KiB; None if unreadable."""
    try:
        out = subprocess.run(["heap", "-s", str(pid)], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"All zones:\s+(\d+) nodes.*?\((\d+)\s*bytes", out)
    return int(m.group(2)) / 1024 if m else None


def raise_fd_limit(want=8192):
    """Room for 1000 flows: two sockets each in the engine, one in the driver."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = want if hard == resource.RLIM_INFINITY else min(want, hard)
    if soft < target:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    return resource.getrlimit(resource.RLIMIT_NOFILE)[0]


def host_address():
    """This host's own IPv4 address (WireGuard's user-space stack keeps the
    loopback for itself). A UDP connect only chooses a route; nothing is sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        return probe.getsockname()[0]


def free_port():
    # Check-then-use: another process may take the port between this close and
    # the engine's bind. The engine then fails to start and the run fails
    # visibly; nothing is measured on the wrong port.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def recv_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise RuntimeError("early end of stream")
        data += part
    return bytes(data)


# --- the target: 'P' answers one byte, 'D' sends n bytes, 'U' reads n then answers ---

def target_handle(conn):
    buffer = bytearray(1 << 20)
    try:
        while True:
            head = recv_exact(conn, 9)
            op, count = head[:1], struct.unpack(">Q", head[1:])[0]
            if op == b"P":
                conn.sendall(b"p")
            elif op == b"D":
                left = count
                while left:
                    part = CHUNK[: min(left, len(CHUNK))]
                    conn.sendall(part)
                    left -= len(part)
            elif op == b"U":
                left = count
                while left:
                    read = conn.recv_into(buffer, min(left, len(buffer)))
                    if read == 0:
                        return
                    left -= read
                conn.sendall(b"u")
    except (OSError, RuntimeError):
        pass
    finally:
        conn.close()


def target_server(address):
    listener = socket.create_server((address, 0), backlog=1024)
    print(listener.getsockname()[1], flush=True)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=target_handle, args=(conn,), daemon=True).start()


# --- processes ---

def kill_group(child):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(child.pid, signal.SIGKILL)
    with contextlib.suppress(Exception):
        child.wait(10)


class Stand:
    """One engine and the target, cleaned up on every path.

    `outbound` is the engine's outbound list (from the round's fixture);
    `config` replaces the whole client config when given (the idle scenario).
    """

    def __init__(self, binary, work, outbounds=None, config=None, env=None, address="127.0.0.1",
                 start_timeout=20.0):
        self.children, self.files = [], []
        self.address = address
        self.start_timeout = start_timeout
        try:
            self._start(Path(binary), Path(work), outbounds, config, env or {})
        except BaseException:
            self.close()
            raise

    def _start(self, binary, work, outbounds, config, env):
        work.mkdir(parents=True, mode=0o700)
        self.socks_port = free_port()
        inbound = {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": self.socks_port,
                   "settings": {"auth": "noauth", "udp": False}}
        if config is None:
            config = {"log": {"loglevel": "warning"}, "outbounds": outbounds or [{"protocol": "freedom"}]}
        config = json.loads(json.dumps(config))
        config["inbounds"] = [inbound] + [i for i in config.get("inbounds", []) if i.get("tag") != "socks-in"]
        (work / "client.json").write_text(json.dumps(config, indent=1))
        environment = {k: v for k, v in os.environ.items()
                       if not k.startswith(("XRAY_", "CARGO_PROFILE_"))
                       and k not in ("GOMAXPROCS", "TOKIO_WORKER_THREADS", "GOMEMLIMIT", "GOGC")}
        environment.update(env)
        log = (work / "client.log").open("w")
        self.files.append(log)
        self.engine = subprocess.Popen([str(binary), "run", "-config", str(work / "client.json")],
                                       stdout=log, stderr=log, env=environment, start_new_session=True)
        self.children.append(self.engine)
        self.pid = self.engine.pid
        target = subprocess.Popen([sys.executable, "-I", __file__, "target-server", self.address],
                                  stdout=subprocess.PIPE, start_new_session=True)
        self.children.append(target)
        self.files.append(target.stdout)
        ready, _, _ = select.select([target.stdout], [], [], self.start_timeout)
        line = target.stdout.readline() if ready else b""
        if not line:
            raise RuntimeError("the target server did not start")
        self.target_port = int(line)
        deadline = time.monotonic() + self.start_timeout
        while True:
            self.alive()
            try:
                self.open().close()
                break
            except (OSError, RuntimeError) as error:
                if time.monotonic() > deadline:
                    raise RuntimeError(f"the path never carried a byte: {error}; see {work / 'client.log'}")
                time.sleep(0.25)

    def open(self):
        sock = socket.create_connection(("127.0.0.1", self.socks_port), timeout=FLOW_TIMEOUT)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(b"\x05\x01\x00")
        if recv_exact(sock, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS greeting refused")
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(self.address) + struct.pack(">H", self.target_port))
        reply = recv_exact(sock, 10)
        if reply[1] != 0:
            sock.close()
            raise RuntimeError(f"SOCKS connect failed: {reply[1]}")
        sock.sendall(b"P" + struct.pack(">Q", 0))
        if recv_exact(sock, 1) != b"p":
            raise RuntimeError("no answer to a ping")
        return sock

    def open_many(self, count, socks=None):
        """Open flows until there are `count`; on a failure close the ones this
        call opened before raising."""
        socks = [] if socks is None else socks
        start = len(socks)
        try:
            while len(socks) < count:
                socks.append(self.open())
        except BaseException:
            for sock in socks[start:]:
                sock.close()
            del socks[start:]
            raise
        return socks

    def alive(self):
        if self.engine.poll() is not None:
            raise RuntimeError(f"the engine exited with {self.engine.returncode}")

    def close(self):
        for child in self.children:
            kill_group(child)
        for stream in self.files:
            stream.close()
        self.children, self.files = [], []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def run_flows(socks, direction, total):
    errors = []

    def one(sock):
        try:
            if direction == "download":
                sock.sendall(b"D" + struct.pack(">Q", total))
                buffer, got = bytearray(1 << 20), 0
                while got < total:
                    read = sock.recv_into(buffer, min(len(buffer), total - got))
                    if read == 0:
                        raise RuntimeError(f"download ended at {got} of {total}")
                    got += read
            else:
                sock.sendall(b"U" + struct.pack(">Q", total))
                sent = 0
                while sent < total:
                    part = CHUNK[: min(len(CHUNK), total - sent)]
                    sock.sendall(part)
                    sent += len(part)
                if recv_exact(sock, 1) != b"u":
                    raise RuntimeError("the sink did not get every byte")
        except Exception as error:  # noqa: BLE001 - reported below
            errors.append(error)

    threads = [threading.Thread(target=one, args=(sock,)) for sock in socks]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise RuntimeError(f"{len(errors)} flows failed: {errors[0]}")


# --- scenarios ---

def idle_config():
    """The memory review's typical client (idle-b), on documentation addresses:
    SOCKS and HTTP inbounds, a REALITY outbound to a closed port, routing and
    DNS with three servers. Nothing in it is dialled while idle. Its sniffed
    `protocol` rule is left out: v0.9.0 rejects that field."""
    return {
        "log": {"loglevel": "warning"},
        "dns": {"hosts": {"service.example": "192.0.2.80", "domain:blocked.example": "127.0.0.1"},
                "queryStrategy": "UseIPv4",
                "servers": ["192.0.2.53", {"address": "127.0.0.1", "port": 9,
                                           "domains": ["domain:lan.example", "full:router.example"]},
                            "https://dns.example/dns-query"]},
        "inbounds": [{"listen": "127.0.0.1", "port": free_port(), "protocol": "http", "settings": {},
                      "tag": "http-in"}],
        "outbounds": [
            {"tag": "proxy", "protocol": "vless",
             "settings": {"vnext": [{"address": "127.0.0.1", "port": 9, "users": [{
                 "id": "00010203-0405-0607-0809-0a0b0c0d0e0f", "encryption": "none",
                 "flow": "xtls-rprx-vision"}]}]},
             "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                 "serverName": "www.example.com", "fingerprint": "chrome",
                 "publicKey": "E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM", "shortId": "0123456789abcdef",
                 "spiderX": "/"}}},
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
            {"tag": "dns-out", "protocol": "dns", "settings": {}}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "network": "udp,tcp", "port": 53, "outboundTag": "dns-out"},
            {"type": "field", "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                     "fd00::/8", "fe80::/10"], "outboundTag": "direct"},
            {"type": "field", "domain": ["full:captive.apple.com", "domain:lan.example", "keyword:localnet",
                                         "regexp:^ad[0-9]*\\.example\\.org$"], "outboundTag": "direct"},
            {"type": "field", "domain": ["domain:ads.example", "domain:tracker.example"], "outboundTag": "block"},
            {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}]}}


def idle(binary, work, config, env=None):
    """M-idle: the typical client (`idle_config`, in the engine's own form),
    5 s after the path first carried a byte."""
    with Stand(binary, work, config=config, env=env) as stand:
        time.sleep(IDLE_SECONDS)
        stand.alive()
        return {"footprint_kib": footprint_kib(stand.pid), "live_heap_kib": live_heap_kib(stand.pid)}


def held(binary, work, outbounds, counts, address, env=None):
    """M-held: flows opened in steps (e.g. 100 then 1000) and left idle."""
    with Stand(binary, work, outbounds=outbounds, env=env, address=address) as stand:
        time.sleep(SETTLE_SECONDS)
        base = {"footprint_kib": footprint_kib(stand.pid), "live_heap_kib": live_heap_kib(stand.pid)}
        socks, steps = [], {}
        try:
            for count in counts:
                stand.open_many(count, socks)
                time.sleep(SETTLE_SECONDS)
                stand.alive()
                steps[str(count)] = {"footprint_kib": footprint_kib(stand.pid),
                                     "live_heap_kib": live_heap_kib(stand.pid)}
        finally:
            for sock in socks:
                sock.close()
        last = str(counts[-1])
        return {"idle": base, "steps": steps,
                "footprint_per_flow_kib": (steps[last]["footprint_kib"] - base["footprint_kib"]) / counts[-1]}


def burst(binary, work, outbounds, flows, mib, direction, address, env=None):
    """M-burst: lifetime peak during the burst, live heap with the flows held
    open 15 s, footprint 15 s after they close."""
    with Stand(binary, work, outbounds=outbounds, env=env, address=address) as stand:
        socks = stand.open_many(flows)
        try:
            time.sleep(SETTLE_SECONDS)
            opened = footprint_kib(stand.pid)
            run_flows(socks, direction, mib << 20)
            peak = peak_footprint_kib(stand.pid)
            time.sleep(HOLD_SECONDS)
            stand.alive()
            held_heap = live_heap_kib(stand.pid)
            held_footprint = footprint_kib(stand.pid)
        finally:
            for sock in socks:
                sock.close()
        time.sleep(HOLD_SECONDS)
        stand.alive()
        return {"open_kib": opened, "peak_footprint_kib": peak, "live_heap_kib": held_heap,
                "held_footprint_kib": held_footprint, "closed_footprint_kib": footprint_kib(stand.pid)}


if __name__ == "__main__":
    if sys.argv[1:2] == ["target-server"]:
        target_server(sys.argv[2])
    else:
        print(__doc__)
