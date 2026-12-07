"""The memory driver leaves no process behind when an engine fails to start."""
import importlib.util
import os
import sys
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("perf_gate_memory", ROOT / "scripts/perf_gate_memory.py")
assert SPEC and SPEC.loader
MEMORY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MEMORY)


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # A zombie is not alive for this purpose: ps shows it as Z.
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(state) and not state.startswith("Z")


class StartFailure(unittest.TestCase):
    def run_failing(self, script, timeout):
        spawned = []
        real = MEMORY.subprocess.Popen

        def recording(*args, **kwargs):
            child = real(*args, **kwargs)
            spawned.append(child.pid)
            return child

        with tempfile.TemporaryDirectory() as directory:
            engine = Path(directory) / "engine"
            engine.write_text(script)
            engine.chmod(0o700)
            MEMORY.subprocess.Popen = recording
            try:
                with self.assertRaises(RuntimeError):
                    MEMORY.Stand(engine, Path(directory) / "work", start_timeout=timeout)
            finally:
                MEMORY.subprocess.Popen = real
            grandchild = Path(directory) / "grandchild.pid"
            if grandchild.exists():
                spawned.append(int(grandchild.read_text()))
        time.sleep(0.2)
        self.assertGreaterEqual(len(spawned), 2)
        self.assertEqual([pid for pid in spawned if alive(pid)], [])

    def test_engine_that_never_listens(self):
        # The engine starts a grandchild of its own and never opens the SOCKS port.
        self.run_failing('#!/bin/sh\nsleep 300 &\necho $! > "$(dirname "$0")/grandchild.pid"\nsleep 300\n', 1.0)

    def test_engine_that_exits_at_once(self):
        self.run_failing("#!/bin/sh\nexit 3\n", 5.0)


FAKE_ENGINE = r"""#!PYTHON
# A stand-in engine: a SOCKS5 relay that starts a grandchild of its own and
# dies once it has relayed DIE_AFTER bytes, in the middle of a burst.
import json, os, socket, struct, subprocess, sys, threading
config = json.load(open(sys.argv[3]))
port = config["inbounds"][0]["port"]
here = os.path.dirname(os.path.abspath(sys.argv[3]))
child = subprocess.Popen(["sleep", "300"])
open(os.path.join(here, "grandchild.pid"), "w").write(str(child.pid))
moved = [0]
lock = threading.Lock()
def pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
            with lock:
                moved[0] += len(data)
                if moved[0] > int(os.environ.get("DIE_AFTER", "0")) > 0:
                    os._exit(9)
    except OSError:
        pass
def serve(client):
    client.recv(3)
    client.sendall(b"\x05\x00")
    head = client.recv(10)
    address = socket.inet_ntoa(head[4:8])
    target = socket.create_connection((address, struct.unpack(">H", head[8:10])[0]))
    client.sendall(b"\x05\x00\x00\x01" + bytes(6))
    threading.Thread(target=pipe, args=(client, target), daemon=True).start()
    pipe(target, client)
listener = socket.create_server(("127.0.0.1", port))
while True:
    conn, _ = listener.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
"""


@unittest.skipUnless(sys.platform == "darwin", "footprint is read with macOS proc_pid_rusage")
class FailureDuringMeasurement(unittest.TestCase):
    def test_engine_dying_in_a_burst_leaves_no_process(self):
        spawned = []
        real = MEMORY.subprocess.Popen

        def recording(*args, **kwargs):
            child = real(*args, **kwargs)
            spawned.append(child.pid)
            return child

        with tempfile.TemporaryDirectory() as directory:
            engine = Path(directory) / "engine"
            engine.write_text(FAKE_ENGINE.replace("#!PYTHON", "#!" + sys.executable))
            engine.chmod(0o700)
            MEMORY.subprocess.Popen = recording
            try:
                with self.assertRaisesRegex(RuntimeError, "flows failed|engine exited"):
                    MEMORY.burst(engine, Path(directory) / "work", None, 2, 8, "download", "127.0.0.1",
                                 env={"DIE_AFTER": str(4 << 20)})
            finally:
                MEMORY.subprocess.Popen = real
            spawned.append(int((Path(directory) / "work" / "grandchild.pid").read_text()))
        time.sleep(0.2)
        self.assertGreaterEqual(len(spawned), 3)
        self.assertEqual([pid for pid in spawned if alive(pid)], [])


if __name__ == "__main__":
    unittest.main()
