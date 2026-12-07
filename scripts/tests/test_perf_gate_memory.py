"""The memory driver leaves no process behind when an engine fails to start."""
import importlib.util
import os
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


if __name__ == "__main__":
    unittest.main()
