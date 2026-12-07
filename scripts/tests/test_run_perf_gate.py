"""The collector's pure parts: metrics, samples, completeness, order, memory cases."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("run_perf_gate", ROOT / "scripts/run-perf-gate.py")
assert SPEC and SPEC.loader
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)
CONTRACT = json.loads((ROOT / "scripts/perf-gate-contract.json").read_text())
ROWS = RUN.gate.expand(CONTRACT)


def result(**changes):
    base = {"bytes_sent": 2**29, "bytes_received": 2**29, "throughput_mib_s": 1500.0, "peak_footprint_kib": 4000,
            "latency_us": {"p95": 180}, "counters": {"instructions": 3_000_000_000,
                                                      "lifetime_peak_footprint_kib": 4096}}
    base.update(changes)
    return base


class Metrics(unittest.TestCase):
    def test_units(self):
        download = RUN.metrics(result(), {"traffic": "download", "iterations": 4096, "connections": 1})
        # 3e9 instructions over 1 GiB moved = 3000 Minstr/GiB.
        self.assertEqual(download, {"dl-instructions": 3000.0, "dl-throughput": 1500.0})
        duplex = RUN.metrics(result(), {"traffic": "full-duplex", "iterations": 4096, "connections": 1})
        self.assertEqual(duplex["fd-peak-footprint"], 4096)
        self.assertEqual(duplex["fd-instructions"], 3000.0)
        latency = RUN.metrics(result(), {"traffic": "tcp-latency", "iterations": 1000, "connections": 1})
        self.assertEqual(latency, {"lat-p95": 180})
        udp = RUN.metrics(result(), {"traffic": "udp", "iterations": 1000, "connections": 2})
        self.assertEqual(udp, {"udp-instructions": 1_500_000.0})

    def test_missing_counters_give_no_value(self):
        download = RUN.metrics(result(counters=None), {"traffic": "download", "iterations": 1, "connections": 1})
        self.assertIsNone(download["dl-instructions"])


class Samples(unittest.TestCase):
    def test_keep_sample(self):
        samples = {}
        self.assertIsNone(RUN.keep_sample(samples, ROWS, "socks-dl-instructions", "cand", 5000.0))
        self.assertEqual(samples, {"socks-dl-instructions": {"cand": [5000.0]}})
        for value in (0, -3.2, None, float("inf"), True):
            with self.subTest(value=value):
                error = RUN.keep_sample(samples, ROWS, "socks-dl-instructions", "copy", value)
                self.assertIn("socks-dl-instructions of copy", error)
        # A row the contract does not name, or an engine the row does not run, is ignored.
        self.assertIsNone(RUN.keep_sample(samples, ROWS, "freedom-held-100-footprint-mobile", "cand", 1.0))
        self.assertIsNone(RUN.keep_sample(samples, ROWS, "client-idle-footprint-mobile", "anchor", 1.0))
        self.assertEqual(list(samples), ["socks-dl-instructions"])

    def test_is_complete(self):
        full = {row_id: {} for row_id in ROWS}
        self.assertTrue(RUN.is_complete(ROWS, full, False, [], 1000, None))
        self.assertFalse(RUN.is_complete(ROWS, full, True, [], 1000, None))
        self.assertFalse(RUN.is_complete(ROWS, full, False, ["x"], 1000, None))
        self.assertFalse(RUN.is_complete(ROWS, full, False, [], 100, None))
        self.assertFalse(RUN.is_complete(ROWS, full, False, [], 1000, 5))
        partial = dict(full)
        partial.pop("socks-dl-instructions")
        self.assertFalse(RUN.is_complete(ROWS, partial, False, [], 1000, None))


class Order(unittest.TestCase):
    def test_rotation_and_reversal(self):
        engines = ["cand", "copy", "anchor", "prev", "xray"]
        self.assertEqual(RUN.order_for(engines, 0, 1), ["copy", "anchor", "prev", "xray", "cand"])
        self.assertEqual(RUN.order_for(engines, 0, 2), ["copy", "cand", "xray", "prev", "anchor"])
        for index in range(4):
            for round_ in range(1, 6):
                self.assertEqual(sorted(RUN.order_for(engines, index, round_)), sorted(engines))


class MemoryCases(unittest.TestCase):
    def test_cases_cover_every_m_row(self):
        cases = RUN.m_cases(ROWS, 1000, False)
        covered = {row_id for case in cases for row_id in case["rows"] if row_id in ROWS}
        self.assertEqual(covered, {row_id for row_id, row in ROWS.items() if row["family"] == "M"})
        held = next(c for c in cases if c["id"] == "freedom-held")
        self.assertEqual(held["counts"], [100, 1000])
        self.assertIn("xray", held["engines"])
        mobile = next(c for c in cases if c["id"] == "wireguard-burst-mobile")
        self.assertEqual(mobile["engines"], ["cand", "prev"])
        self.assertEqual(mobile["env"], {"XRAY_TUN_PROFILE": "mobile"})
        burst = next(c for c in cases if c["id"] == "freedom-burst")
        self.assertEqual((burst["flows"], burst["mib"], burst["direction"]), (48, 256, "download"))
        smoke = next(c for c in RUN.m_cases(ROWS, 100, True) if c["id"] == "freedom-burst")
        self.assertEqual((smoke["flows"], smoke["mib"]), (4, 4))


if __name__ == "__main__":
    unittest.main()
