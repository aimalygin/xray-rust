"""The collector's pure parts: metrics, samples, completeness, order, memory cases."""
import importlib.util
import json
from pathlib import Path
import tempfile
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


ANE = [{"pid": 82213, "cpu": 173.2, "name": "ANECompilerService"}]


class Clock:
    """A fake monotonic clock whose sleep advances it."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class WaitUntilClear(unittest.TestCase):
    def test_returns_after_twenty_quiet_seconds(self):
        clock = Clock()
        busy_until = 30
        ambient = lambda: {"compiler_load_detected": ANE if clock.now < busy_until else []}
        waited = RUN.wait_until_clear(ambient, clock, clock.sleep)
        self.assertEqual(waited, busy_until + RUN.QUIET_SECONDS)

    def test_a_compiler_inside_the_window_restarts_it(self):
        clock = Clock()
        ambient = lambda: {"compiler_load_detected": ANE if clock.now in (0, 15) else []}
        self.assertEqual(RUN.wait_until_clear(ambient, clock, clock.sleep), 16 + RUN.QUIET_SECONDS)

    def test_never_clear_fails_after_the_bound(self):
        clock = Clock()
        # A compiler every 19 s: never 20 s in a row without one.
        ambient = lambda: {"compiler_load_detected": ANE if clock.now % 19 == 0 else []}
        with self.assertRaisesRegex(RuntimeError, "the machine never got quiet.*ANECompilerService"):
            RUN.wait_until_clear(ambient, clock, clock.sleep)
        self.assertEqual(clock.now, RUN.QUIET_LIMIT_SECONDS)


class Retry(unittest.TestCase):
    """CompilerRetry with fake attempts: what counts, what is discarded, what fails."""

    def setUp(self):
        import tempfile
        self.directory = tempfile.TemporaryDirectory()
        self.out = Path(self.directory.name)
        self.manifest = {"runs": [], "discarded_attempts": 0}
        self.samples, self.finished, self.waits = {}, [], 0
        import contextlib
        import io
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def tearDown(self):
        self.directory.cleanup()

    def wait(self):
        self.waits += 1
        return 20.0

    def retry(self, wait=None, **bounds):
        return RUN.CompilerRetry(self.out, self.manifest, lambda: None, wait or self.wait, **bounds)

    def attempt(self, outcomes, name="socks-download-cand-1"):
        """Attempts that yield the given (fault, compiler) pairs in turn, each
        writing the run's files and holding one dl-instructions sample."""
        outcomes = iter(outcomes)

        def run():
            fault, compiler = next(outcomes)
            (self.out / name).mkdir()
            (self.out / (name + ".json")).write_text("{}")
            (self.out / (name + ".log")).write_text("log")
            record = {"engine": "cand", "output_relative": name, "returncode": 1 if fault else 0}
            pending, errors = RUN.run_samples(ROWS, "cand", {"dl-instructions": 5000.0}, "socks")
            self.assertEqual(errors, [])
            return record, fault, compiler, lambda: RUN.merge_samples(self.samples, pending)
        return run

    def finish(self, run, failed):
        self.manifest["runs"].append(run)
        self.finished.append(run)
        if failed:
            raise RuntimeError("run failed: " + run.get("error", ""))

    def test_flagged_then_clean_gives_one_sample_and_one_discarded_record(self):
        self.retry().collect("socks-download-cand-1", self.attempt([(0, ANE), (0, [])]), self.finish)
        self.assertEqual(self.samples, {"socks-dl-instructions": {"cand": [5000.0]}})
        self.assertEqual(self.manifest["discarded_attempts"], 1)
        discarded, counted = self.manifest["runs"]
        self.assertEqual(discarded["discarded"]["compiler_load_detected"], ANE)
        self.assertEqual(discarded["output_relative"], "socks-download-cand-1.discarded-1")
        self.assertEqual((discarded["attempt"], counted["attempt"]), (1, 2))
        self.assertNotIn("discarded", counted)
        self.assertEqual(self.finished, [counted])
        self.assertEqual(self.waits, 1)
        names = sorted(path.name for path in self.out.iterdir())
        self.assertEqual(names, ["socks-download-cand-1", "socks-download-cand-1.discarded-1",
                                 "socks-download-cand-1.discarded-1.json", "socks-download-cand-1.discarded-1.log",
                                 "socks-download-cand-1.json", "socks-download-cand-1.log"])

    def test_a_clean_run_counts_at_once(self):
        self.retry().collect("socks-download-cand-1", self.attempt([(0, [])]), self.finish)
        self.assertEqual(self.manifest["discarded_attempts"], 0)
        self.assertEqual(self.waits, 0)
        self.assertEqual(len(self.samples["socks-dl-instructions"]["cand"]), 1)

    def test_compiler_with_another_fault_fails_at_once(self):
        with self.assertRaisesRegex(RuntimeError, "run failed"):
            self.retry().collect("socks-download-cand-1", self.attempt([(1, ANE), (0, [])]), self.finish)
        self.assertEqual(self.manifest["discarded_attempts"], 0)
        self.assertEqual(self.waits, 0)
        self.assertEqual(self.samples, {})
        self.assertEqual(len(self.manifest["runs"]), 1)

    def test_attempts_per_run_are_bounded(self):
        with self.assertRaisesRegex(RuntimeError, f"compiler load in {RUN.MAX_ATTEMPTS} attempts"):
            self.retry().collect("socks-download-cand-1", self.attempt([(0, ANE)] * RUN.MAX_ATTEMPTS), self.finish)
        self.assertEqual(self.manifest["discarded_attempts"], RUN.MAX_ATTEMPTS - 1)
        self.assertEqual(self.samples, {})

    def test_discarded_attempts_per_campaign_are_bounded(self):
        retry = self.retry()
        per_run = RUN.MAX_ATTEMPTS - 1
        runs = RUN.MAX_DISCARDED // per_run
        self.assertEqual(runs * per_run, RUN.MAX_DISCARDED)
        for index in range(runs):
            # Each run is discarded as often as one run may be; the last allowed discard still passes.
            name = f"socks-download-cand-{index}"
            retry.collect(name, self.attempt([(0, ANE)] * per_run + [(0, [])], name), self.finish)
        self.assertEqual(self.manifest["discarded_attempts"], RUN.MAX_DISCARDED)
        with self.assertRaisesRegex(RuntimeError,
                                    f"after {RUN.MAX_DISCARDED} discarded attempts in this campaign"):
            retry.collect("socks-download-cand-x", self.attempt([(0, ANE), (0, [])], "socks-download-cand-x"),
                          self.finish)
        self.assertEqual(self.manifest["discarded_attempts"], RUN.MAX_DISCARDED)
        self.assertEqual(len(self.samples["socks-dl-instructions"]["cand"]), runs)

    def test_a_machine_that_never_clears_ends_the_campaign(self):
        def never():
            raise RuntimeError("the machine never got quiet: no 20 s without a compiler in 15 min")
        with self.assertRaisesRegex(RuntimeError, "after discarding socks-download-cand-1 attempt 1: the machine "
                                                  "never got quiet"):
            self.retry(never).collect("socks-download-cand-1", self.attempt([(0, ANE), (0, [])]), self.finish)
        self.assertEqual(self.manifest["status"], "fail")
        self.assertEqual(self.samples, {})



class WireguardKeys(unittest.TestCase):
    """The anchors stamp WireGuard handshakes on boringtun's TAI64N base, the
    candidate and Xray-core on wireguard-go's; on one key a server refuses
    the later base for 27 s after the earlier one. Every engine has a key."""

    def test_every_engine_gets_its_own_wireguard_key_and_peer(self):
        self.assertEqual(RUN.collector.WIREGUARD_ROLES, RUN.ENGINES)
        with tempfile.TemporaryDirectory() as temp:
            server, configs = RUN.write_server(Path(temp))
            RUN.collector.wireguard_keys(server, configs, Path(temp))
        secrets = {}
        for engine in RUN.ENGINES:
            outbound = next(o for o in RUN.comparison.role_config(configs["wireguard"], engine)["outbounds"]
                            if o["protocol"] == "wireguard")
            secrets[engine] = outbound["settings"]["secretKey"]
        self.assertEqual(len(set(secrets.values())), len(RUN.ENGINES))
        inbound = next(i for i in server["inbounds"] if i["protocol"] == "wireguard")
        public = [peer["publicKey"] for peer in inbound["settings"]["peers"]]
        self.assertEqual(len(set(public)), len(public))
        # Other protocols are the same for every engine.
        self.assertEqual(RUN.comparison.role_config(configs["hysteria2"], "cand"),
                         RUN.comparison.role_config(configs["hysteria2"], "anchor"))


class EngineConfigs(unittest.TestCase):
    """Xray-core v26.12.22 refuses "vnext"; v0.9.0 reads nothing else."""

    def test_only_the_xray_client_gets_flat_vless(self):
        with tempfile.TemporaryDirectory() as temp:
            _, configs = RUN.write_server(Path(temp))
        configs["idle"] = RUN.memory.idle_config()
        vless = 0
        for protocol, config in configs.items():
            for engine in RUN.ENGINES:
                if protocol == "wireguard":
                    continue
                nested = [o for o in config["outbounds"] if o["protocol"] == "vless" and "vnext" in o["settings"]]
                given = RUN.comparison.role_config(config, engine)
                if engine != "xray":
                    self.assertEqual(given["outbounds"], config["outbounds"], (protocol, engine))
                    continue
                self.assertNotIn("vnext", json.dumps(given), protocol)
                for outbound in nested:
                    server, = outbound["settings"]["vnext"]
                    user, = server["users"]
                    flat = next(o for o in given["outbounds"] if o.get("tag") == outbound.get("tag"))
                    self.assertEqual(flat["settings"], {"address": server["address"], "port": server["port"], **user})
                    self.assertEqual(flat["streamSettings"], outbound["streamSettings"])
                    vless += 1
        # Eight profiles in the campaign and the idle client.
        self.assertEqual(vless, 9)

    def test_the_contract_and_the_shared_fixture_name_one_reference(self):
        pinned = CONTRACT["reference"]
        self.assertEqual(pinned["commit"], RUN.bench.REFERENCE)
        self.assertEqual(RUN.comparison.device.VERSIONS[pinned["commit"]], pinned["version"])
        with self.assertRaisesRegex(ValueError, "names another reference"):
            RUN.verify_reference(Path("x"), None, {**pinned, "commit": "0" * 40})


if __name__ == "__main__":
    unittest.main()
