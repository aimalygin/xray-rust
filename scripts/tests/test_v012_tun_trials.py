import asyncio
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SUMMARY = load("summarize-v012-tun-trial")
FIXTURE = load("run-v012-tun-fixture")


class TransferTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async def handle(reader, writer):
            await FIXTURE.trial(reader, writer, 0)
        self.server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.addAsyncCleanup(self.server.wait_closed)
        self.addCleanup(self.server.close)

    async def exchange(self, payload):
        reader, writer = await asyncio.open_connection(*self.server.sockets[0].getsockname())
        try:
            writer.write(payload)
            await writer.drain()
            writer.write_eof()
            return await asyncio.wait_for(reader.read(), 5)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_acknowledge_only_complete_checked_upload(self):
        size = 512 * 1024
        header = f"up {size}\n".encode()
        self.assertEqual(await self.exchange(header + b"*" * size), b"ok")
        self.assertEqual(await self.exchange(header + b"*" * (size - 1)), b"")
        self.assertEqual(await self.exchange(header + b"*" * (size - 1) + b"!"), b"")

    async def test_download_and_bounds(self):
        self.assertEqual(await self.exchange(b"ping\n"), b"ok")
        self.assertEqual(await self.exchange(b"down 524288\n"), b"*" * 524288)
        self.assertEqual(await self.exchange(b"down 1000000000\n"), b"")


class SummaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.android = self.root / "file-descriptor-4000-2.txt"
        self.android.write_text("started\nup,1,125,1125\nup,64,1250,2250\ndown,8,2400,3400\ncomplete\n")
        self.samples = self.android.with_suffix(".csv")
        self.samples.write_text("".join(
            f"{i * 250},100,{50 * i},16384,4000,2,{i},{i},{i},0\n" for i in range(15)
        ))

    def test_android_interpolates_windows_and_checks_backend(self):
        summary = SUMMARY.android(self.android)
        self.assertEqual(summary["rows"][0]["cpuMsPerGiB"], 6400)
        self.assertEqual(summary["rows"][1]["mibPerSecond"], 32)
        other = self.root / "packet-pump-4000-2.txt"
        other.write_text(self.android.read_text())
        other.with_suffix(".csv").write_text(self.samples.read_text())
        with self.assertRaisesRegex(ValueError, "backend"):
            SUMMARY.android(other)

    def test_android_rejects_process_change_or_missing_boundary(self):
        rows = self.samples.read_text().splitlines()
        self.samples.write_text("\n".join(rows[1:]))
        with self.assertRaisesRegex(ValueError, "outside"):
            SUMMARY.android(self.android)
        self.samples.write_text("\n".join(rows).replace(",100,", ",101,", 1))
        with self.assertRaisesRegex(ValueError, "process"):
            SUMMARY.android(self.android)

    def test_apple_counts_latency_and_rejects_restarter(self):
        path = self.root / "trial.log"
        baseline = dict(mtu=1500, workers=2, pid=999, userSeconds=1, systemSeconds=1)
        events = [dict(event="tun-ready", trial="1500-2", values=baseline)]
        for index in range(3):
            stage = f"1500-2-{index}-down-96"
            events.append(dict(event="tun-sample", stage=stage, latency=.01, footprint=123))
            events.append(dict(event="tun-result", stage=stage, bytes=96 * SUMMARY.MIB, seconds=2,
                               idle=.005, before=baseline, dropped=0,
                               after=dict(baseline, userSeconds=2, peakFootprint=456)))
        events.append(dict(event="complete", result="passed"))

        def save():
            path.write_text("".join("XRAY_V07_DEVICE " + json.dumps(e) + "\n" for e in events))

        save()
        result = SUMMARY.apple(path)
        self.assertEqual(result["rows"][0]["loadedMedianMs"], 10)
        self.assertEqual(result["lifetimePeakFootprintBytes"], 456)
        self.assertNotIn("pid", json.dumps(result))
        events[-2]["after"]["pid"] += 1
        save()
        with self.assertRaisesRegex(ValueError, "process"):
            SUMMARY.apple(path)
