"""Check the Apple link-map report on Linux too, without an Apple toolchain."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "code_size", Path(__file__).resolve().parents[1] / "report-code-size.py")
size = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(size)

MAP = """# Path: /build/xray-rust
# Arch: arm64
# Object files:
[  0] linker synthesized
[  1] /build/cli.o
[  2] /build with spaces/libaws_lc_sys-091ab.rlib(curve.o)
# Sections:
# Address Size Segment Section
0x1000 0x30 __TEXT __text
0x1030 0x20 __TEXT __const
# Symbols:
# Address Size File Name
0x0000 0x00 [  0] __mh_execute_header
0x1000 0x10 [  1] __ZNmodule
0x1000 0x00 [  1] __ZNalias
0x1000 0x10 [  1] __ZNsame
0x1010 0x08 [  1] __Rdep
0x1020 0x0c [  2] ltmp0
0x102c 0x04 [  0] _other
0x1030 0x20 [  1] __ZNconstant
# Dead Stripped Symbols:
<<dead>> 0xff [  1] __ZNremoved
"""


class CodeSize(unittest.TestCase):
    def test_selected_symbols_and_alignment_account_for_the_section_once(self):
        with patch.object(size, "demangle", return_value=[
                "tokio::io::read", "xray_transport::dns::query::hdab12deadbeef123"]) as demangle:
            report = size.measure(io.StringIO(MAP))
        demangle.assert_called_once_with(["__Rdep", "__ZNmodule"])
        self.assertEqual(report, {
            "textBytes": 48, "unmappedBytes": 8,
            "modules": {"xray_transport::dns": 16, "tokio": 8, "aws_lc_sys": 12, "other": 4},
        })

    def test_rejects_invalid_maps(self):
        for old, new in (
            ("arm64", "x86_64"),
            ("__TEXT __text", "__DATA __text"),
            ("# Symbols:", "# Missing:"),
            ("0x1010 0x08", "0x100c 0x08"),
            ("0x102c 0x04", "0x102c 0x08"),
            ("[  1] __ZNmodule", "malformed"),
            (MAP[MAP.index("0x1010"):], ""),
        ):
            with self.subTest(change=old), self.assertRaises(ValueError):
                size.text_symbols(io.StringIO(MAP.replace(old, new)))

    def test_failed_demangling_does_not_publish_a_plausible_report(self):
        for names in (["too short"], ["__Rdep", "__ZNmodule"]):
            with patch.object(size, "demangle", return_value=names), self.assertRaises(ValueError):
                size.measure(io.StringIO(MAP))

    def test_rust_paths(self):
        cases = {
            "_$LT$xray_core_rs..tun..Flow$u20$as$u20$core..fmt..Debug$GT$::fmt": "xray_core_rs::tun",
            "<xray_core_rs::tun::Flow as core::fmt::Debug>::fmt": "xray_core_rs::tun",
            "core::ptr::drop_in_place$LT$xray_transport..dns..Pool$GT$": "xray_transport::dns",
            "core::ptr::drop_in_place::<xray_transport::dns::Pool>": "xray_transport::dns",
            "xray_cli::main::h0123456789abcdef": "xray_cli",
            "xray_rust::run::_$u7b$$u7b$closure$u7d$$u7d$::h0123456789abcdef": "xray_rust",
            "tokio::runtime::task::spawn": "tokio",
            "<str>::trim_start_matches::<&str>": "other",
        }
        for name, expected in cases.items():
            with self.subTest(symbol=name):
                self.assertEqual(size.module_name(name, "other"), expected)

    def test_compare_counts_additions_removals_and_warns_about_toolchain_changes(self):
        old = dict(revision="old", modules={"deleted": 32}, textBytes=32, unmappedBytes=0,
                   rustc="1.96", xcode="16.4", target="aarch64-apple-darwin")
        new = dict(old, revision="new", modules={"added": 8}, textBytes=12, unmappedBytes=4, xcode="27.2")
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            size.summary(new, old)
        self.assertIn("(-20 bytes)", output.getvalue())
        self.assertIn("| `deleted` | 0 | -32 |", output.getvalue())
        self.assertIn("| `added` | 8 | +8 |", output.getvalue())
        self.assertIn("xcode differs", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
