import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "changelog", Path(__file__).resolve().parents[1] / "changelog.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

CHANGELOG = """# Changelog

## Unreleased

New entries are files in changelog.d/.

- Old entry one,
  wrapped.
- Old entry two.

## 0.1.0 - 2026-01-01

- First release.
"""


class Changelog(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "changelog.d").mkdir()
        (self.root / "changelog.d/README.md").write_text("# Not an entry\n")
        (self.root / "CHANGELOG.md").write_text(CHANGELOG)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "changelog-test@example.invalid")
        self.git("config", "user.name", "Changelog Test")
        self.commit("base")

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message, "--allow-empty")

    def fragment(self, name, text):
        path = self.root / "changelog.d" / name
        path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
        return path

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = MODULE.main(list(argv), self.root)
        return code, out.getvalue(), err.getvalue()

    def test_well_formed_fragments_pass(self):
        self.fragment("a.md", "- One line.\n")
        self.fragment("b-2.md", "- Two lines,\n  wrapped.\n- And a second bullet.\n")
        self.assertEqual(self.run_main("check")[0], 0)

    def test_malformed_fragments_fail(self):
        cases = {
            "empty.md": "\n",
            "prose.md": "Not a bullet.\n",
            "no-newline.md": "- Entry",
            "conflict.md": "- Entry\n<<<<<<< HEAD\n",
            "flush.md": "- Entry\nflush continuation\n",
            "heading.md": "- Entry\n## 0.2.0 - 2026-01-02\n",
            "Upper.md": "- Entry\n",
            "notes.txt": "- Entry\n",
            "latin1.md": b"- caf\xe9\n",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                path = self.fragment(name, text)
                code, _, err = self.run_main("check")
                self.assertEqual(code, 1)
                self.assertIn(name, err)
                path.unlink()

    def test_order_follows_first_parent_history_newest_first(self):
        self.fragment("zz-older.md", "- Older.\n")
        self.commit("older")
        self.git("switch", "-q", "-c", "feature")
        self.fragment("aa-feature.md", "- Feature, merged last.\n")
        self.commit("feature")
        self.git("switch", "-q", "main")
        self.fragment("mm-main.md", "- Main, before the merge.\n")
        self.commit("main")
        self.git("merge", "-q", "--no-ff", "-m", "merge feature", "feature")
        self.fragment("uncommitted.md", "- Not committed yet.\n")
        code, out, _ = self.run_main("unreleased")
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), [
            "## Unreleased", "",
            "- Not committed yet.",
            "- Feature, merged last.",
            "- Main, before the merge.",
            "- Older.",
            "- Old entry one,", "  wrapped.",
            "- Old entry two.",
        ])

    def test_release_folds_fragments_and_keeps_old_entries(self):
        self.fragment("first.md", "- First fragment.\n")
        self.commit("first")
        self.fragment("second.md", "- Second fragment,\n  wrapped.\n")
        self.commit("second")
        code, _, _ = self.run_main("release", "0.2.0", "2026-02-02")
        self.assertEqual(code, 0)
        self.assertEqual((self.root / "CHANGELOG.md").read_text(), """# Changelog

## Unreleased

New entries are files in changelog.d/.

## 0.2.0 - 2026-02-02

- Second fragment,
  wrapped.
- First fragment.
- Old entry one,
  wrapped.
- Old entry two.

## 0.1.0 - 2026-01-01

- First release.
""")
        self.assertEqual(sorted(p.name for p in (self.root / "changelog.d").iterdir()),
                         ["README.md"])
        with self.assertRaises(SystemExit):
            self.run_main("release", "0.2.0", "2026-02-03")

    def test_later_candidate_folds_into_existing_section(self):
        self.fragment("first.md", "- First fragment.\n")
        self.commit("first")
        self.run_main("release", "0.2.0", "2026-02-02")
        self.commit("release commit")
        before = (self.root / "CHANGELOG.md").read_text()
        self.fragment("fix-one.md", "- Fix one.\n")
        self.commit("fix one")
        self.fragment("fix-two.md", "- Fix two,\n  wrapped.\n")
        self.commit("fix two")
        code, _, err = self.run_main("release", "0.2.0", "2026-02-05")
        self.assertEqual(code, 0)
        self.assertIn("keeping its date 2026-02-02", err)
        anchor = "## 0.2.0 - 2026-02-02\n\n"
        self.assertEqual((self.root / "CHANGELOG.md").read_text(), before.replace(
            anchor, anchor + "- Fix two,\n  wrapped.\n- Fix one.\n"))
        self.assertEqual(sorted(p.name for p in (self.root / "changelog.d").iterdir()),
                         ["README.md"])

    def test_existing_section_without_fragments_is_refused(self):
        self.fragment("first.md", "- First fragment.\n")
        self.run_main("release", "0.2.0", "2026-02-02")
        before = (self.root / "CHANGELOG.md").read_text()
        with self.assertRaises(SystemExit) as raised:
            self.run_main("release", "0.2.0", "2026-02-05")
        self.assertIn("holds no entries", str(raised.exception))
        self.assertEqual((self.root / "CHANGELOG.md").read_text(), before)

    def test_version_prefix_does_not_match_a_prerelease_section(self):
        self.fragment("rc.md", "- In the candidate.\n")
        self.run_main("release", "0.2.0-rc.1", "2026-02-02")
        self.fragment("final.md", "- In the release.\n")
        code, _, err = self.run_main("release", "0.2.0", "2026-02-09")
        self.assertEqual(code, 0)
        self.assertIn("new section dated 2026-02-09", err)
        text = (self.root / "CHANGELOG.md").read_text()
        self.assertIn("## 0.2.0 - 2026-02-09\n\n- In the release.\n\n"
                      "## 0.2.0-rc.1 - 2026-02-02\n\n- In the candidate.\n", text)

    def test_release_refuses_malformed_fragment(self):
        self.fragment("bad.md", "no bullet\n")
        code, _, _ = self.run_main("release", "0.2.0", "2026-02-02")
        self.assertEqual(code, 1)
        self.assertEqual((self.root / "CHANGELOG.md").read_text(), CHANGELOG)
        self.assertTrue((self.root / "changelog.d/bad.md").exists())


if __name__ == "__main__":
    unittest.main()
