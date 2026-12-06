#!/usr/bin/env python3
"""Changelog entries as one file per entry in changelog.d/.

  check                  every fragment is well formed
  unreleased             print the Unreleased section as it will read at release
  release VERSION DATE   fold the fragments into a dated section and delete them;
                         if VERSION has a section (a later candidate), fold them
                         into its top and keep its date

Order, newest first: a fragment's place is the newest commit on the
first-parent chain of HEAD that added it, which on main is the merge, squash
or rebase that brought it in. Fragments not yet committed come first; ties
are broken by file name. The entries already in CHANGELOG.md follow the
fragments, unchanged.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FRAGMENTS = "changelog.d"
NAME = re.compile(r"^[a-z0-9][a-z0-9._-]*\.md$")
CONFLICT = re.compile(r"^(<{7}|={7}|>{7}|\|{7})( |$)")
UNRELEASED = "## Unreleased"


def fragment_paths(root: Path) -> list[Path]:
    directory = root / FRAGMENTS
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.name != "README.md")


def problems(path: Path) -> list[str]:
    if not NAME.match(path.name):
        return [f"{path.name}: name must match {NAME.pattern}"]
    if not path.is_file() or path.is_symlink():
        return [f"{path.name}: not a regular file"]
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        return [f"{path.name}: not valid UTF-8 ({error.reason} at byte {error.start})"]
    found = []
    if not text.strip():
        return [f"{path.name}: empty"]
    if not text.startswith("- "):
        found.append(f"{path.name}: must start with '- '")
    if not text.endswith("\n"):
        found.append(f"{path.name}: must end with a newline")
    if "\r" in text or "\t" in text:
        found.append(f"{path.name}: no carriage returns or tabs")
    for number, line in enumerate(text.split("\n"), 1):
        if CONFLICT.match(line):
            found.append(f"{path.name}:{number}: conflict marker")
        elif line and not line.startswith(("- ", "  ")):
            found.append(f"{path.name}:{number}: a line starts with '- ' or two spaces")
        elif line != line.rstrip():
            found.append(f"{path.name}:{number}: trailing whitespace")
    return found


def git_order(root: Path) -> dict[str, int]:
    """Fragment path -> position of the newest commit that added it (0 = HEAD)."""
    result = subprocess.run(
        ["git", "-C", str(root), "log", "--first-parent", "--diff-merges=first-parent",
         "--no-renames", "--diff-filter=A", "--name-only", "--format=%x00", "HEAD", "--", FRAGMENTS],
        capture_output=True, text=True)
    if result.returncode != 0:
        return {}
    order: dict[str, int] = {}
    for position, block in enumerate(result.stdout.split("\0")[1:]):
        for name in block.split():
            order.setdefault(name, position)
    return order


def ordered_fragments(root: Path) -> list[Path]:
    order = git_order(root)
    return sorted(fragment_paths(root),
                  key=lambda p: (order.get(f"{FRAGMENTS}/{p.name}", -1), p.name))


def split_changelog(text: str) -> tuple[list[str], list[str], list[str], list[str]]:
    """Return (head through the Unreleased heading, preamble, entries, rest)."""
    lines = text.split("\n")
    try:
        start = lines.index(UNRELEASED)
    except ValueError:
        sys.exit(f"CHANGELOG.md has no '{UNRELEASED}' heading")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
               len(lines))
    section = lines[start + 1:end]
    first = next((i for i, line in enumerate(section) if line.startswith("- ")), len(section))
    entries = section[first:]
    while entries and not entries[-1].strip():
        entries.pop()
    return lines[:start + 1], section[:first], entries, lines[end:]


def fragment_lines(root: Path) -> list[str]:
    return [line for p in ordered_fragments(root)
            for line in p.read_text(encoding="utf-8").rstrip("\n").split("\n")]


def unreleased_entries(root: Path) -> list[str]:
    _, _, existing, _ = split_changelog((root / "CHANGELOG.md").read_text(encoding="utf-8"))
    return fragment_lines(root) + existing


def check(root: Path) -> int:
    found = [message for path in fragment_paths(root) for message in problems(path)]
    for message in found:
        print(f"{FRAGMENTS}/{message}", file=sys.stderr)
    return 1 if found else 0


def release(root: Path, version: str, date: str) -> int:
    if not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", version):
        sys.exit(f"not a release version: {version}")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        sys.exit(f"not a YYYY-MM-DD date: {date}")
    if check(root):
        return 1
    changelog = root / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    v = re.escape(version)
    existing = re.search(rf"^## (?:\[{v}\]|{v}) - (\d{{4}}-\d{{2}}-\d{{2}})$", text, re.M)
    folded = fragment_paths(root)
    if existing:
        # A later candidate: its fixes go on top of the section, whose date
        # stays the first candidate's, as for 0.10.1 and 0.11.0.
        if not folded:
            sys.exit(f"CHANGELOG.md already has a section for {version} "
                     f"and {FRAGMENTS}/ holds no entries to fold into it")
        lines = text.split("\n")
        at = text[:existing.start()].count("\n") + 1
        while at < len(lines) and not lines[at].strip():
            at += 1
        text = "\n".join(lines[:at] + fragment_lines(root) + lines[at:])
        done = f"into the top of the existing section, keeping its date {existing[1]}"
    else:
        entries = unreleased_entries(root)
        if not entries:
            sys.exit("nothing to release: no fragments and no Unreleased entries")
        head, preamble, _, rest = split_changelog(text)
        while preamble and not preamble[-1].strip():
            preamble.pop()
        section = [f"## {version} - {date}", ""] + entries + [""]
        text = "\n".join(head + preamble + [""] + section + rest)
        done = f"and the Unreleased entries into a new section dated {date}"
    changelog.write_text(text, encoding="utf-8")
    for path in folded:
        path.unlink()
    print(f"folded {len(folded)} fragments {done} for {version}; "
          f"commit CHANGELOG.md and the deletions in {FRAGMENTS}/", file=sys.stderr)
    return 0


def main(argv: list[str], root: Path = ROOT) -> int:
    if argv[:1] == ["check"] and len(argv) == 1:
        return check(root)
    if argv[:1] == ["unreleased"] and len(argv) == 1:
        if check(root):
            return 1
        print("\n".join([UNRELEASED, ""] + unreleased_entries(root)))
        return 0
    if argv[:1] == ["release"] and len(argv) == 3:
        return release(root, argv[1], argv[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
