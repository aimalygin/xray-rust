#!/usr/bin/env python3
"""Report the arm64 release CLI's __TEXT,__text by module from an Apple link map."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys


def text_symbols(lines):
    """Read the live part of the map. The release binary itself is stripped."""
    archives = {}
    section = None
    symbols = []
    in_symbols = False
    arch = None
    for line in lines:
        if line.startswith("# Arch:"):
            arch = line.split(":", 1)[1].strip()
        elif line.startswith("["):
            # Native objects, including anonymous assembler labels, come from rlibs.
            entry = re.match(r"\[\s*(\d+)\].*/lib(\w+)-[0-9a-f]+\.rlib\(", line)
            if entry:
                archives[int(entry[1])] = entry[2]
        elif line.startswith("# Symbols:"):
            if section is None:
                raise ValueError("missing __TEXT,__text section")
            in_symbols = True
        elif line.startswith("# Dead Stripped Symbols:"):
            break
        elif line.startswith("0x"):
            address, size, rest = line.split(maxsplit=2)
            address, size = int(address, 16), int(size, 16)
            if not in_symbols:
                if rest.split() == ["__TEXT", "__text"]:
                    section = address, address + size
                continue
            start, end = section
            if address >= end:
                # Live symbols are in address order. Constants that follow
                # the code can contain arbitrary bytes and newlines.
                break
            if address < start or not size:  # Includes aliases of folded functions.
                continue
            entry = re.match(r"\[\s*(\d+)\]\s+(.+)", rest)
            if not entry or address + size > end:
                raise ValueError("invalid __text symbol")
            if symbols and address < symbols[-1][0] + symbols[-1][1]:
                if (address, size) == symbols[-1][:2]:
                    continue  # Another name for the same bytes.
                raise ValueError("overlapping __text symbols")
            symbols.append((address, size, entry[2], archives.get(int(entry[1]), "other")))
    else:
        raise ValueError("incomplete link map")
    if arch != "arm64" or not symbols:
        raise ValueError("expected an arm64 map with live __text symbols")
    return section[1] - section[0], symbols


def demangle(names):
    # Xcode's LLVM handles both legacy Rust paths and v0. Use a single process.
    result = subprocess.run(["xcrun", "c++filt", "--strip-underscore"],
                            input="\n".join(names) + "\n", text=True, capture_output=True, check=True)
    return result.stdout.splitlines()


def module_name(name, fallback):
    # Legacy Rust encodes paths inside <Type as Trait> with two dots.
    path = name.replace("..", "::")
    # Rust's drop glue often names the type whose destructor it calls.
    path = re.sub(r"^core::ptr::drop_in_place(?:\$LT\$|::<)", "", path)
    root = re.search(r"(?<!:)\b([a-z][a-z0-9_]*)::", path)
    if not root:
        return fallback
    crate = root[1]
    if crate.startswith("xray_"):
        # Keep crate-root functions, types and compiler shims at crate level.
        module = re.match(r"([a-z][a-z0-9_]*)::(?!h[0-9a-f]{16}\b)[a-zA-Z]", path[root.end():])
        if module:
            return f"{crate}::{module[1]}"
    return crate


def measure(lines):
    total, symbols = text_symbols(lines)
    names = sorted({name for _, _, name, _ in symbols if name.startswith(("__ZN", "__R"))})
    paths = demangle(names)
    if len(paths) != len(names):
        raise ValueError("demangler changed the symbol count")
    demangled = dict(zip(names, paths))
    modules = Counter()
    for _, size, name, fallback in symbols:
        modules[module_name(demangled.get(name, ""), fallback)] += size
    if not any(key.startswith("xray_") and "::" in key for key in modules):
        raise ValueError("no xray modules found in the CLI link map")
    return {"textBytes": total, "unmappedBytes": total - sum(modules.values()), "modules": dict(modules)}


def summary(report, baseline=None):
    modules = report["modules"]
    total = report["textBytes"]
    print("### Release CLI code size (macOS arm64)")
    print()
    print(f"`__TEXT,__text` occupies {total:,} bytes, including {report['unmappedBytes']:,} "
          "bytes outside named symbols.")
    print()
    if baseline is not None:
        for field in ("target", "rustc", "xcode"):
            if report[field] != baseline[field]:
                print(f"Warning: {field} differs between builds", file=sys.stderr)
        before = baseline["modules"]
        delta = total - baseline["textBytes"]
        print(f"`{baseline['revision']}` → `{report['revision']}` ({delta:+,} bytes)")
        print()
        print("| Largest changes by magnitude | Bytes | Change |")
        print("| --- | ---: | ---: |")
        keys = sorted(modules.keys() | before.keys(),
                      key=lambda key: (-abs(modules.get(key, 0) - before.get(key, 0)), key))
        for key in keys[:15]:
            size = modules.get(key, 0)
            change = size - before.get(key, 0)
            if change:
                print(f"| `{key}` | {size:,} | {change:+,} |")
    else:
        print("| Largest modules and dependencies | Bytes |")
        print("| --- | ---: |")
        for key in sorted(modules, key=lambda k: (-modules[k], k))[:15]:
            print(f"| `{key}` | {modules[key]:,} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("collect", help="read a CLI link map on macOS")
    collect.add_argument("map", type=Path)
    collect.add_argument("--revision", required=True, help="commit used for the build")
    collect.add_argument("--output", type=Path, required=True)
    compare = commands.add_parser("compare", help="compare two CI reports on any host")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    args = parser.parse_args()
    if args.command == "compare":
        summary(json.loads(args.after.read_text()), json.loads(args.before.read_text()))
        return
    with args.map.open(encoding="utf-8", errors="replace") as lines:
        report = measure(lines)
    report.update(revision=args.revision, target="aarch64-apple-darwin",
                  rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                  xcode=subprocess.check_output(["xcodebuild", "-version"], text=True).strip())
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    summary(report)


if __name__ == "__main__":
    main()
