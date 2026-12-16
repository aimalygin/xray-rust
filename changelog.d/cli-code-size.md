- Apple CI reports the release CLI's machine code size by Rust module and
  dependency. Compare two downloaded reports with
  `python3 scripts/report-code-size.py compare before.json after.json` to see
  which parts grew or shrank. This measures linked code on macOS arm64.
