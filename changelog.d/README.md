# Unreleased changelog entries

Each file here is one entry under "Unreleased" in
[`CHANGELOG.md`](../CHANGELOG.md). A pull request adds its own file instead of
editing `CHANGELOG.md`, so two pull requests never change the same lines.

- Name: lowercase letters, digits, `.`, `_` and `-`, ending in `.md`, for
  example `xhttp-upload-buffering.md`. The name is not shown anywhere.
- Content: one or more top-level `- ` bullets in the changelog's style, every
  other line indented by two spaces, wrapped near 79 columns, UTF-8, ending in
  a newline.
- Order: newest first by the commit on `main` that added the file; files not
  yet committed come first, ties go by name.

```sh
python3 scripts/changelog.py check        # what CI runs
python3 scripts/changelog.py unreleased   # the section as it will read
python3 scripts/changelog.py release 0.12.0 2026-12-20   # at release
```

`release` writes the dated section into `CHANGELOG.md` and deletes the
fragments; see [the release process](../docs/release-process.md). Run again
for the same version, for a later candidate's fixes, it puts the new fragments
at the top of that section and keeps the section's date.
