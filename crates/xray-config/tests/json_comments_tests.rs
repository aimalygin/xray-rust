use std::{borrow::Cow, fs, path::Path};

use xray_config::{parse_xray_json, strip_json_comments};

fn json_files(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        if path.is_dir() {
            // Hidden directories hold Git data and, in a main checkout, other
            // worktrees.
            if !name.starts_with('.')
                && !matches!(name.as_ref(), "target" | "vendor" | "node_modules")
            {
                json_files(&path, files);
            }
        } else if name.ends_with(".json") {
            files.push(path);
        }
    }
}

/// Every JSON document in the repository that is valid strict JSON, the
/// configuration fixtures among them, passes the comment stripper unchanged
/// and uncopied: a `#` or `//` inside a string stays.
#[test]
fn repository_strict_json_documents_pass_unchanged() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    json_files(&root, &mut files);
    let mut checked = 0;
    let mut with_markers = 0;
    for path in files {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if serde_json::from_str::<serde_json::Value>(&raw).is_err() {
            continue;
        }
        let stripped = strip_json_comments(&raw);
        assert!(
            matches!(stripped, Cow::Borrowed(text) if text == raw),
            "{}",
            path.display()
        );
        checked += 1;
        with_markers += usize::from(raw.contains('#') || raw.contains("//"));
    }
    assert!(checked > 100, "only {checked} documents found");
    assert!(
        with_markers > 10,
        "only {with_markers} documents carry markers"
    );
}

/// Xray-core reads a configuration with comments as the same configuration
/// without them.
#[test]
fn a_commented_configuration_parses_as_its_strict_form() {
    let strict = include_str!("../../../tests/fixtures/configs/vless_reality_vision.json");
    let commented = format!(
        "// exported by a panel\r\n# second header line\n/* block\n   comment */{}\n// end",
        strict.replacen('{', "{ # opening brace\n", 1)
    );
    let strict = parse_xray_json(strict).unwrap();
    let commented = parse_xray_json(&commented).unwrap();
    assert_eq!(strict.config, commented.config);
}

/// A comment keeps its newlines, so a syntax error names the input's line.
#[test]
fn syntax_errors_keep_the_input_line() {
    let raw = "{\n  // one\n  /* two\n  three */\n  \"outbounds\": [,]\n}";
    let error = parse_xray_json(raw).unwrap_err();
    let message = &error.diagnostics[0].message;
    assert!(message.contains("line 5"), "{message}");
}

/// An unterminated block comment swallows the rest of the document, as in
/// Xray-core, which then fails to decode.
#[test]
fn an_unterminated_block_comment_fails() {
    assert!(parse_xray_json("{\"outbounds\": [] /* }").is_err());
}
