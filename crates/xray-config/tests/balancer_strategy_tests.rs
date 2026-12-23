//! Routing balancer strategy settings verdicts from Xray-core v26.11.9.
use serde_json::Value;
use xray_config::{parse_xray_json, DiagnosticSeverity};

#[test]
fn config_verdicts_match_xray_core() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/balancer/config-verdicts.json"
    ))
    .unwrap();
    let mut mismatches = Vec::new();
    for case in corpus["cases"].as_array().unwrap() {
        let raw = case["config"].to_string();
        let parsed = parse_xray_json(&raw);
        let expected_ok = case["xray"] == "ok";
        if parsed.is_ok() != expected_ok {
            mismatches.push(format!(
                "{}: expected {}, got {:?}",
                case["name"],
                if expected_ok { "ok" } else { "error" },
                parsed.err().map(|error| error.diagnostics)
            ));
            continue;
        }
        if let Some(path) = case.get("errorPath").and_then(Value::as_str) {
            let error = parsed.expect_err("rejected verdict must produce an error");
            let found = error.diagnostics.iter().any(|diagnostic| {
                diagnostic.severity == DiagnosticSeverity::Error
                    && diagnostic.path.as_deref() == Some(path)
            });
            if !found {
                mismatches.push(format!(
                    "{}: expected error diagnostic at {path}, got {:?}",
                    case["name"], error.diagnostics
                ));
            }
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
