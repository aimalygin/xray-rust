- `serde_json` is updated from 1.0.154 to 1.0.157 for an advisory: a
  `RawValue` read from a `Map` could hold content that is not one valid JSON
  value (serde-rs/json#1382). This build does not use `RawValue`, so no
  config or FFI input reached the defect.
