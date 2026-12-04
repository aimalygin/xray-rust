//! Links the `xray-rust` binary with chained fixups on macOS.
//!
//! With the older dyld opcodes the loader writes every pointer in
//! `__DATA_CONST` at launch, so those pages stay dirty for the life of the
//! process; chained fixups leave most of them clean. The idle footprint of
//! the CLI drops by about 0.6 MiB (2208 to 1584 KiB on macOS 27, arm64).
//!
//! macOS loads chained fixups from 11.0 on, on arm64 and x86_64 alike. The
//! linker turns them on by itself only from a deployment target of 12.0 on
//! arm64 and 13.0 for x86_64 executables, so below those it takes the flag.
//! An x86_64 build whose deployment target is older than 11.0 (Rust's default
//! is 10.12) does not get it, so that the binary still loads where its
//! deployment target says it does.
//!
//! Only the package's binaries get the flag: the libraries the Apple hosts
//! link come from `xray-ffi` and are linked by the host's own toolchain.

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let supported = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        // Every macOS that runs on arm64 loads chained fixups.
        Ok("aarch64") => true,
        Ok("x86_64") => env::var("MACOSX_DEPLOYMENT_TARGET")
            .ok()
            .and_then(|target| major_version(&target))
            .is_some_and(|major| major >= 11),
        _ => false,
    };
    if supported {
        println!("cargo:rustc-link-arg-bins=-Wl,-fixup_chains");
    }
}

fn major_version(version: &str) -> Option<u32> {
    version.trim().split('.').next()?.parse().ok()
}
