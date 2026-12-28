//! Locate the macOS AWS-LC FIPS dynamic library for binaries in dev/test builds.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::{env, path::PathBuf};

fn main() {
    println!("cargo::rerun-if-changed=../../scripts/link-provider.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let Some((name, _)) = env::vars_os().find(|(name, value)| {
        let name = name.to_string_lossy();
        name.starts_with("DEP_AWS_LC_RS_") && name.ends_with("_LINK_KIND") && value == "dylib"
    }) else {
        return;
    };
    let Some(prefix) = name.to_str().map(|s| s.trim_end_matches("LINK_KIND")) else {
        return;
    };
    let Some(lib) = env::var_os(format!("{prefix}LIBDIR")).map(PathBuf::from) else {
        return;
    };
    let Some(out) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        return;
    };
    println!("cargo::rustc-link-arg-bins=-Wl,-rpath,@executable_path");
    if env::var("PROFILE").as_deref() != Ok("release") {
        if let Some(profile) = out.ancestors().nth(3) {
            if let Ok(relative) = lib.strip_prefix(profile) {
                println!(
                    "cargo::rustc-link-arg-bins=-Wl,-rpath,@executable_path/{}",
                    relative.display()
                );
            }
        }
    }
}
