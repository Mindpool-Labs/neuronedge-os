use std::{fs, path::PathBuf};
fn main() -> std::io::Result<()> {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../neuronedge-os-hal/pvh.ld");
    println!("cargo:rerun-if-changed={script}");
    let layout = appliance_layout(fs::read_to_string(script)?);
    let output = PathBuf::from(std::env::var_os("OUT_DIR").ok_or(std::io::ErrorKind::NotFound)?)
        .join("pvh.ld");
    fs::write(&output, layout)?;
    println!("cargo:rustc-link-arg=--no-pie");
    println!("cargo:rustc-link-arg=-T{}", output.display());
    Ok(())
}

fn appliance_layout(mut layout: String) -> String {
    // Keep the HAL layout, but select the pre-paging command-line shim's note.
    for (pattern, replacement) in [
        ("ENTRY(_start_pvh)", "ENTRY(pvh_boot)"),
        ("KEEP(*(.note.Xen))", "KEEP(*(.note.appliance))"),
        ("*(.comment)", "*(.note.Xen) *(.comment)"),
    ] {
        assert_eq!(
            layout.matches(pattern).count(),
            1,
            "expected one linker pattern {pattern}"
        );
        layout = layout.replace(pattern, replacement);
    }
    layout
}
#[cfg(test)]
#[test]
fn missing_linker_patterns_are_fatal() {
    let original = include_str!("../neuronedge-os-hal/pvh.ld");
    for pattern in ["ENTRY(_start_pvh)", "KEEP(*(.note.Xen))", "*(.comment)"] {
        let missing = original.replace(pattern, "");
        assert!(std::panic::catch_unwind(|| appliance_layout(missing)).is_err());
    }
}
