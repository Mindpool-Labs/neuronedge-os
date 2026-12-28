//! Operator-only source compilation.
#![deny(unsafe_code)]
mod engine;
use engine::engine_config;
use neuronedge_os_lane_wasm::{
    current_target_triple, expected_engine_config_digest, sha256, MAX_ARTIFACT_BYTES,
};
use std::io;
use std::{io::Write, path::Path};
use wasmtime::{Engine, Module};
fn compile(src: &Path, dst: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if !matches!(
        src.extension().and_then(|s| s.to_str()),
        Some("wat" | "wasm")
    ) || dst.extension().is_none_or(|s| s != "cwasm")
    {
        return Err("invalid extension".into());
    }
    let engine = Engine::new(&engine_config()?)?;
    let bytes = Module::new(&engine, std::fs::read(src)?)?.serialize()?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err("artifact too large".into());
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)?
        .write_all(&bytes)?;
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::json!({
            "target_triple":current_target_triple(),
            "engine_config_digest":expected_engine_config_digest().to_oags_string(),
            "cwasm_sha256":sha256(&bytes).to_oags_string()
        })
    )?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [i, src, o, dst] if i == "--in" && o == "--out" => compile(src.as_ref(), dst.as_ref()),
        _ => Err("expected --in source.wat --out module.cwasm".into()),
    }
}
