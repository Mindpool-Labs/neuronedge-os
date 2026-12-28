use neuronedge_os_lane_wasm::ENGINE_POLICY;
use wasmtime::Config;

pub fn engine_config() -> wasmtime::Result<Config> {
    let p = ENGINE_POLICY;
    let mut config = Config::new();
    config
        .target(p.target_triple)?
        .consume_fuel(p.consume_fuel)
        .epoch_interruption(p.epoch_interruption)
        .max_wasm_stack(p.max_wasm_stack)
        .memory_reservation(p.memory_reservation)
        .memory_guard_size(p.memory_guard_size);
    // These settings affect generated instructions only. Runtime-only builds
    // check the signed policy digest before loading those instructions.
    #[cfg(feature = "precompile")]
    {
        config.cranelift_nan_canonicalization(p.cranelift_nan_canonicalization);
        // SAFETY: Fixed boolean Cranelift settings enable bounds-check
        // mitigations with Wasmtime's signal-based traps.
        #[allow(unsafe_code)]
        unsafe {
            config
                .cranelift_flag_set(
                    "enable_heap_access_spectre_mitigation",
                    &p.heap_access_spectre_mitigation.to_string(),
                )
                .cranelift_flag_set(
                    "enable_table_access_spectre_mitigation",
                    &p.table_access_spectre_mitigation.to_string(),
                );
        }
    }
    Ok(config)
}

#[test]
fn version_matches_exact_dependency() {
    assert!(include_str!("../Cargo.toml").contains(&format!(
        "wasmtime = {{ version = \"={}\"",
        ENGINE_POLICY.wasmtime_version
    )));
}
