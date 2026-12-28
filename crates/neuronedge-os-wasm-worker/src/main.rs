//! One-shot Lane A process. The private parent pipe is the trust anchor.
//! The operator must protect the precompiler signing key like a native release key.
#![deny(unsafe_code)]
#![deny(missing_docs)]

mod confinement;
mod engine;
mod host;
use engine::engine_config;
use zeroize::Zeroizing;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use neuronedge_os_lane_wasm::{
    wire::*,
    TrustRoots,
    WasmLaneError::{self, *},
};
use std::{io, time::Duration};
use wasmtime::{Engine, Module, Store, Trap};

// SAFETY: Only accept native code attested by a pinned, trusted Wasmtime
// compiler. Both verification and deserialization use this immutable buffer.
// A signer must never attest arbitrary user-supplied serialized bytes.
#[allow(unsafe_code)]
fn verified_module(engine: &Engine, init: &BrokerToWorker) -> Result<Module, WasmLaneError> {
    let BrokerToWorker::Init {
        manifest,
        trusted_signer_key_id,
        trusted_root_hex,
        cwasm_bytes_b64,
        effective_limits,
        policy_limits,
        ..
    } = init
    else {
        return Err(Protocol);
    };
    let mut key = [0; 32];
    hex::decode_to_slice(trusted_root_hex, &mut key).map_err(|_| UntrustedSigner)?;
    let roots = TrustRoots::from([(trusted_signer_key_id.clone(), key)]);
    let bytes = Zeroizing::new(
        B64.decode(cwasm_bytes_b64.as_bytes())
            .map_err(|_| InvalidArtifact)?,
    );
    manifest.verify(&roots, &bytes, *effective_limits, *policy_limits)?;
    if !matches!(
        Engine::detect_precompiled(&bytes),
        Some(wasmtime::Precompiled::Module)
    ) {
        return Err(InvalidArtifact);
    }
    // SAFETY: The authenticated compiler contract above covers these exact bytes.
    unsafe { Module::deserialize(engine, &bytes) }.map_err(|_| InvalidArtifact)
}

fn execute(allow_dev: bool) -> Result<WorkerToBroker, WasmLaneError> {
    use neuronedge_os_crypto_fips::{startup_self_test, FipsPolicy};
    let policy = if cfg!(feature = "fips") {
        FipsPolicy::Required
    } else {
        FipsPolicy::RequiredOrDevOverride {
            allow_unvalidated_dev: true,
        }
    };
    let fips_active = startup_self_test(policy)
        .map_err(|_| WorkerFailed)?
        .fips_active;
    let confinement_level = confinement::apply(allow_dev).map_err(|_| WorkerFailed)?;
    let engine =
        Engine::new(&engine_config().map_err(|_| WorkerFailed)?).map_err(|_| WorkerFailed)?;
    let timer = engine.clone();
    let (arm, watchdog) = std::sync::mpsc::sync_channel::<u64>(1);
    std::thread::Builder::new()
        .spawn(move || {
            if let Ok(ms) = watchdog.recv() {
                std::thread::sleep(Duration::from_millis(ms));
                timer.increment_epoch();
            }
        })
        .map_err(|_| WorkerFailed)?;
    #[cfg(target_os = "linux")]
    confinement::deny_descendants().map_err(|_| WorkerFailed)?;
    write_frame(
        io::stdout().lock(),
        &WorkerToBroker::Ready {
            confinement_level,
            fips_active,
        },
    )?;
    let init: BrokerToWorker = read_frame(io::stdin().lock())?;
    let module = verified_module(&engine, &init)?;
    let BrokerToWorker::Init {
        input_bytes_b64,
        effective_limits: limits,
        max_host_call_bytes,
        ..
    } = init
    else {
        return Err(Protocol);
    };
    let input = B64
        .decode(input_bytes_b64.as_bytes())
        .map_err(|_| Protocol)?;
    let mut store = Store::new(
        &engine,
        host::State::new(input, limits, max_host_call_bytes),
    );
    store.limiter(|s| s);
    store.set_fuel(limits.fuel).map_err(|_| WorkerFailed)?;
    store.set_epoch_deadline(1);
    arm.send(limits.wall_ms).map_err(|_| WorkerFailed)?;
    let linker = host::linker(&engine).map_err(|_| WorkerFailed)?;
    let mut run = || -> wasmtime::Result<()> {
        let instance = linker.instantiate(&mut store, &module)?;
        let entry = if instance.get_export(&mut store, "_start").is_some() {
            "_start"
        } else {
            "run"
        };
        instance
            .get_typed_func::<(), ()>(&mut store, entry)?
            .call(&mut store, ())
    };

    if let Err(e) = run() {
        if store.data().exit.is_none() {
            if let Some(err) = e.downcast_ref::<WasmLaneError>() {
                return Err(*err);
            }
            return Err(match e.downcast_ref::<Trap>() {
                Some(Trap::OutOfFuel) => FuelExhausted,
                Some(Trap::Interrupt) => DeadlineExceeded,
                _ => GuestFailed,
            });
        }
    }
    let state = store.data();
    Ok(WorkerToBroker::Completed {
        exit_code: state.exit.unwrap_or(0),
        fuel_consumed: limits.fuel - store.get_fuel().map_err(|_| WorkerFailed)?,
        output_bytes: state.used,
        stdout: B64.encode(&*state.stdout).into(),
        stderr: B64.encode(&*state.stderr).into(),
    })
}
fn main() -> std::process::ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    #[cfg(target_os = "linux")]
    if let [mode, limit, flags @ ..] = args.as_slice() {
        if mode == "--launcher" {
            let dev = matches!(flags,[flag] if flag=="--allow-dev-confinement");
            let Some(limit) = limit.to_str().and_then(|s| s.parse::<usize>().ok()) else {
                return std::process::ExitCode::FAILURE;
            };
            return if (flags.is_empty() || dev)
                && limit > 0
                && neuronedge_os_lane_wasm::launcher::serve(limit, dev).is_ok()
            {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            };
        }
    }
    let allow_dev = match args.as_slice() {
        [mode] if mode == "--worker" => false,
        [mode, dev] if mode == "--worker" && dev == "--allow-dev-confinement" => true,
        _ => return std::process::ExitCode::FAILURE,
    };
    let event = execute(allow_dev).unwrap_or_else(WorkerToBroker::Failed);
    let ok = write_frame(io::stdout().lock(), &event).is_ok();
    if ok {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
