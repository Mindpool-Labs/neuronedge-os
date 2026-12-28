//! PVH boot CPU and bounded control loop for the 64 MiB appliance profile.
#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![deny(missing_docs)]
extern crate alloc;
mod hardware;
use alloc::sync::Arc;
use core::{fmt::Write, net::Ipv4Addr};
use hardware::HardwareVaultBackend;
use linked_list_allocator::LockedHeap;
use neuronedge_os_crypto_nostd::NoStdEd25519Signer;
use neuronedge_os_crypto_traits::Ed25519Signer;
use neuronedge_os_hal::{
    arch_x86_64::{idt::SIMD, serial::SerialWriter, x86_hw::*},
    clock::VerifiedClock,
    entropy::{RawEntropySource, SnapshotEntropyGate},
    pvh_info::Mode,
    virtio::{VirtioNetDevice, VirtioRngDevice},
};
use neuronedge_os_pvh_core::{grant_message, net::request_message, Pins, VaultKeyBackend};
use neuronedge_os_pvh_core::{net::PvhNetServer, PvhAppliance};
use serde_json::{json, Value};

#[global_allocator]
static HEAP: LockedHeap = LockedHeap::empty();
fn fail(reason: &str, code: u8) -> ! {
    HardwareVaultBackend.wipe_all();
    let _ = writeln!(
        SerialWriter,
        "NEURONEDGE_OS_PVH_FAIL {{\"reason\":\"{reason}\"}}"
    );
    exit_vm(code)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    fail("panic", 4)
}

// Non-serving boots use independent, ephemeral test authorities. No test
// authority or private client material is installed on the serving path.
fn selftest(
    app: &mut PvhAppliance,
    epoch: u64,
    client: &NoStdEd25519Signer,
    issuer: &NoStdEd25519Signer,
    nonce: [u8; 16],
) -> Option<()> {
    let mut send = |seq, op: &str, mut body: Value| {
        let sig = client
            .sign(&request_message(&nonce, seq, op, &body).ok()?)
            .ok()?;
        body["op"] = op.into();
        body["client_seq"] = seq.into();
        body["client_sig_hex"] = hex::encode(sig).into();
        app.request(&serde_json::to_vec(&body).ok()?).ok()
    };
    let tenant = "org_11111111111111111111111111111111";
    let mut grant = json!({"grant_id":"grt_22222222222222222222222222222222","tenant_id":tenant,
        "subject":"reader","allowed_resources":["/sample"],"max_cost_micro_units":10,
        "expires_at_unix":epoch.checked_add(300)?,"allowed_action_kind":"read"});
    grant["issuer_sig_hex"] =
        hex::encode(issuer.sign(&grant_message(grant.clone()).ok()?).ok()?).into();
    let mut body = json!({"signed_grant":grant,"action_request":{"tenant_id":tenant,"subject":"reader",
        "action_id":"act_33333333333333333333333333333333","action_kind":"read","resource":"/sample",
        "data_class":"local_only","requested_cost_micro_units":1}});
    let read = send(1, "evaluate_grant", body.clone())?;
    body["action_request"]["action_kind"] = "write".into();
    body["action_request"]["action_id"] = "act_44444444444444444444444444444444".into();
    let write = send(2, "evaluate_grant", body)?;
    let infer = send(
        3,
        "infer_local",
        json!({"data_class":"local_only","prompt_tokens":4}),
    )?;
    if read["decision"] != "allow"
        || write["decision"] != "deny"
        || write["reason"] != "denied_no_durable_ledger"
        || infer["infer_ok"] != true
    {
        return None;
    }
    writeln!(
        SerialWriter,
        "NEURONEDGE_OS_PVH_SELFTEST {}",
        json!({"read":read,"write":write,"infer":infer})
    )
    .ok()
}
/// Called by the HAL shim after it loads the protected IDT and kernel stack.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn neuronedge_os_pvh_entry(start_info_phys: u64) -> ! {
    let mut serial = SerialWriter::init();
    // SAFETY: single CPU, interrupts disabled, no previous allocation.
    unsafe { hardware::init_heap() }
    let args = hardware::arguments(start_info_phys).unwrap_or_else(|err| match err {
        neuronedge_os_hal::HalError::ClockUnavailable => fail("clock_unavailable", 3),
        _ => fail("boot_info", 4),
    });
    if !hardware::isolation() {
        fail("isolation", 4)
    }
    let mut gate = Arc::new(SnapshotEntropyGate::default());
    let mut app = PvhAppliance::default();
    let (generation, epoch) = if args.mode == Mode::Preprovision {
        if !app.unprovisioned() || gate.binding().is_some() || !hardware::empty() {
            fail("snapshot", 4)
        }
        let _=writeln!(serial,"NEURONEDGE_OS_PVH_UNPROVISIONED {{\"provisioned\":false,\"keys_present\":false,\"generation\":0}}");
        let mut buf = [0; 80];
        let mut n = 0;
        loop {
            if let Some(b) = serial.read_byte() {
                if b == b'\n' {
                    break;
                }
                if n == buf.len() {
                    fail("command", 4)
                }
                buf[n] = b;
                n += 1;
            }
        }
        let (g, e) = core::str::from_utf8(&buf[..n])
            .ok()
            .and_then(|s| neuronedge_os_hal::pvh_info::provision_command(s).ok())
            .unwrap_or_else(|| fail("command", 4));
        app.on_restore_generation(g);
        (g, Some(e))
    } else {
        (0, args.epoch)
    };
    let devices = hardware::devices(&args).unwrap_or_else(|_| fail("device", 4));
    let serve = match args.mode {
        Mode::Preprovision => match (args.client_pk, args.issuer_pk, devices.net.is_some()) {
            (Some(_), Some(_), true) => true,
            (None, None, false) => false,
            _ => fail("pins", 4),
        },
        Mode::Serve => true,
        _ => false,
    };
    let mut source: alloc::boxed::Box<dyn RawEntropySource> = match devices.rng {
        Some(bus) => {
            let rng = VirtioRngDevice::new(bus, hardware::RNG)
                .unwrap_or_else(|_| fail("entropy_unavailable", 2));
            if X86HardwareEntropy.fill_raw(&mut []).is_ok() {
                alloc::boxed::Box::new(X86HardwareEntropy.combined(rng))
            } else {
                // Device entropy can seed the gate but cannot satisfy the vault.
                alloc::boxed::Box::new(rng)
            }
        }
        None => alloc::boxed::Box::new(X86HardwareEntropy),
    };
    if args.mode == Mode::FailNoEntropy
        || Arc::get_mut(&mut gate)
            .unwrap_or_else(|| fail("entropy_unavailable", 2))
            .seed_post_restore(source.as_mut(), generation)
            .is_err()
    {
        fail("entropy_unavailable", 2)
    }
    let Some(epoch) = epoch.filter(|e| *e >= 1_700_000_000 && args.mode != Mode::FailNoClock)
    else {
        fail("clock_unavailable", 3)
    };
    let clock = Arc::new(
        hardware::clock()
            .and_then(|s| VerifiedClock::initialize(s, None))
            .and_then(|mut c| {
                c.invalidate_on_restore(generation);
                c.rebind_unix_epoch(generation, epoch)?;
                Ok(c)
            })
            .unwrap_or_else(|_| fail("clock_unavailable", 3)),
    );

    let guard = SIMD
        .begin_simd_section()
        .unwrap_or_else(|_| fail("isolation", 4));
    #[cfg(feature = "fault-injection")]
    if args.mode == Mode::Selftest {
        hardware::check_vault_entropy().unwrap_or_else(|_| fail("vault_entropy", 4));
        let _ = writeln!(serial, "NEURONEDGE_OS_VAULT_ENTROPY_PASS");
    }
    let test_keys = (!serve).then(|| {
        let generate = || {
            NoStdEd25519Signer::generate("", gate.as_ref()).unwrap_or_else(|_| fail("test_keys", 4))
        };
        (generate(), generate())
    });
    let pins = match &test_keys {
        Some((client, issuer)) => Pins {
            client: client.public_key(),
            issuer: issuer.public_key(),
        },
        None => Pins {
            client: args.client_pk.unwrap_or_else(|| fail("pins", 4)),
            issuer: args.issuer_pk.unwrap_or_else(|| fail("pins", 4)),
        },
    };
    let result = app.provision(
        &gate,
        &clock,
        generation,
        "neuronedge-os-pvh.local",
        pins,
        Arc::new(HardwareVaultBackend),
    );
    if result.is_ok() && app.reseed_after_provision(source.as_mut()).is_err() {
        fail("entropy_unavailable", 2)
    }
    drop(guard);
    let ready = result
        .and_then(|_| app.hardware_verified())
        .unwrap_or_else(|_| fail("provision", 4));
    #[cfg(feature = "fault-injection")]
    if args.mode == Mode::Selftest {
        hardware::test_terminal_wipe(epoch % 2 == 0);
        fail("injection", 4)
    }
    if serve {
        let mut device = devices
            .net
            .and_then(|bus| VirtioNetDevice::new(bus, hardware::NET).ok())
            .unwrap_or_else(|| fail("net_device", 4));
        let mut server = PvhNetServer::new(
            &mut app,
            &mut device,
            args.ip.unwrap_or(Ipv4Addr::new(10, 0, 2, 15)),
            args.gw.unwrap_or(Ipv4Addr::new(10, 0, 2, 2)),
            args.port.unwrap_or(8443),
        )
        .unwrap_or_else(|_| fail("net_init", 4));
        let _ = writeln!(serial, "NEURONEDGE_OS_PVH_READY {ready}");
        loop {
            let ns = clock
                .now_nanos()
                .unwrap_or_else(|_| fail("clock_unavailable", 3));
            if args
                .idle_timeout_secs
                .is_some_and(|n| server.idle_ns(ns) >= n * 1_000_000_000)
            {
                fail("timeout", 4)
            }
            if server.poll(ns).unwrap_or_else(|_| fail("network", 4)) {
                break;
            }
        }
    } else {
        let _ = writeln!(serial, "NEURONEDGE_OS_PVH_READY {ready}");
        let (client, issuer) = test_keys.unwrap_or_else(|| fail("test_keys", 4));
        let mut nonce = [0; 16];
        if hex::decode_to_slice(ready["boot_nonce_hex"].as_str().unwrap_or(""), &mut nonce).is_err()
            || selftest(&mut app, epoch, &client, &issuer, nonce).is_none()
        {
            fail("selftest", 4)
        }
    }
    drop(app);
    if !hardware::empty() {
        fail("wipe", 4)
    }
    let _ = writeln!(serial, "NEURONEDGE_OS_PVH_PASS");
    exit_vm(0)
}
