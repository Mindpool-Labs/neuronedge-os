# Phase 2 Entry Gate: `#[no_std]` Crypto Feasibility Spike & PVH Calibrated Budgets

**Milestone:** NeuronEdge OS v0.3 (Path 1 — Zero-Linux x86-64 PVH MicroVM Appliance, Non-Confidential KVM / QEMU)  
**Status:** Completed and verified against live `qemu-system-x86_64` 11.2.0 (`microvm`) and `x86_64-unknown-none` release builds.

---

## 1. Selected `#[no_std]` Cryptographic & TLS 1.3 Stack (`neuronedge-os-crypto-nostd`)

Path 2 hosted builds use `neuronedge-os-crypto-fips` (`mindpool-fips` / `aws-lc-rs`, which depends on `std` and C/Go FFI). For bare-metal `#![no_std]` microVMs (Path 1), `neuronedge-os-crypto-nostd` implements `neuronedge-os-crypto-traits` and a custom TLS 1.3-only `rustls::crypto::CryptoProvider` in pure Rust (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero `std` in normal dependencies):

| Primitive / Layer | Crate & Version | Configuration & Security Posture |
|---|---|---|
| TLS 1.3 Engine | `rustls 0.23.49`, `rustls-webpki 0.103.17`, `rustls-pki-types 1.16.0` | `default-features = false`, `custom-provider`, `hashbrown`; **TLS 1.3 only** (`TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`), zero TLS 1.2 suites, session tickets/resumption disabled |
| Key Exchange | `x25519-dalek 2.0.1`, `p256 0.13.2` | Rejects non-contributory/low-order X25519 shared secrets and non-uncompressed/off-curve P-256 SEC1 points; bounded rejection sampling |
| Signatures | `ed25519-dalek 2.2.0`, `p256 0.13.2` | Strict RFC 8032 canonical verification (`verify_strict`), small-order key rejection |
| Symmetric / Hash | `aes-gcm 0.10.3`, `aes 0.8.4` (`zeroize`), `sha2 0.10.9` (`force-soft` on `x86_64-unknown-none`), `hmac 0.12.1`, `hkdf 0.12.4` | Software backends pinned on `x86_64-unknown-none` (`--cfg aes_force_soft`, `--cfg polyval_force_soft`, `--cfg curve25519_dalek_backend="serial"`) so bare-metal codegen emits zero SIMD instructions outside the audited HAL scrub path |
| Ephemeral X.509 v3 | `x509-cert 0.2.5` | Canonical DER leaf certs with critical `BasicConstraints(ca=false)`, critical `KeyUsage(digitalSignature)`, `ExtendedKeyUsage(serverAuth)`, validated SAN DNS, 24h validity (7-day ceiling), automatic Vault-backed rotation keeping leaf SPKI stable |

### Posture & FIPS Graph Isolation
- **Honest Claim:** `neuronedge-os-crypto-nostd` is a **pure-Rust `#[no_std]` non-FIPS cryptographic provider (not CMVP-validated)** intended strictly for Path 1 bare-metal targets.
- **Zero Contamination of Path 2 `--features fips`:** `neuronedge-os-crypto-nostd`, `neuronedge-os-hal`, and `neuronedge-os-pvh-core` are never depended upon by `neuronedge-os-crypto-fips`, `neuronedge-os-egress`, `neuronedge-osd`, `neuronedge-os-cli`, or `neuronedge-os-conformance` normal dependencies. CI verifies zero occurrences of `ring`, `ed25519-dalek`, `curve25519-dalek`, `x25519-dalek`, `tls12`, `test-loopback`, `neuronedge-os-crypto-nostd`, or `neuronedge-os-pvh-core` in Path 2 `--features fips` normal dependency graphs.

---

## 2. Trusted Entropy, Clock & Vault Isolation Sources

- **Entropy (`neuronedge-os-hal::entropy` + `arch_x86_64::x86_hw`):**
  - Combines CPU `RDSEED`/`RDRAND` and `virtio-rng` (v1/v2) when both are present, applying independent 1,024-byte repetition/proportion/progression health screens to each source **before** mixing (internal runtime health checks; not CMVP/NIST SP 800-90B certified).
  - `SnapshotEntropyGate` is heap-allocated before seeding and re-locked/zeroized on restore-generation changes.
  - All three long-lived Ed25519 signing seeds (`NodeReceipt`, `LocalCheckpoint`, `TlsLeaf`) are generated and signed strictly inside Vault `CR3` on the private 16 KiB Vault stack with fresh Vault-local hardware entropy mixed directly inside `with_vault_context`, stored exclusively in `__vault_page` (unmapped in `NetworkParser` `CR3`), and scrubbed on exit/fault/panic. `SnapshotEntropyGate` is reseeded immediately after provisioning before entering `serve`.
  - Boot fails closed (`entropy_unavailable`) if no verified entropy source is present.
- **Monotonic & Wall Clock (`neuronedge-os-hal::clock` + `arch_x86_64::x86_hw`):**
  - Requires invariant TSC (`CPUID 0x8000_0007 EDX[8]`), calibrated via architectural crystal ratio (`0x15`/`0x16`), hypervisor leaf (`0x4000_0010`), or 5-sample median PIT calibration with jitter spread rejection and `[100 MHz, 10 GHz]` bounds.
  - Strictly monotonic with latched regression rejection and restore-generation epoch rebinding (`ClockStaleAfterRestore`). Boot fails closed (`clock_unavailable`) without a verified clock or valid epoch.
- **Durable Anti-Rollback Ledger Status (Path 1):**
  - Path 1 local checkpoints do not provide external anti-rollback protection; therefore **all side-effecting actions remain unconditionally denied fail-closed (`denied_no_durable_ledger`)** on Path 1 until an authoritative durable anti-rollback ledger lands.

---

## 3. Prototype-Measured Component Size & Boot Budgets (`x86_64-unknown-none`, Release)

Measured on the linked `crates/neuronedge-os-pvh` release ELF (`opt-level = 2`, thin LTO, static relocation model, 4 KiB-aligned `W^X` `PT_LOAD` segments):

| Component / ELF Section | Measured Size (Bytes) | Calibrated Phase 2 Budget | Headroom |
|---|---:|---:|---:|
| `.note.Xen` (`XEN_ELFNOTE_PHYS32_ENTRY`) | 20 B | <= 64 B | 69% |
| `.text` (`PF_R \| PF_X`, all Tier-1 + crypto + `smoltcp` + `rustls` + HAL + PVH) | 1,232,270 B (1.18 MiB) | <= 3.00 MiB | 61% |
| `.rodata` (`PF_R`) | 243,968 B (238 KiB) | <= 768 KiB | 69% |
| `.data` (`PF_R \| PF_W`) | 4,656 B (4.5 KiB) | <= 128 KiB | 96% |
| **Total `PT_LOAD` File Image** | **1,480,958 B (1.41 MiB)** | **<= 4.00 MiB** | **64.7%** |
| `.bss` (static page tables, guards, 16 KiB Vault stack, kernel stack, heap) | 12,767,232 B (12.18 MiB) | <= 24.00 MiB | 49% |
| `libneuronedge_os_hal.rlib` (release archive) | 688 KiB | <= 2.00 MiB | 66% |
| `libneuronedge_os_crypto_nostd.rlib` (release archive) | 2.20 MiB | <= 4.00 MiB | 45% |

### Measured Live Boot & Snapshot-Restore Latency (`qemu-system-x86_64` 11.2.0 `microvm`, TCG)
- **Cold boot to `NEURONEDGE_OS_PVH_READY` (emulated TCG):** `208–211 ms` (calibrated TCG ceiling: `<= 2,500 ms`; KVM target: `<= 150 ms`).
- **Pre-provisioning live snapshot restore to `NEURONEDGE_OS_PVH_READY` (TCG):** `165–167 ms` across two independent restores of the identical 10.25 MiB unprovisioned VM snapshot, yielding distinct boot nonces, node Ed25519 keys, checkpoint keys, and TLS SPKI pins.
