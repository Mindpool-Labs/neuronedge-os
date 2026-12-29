# NeuronEdge OS

NeuronEdge OS is a memory-safe, capability-native AI operating substrate written in Rust.

Its Tier-1 core crates (`neuronedge-os-types`, `neuronedge-os-crypto-traits`, `neuronedge-os-policy`,
`neuronedge-os-receipts`, and `neuronedge-os-oips`) are pure `#![no_std]` + `alloc` with
`#![forbid(unsafe_code)]`, verified against `x86_64-unknown-none` in CI from Commit 1.

## Architecture Overview

- **Tier-1 Core (`#![no_std]`, `#![forbid(unsafe_code)]`):**
  - `neuronedge-os-types`: Canonical identifiers, RFC 8785 JCS canonicalization, `DataClass`, `SecretRef`, defense & replay contracts, timestamps, and checked integer budget primitives.
  - `neuronedge-os-crypto-traits`: Zero-dependency cryptographic traits (`Hasher`, `HmacSha256`, `Ed25519Signer`, `Ed25519Verifier`, `AeadCipher`, `Csprng`, `HardwareKeyVerifier`, `SecretBytes`).
  - `neuronedge-os-policy`: OAGS v1 approval-binding digests, immutable action records, two-phase atomic budget reservation/settlement, fail-closed grant evaluation, hardware-key assertion verification, and deterministic offline counterfactual forensic replay (`replay_forensic_bundle`).
  - `neuronedge-os-receipts`: Hash-chained Ed25519 receipts (`ReceiptEntryV2`), independent external checkpoint pre-dispatch confirmation, offline chain verification, and OAGS v1 evidence bundle manifests.
  - `neuronedge-os-oips`: OIPS v1 content-free structural placement, data-class custody gates, and attestation-key-bound remote routing checks.
- **Hosted Developer & Edge Edition (Linux `x86_64`/`aarch64` & macOS ARM64):**
  - `neuronedge-osd` & `neuronedge-os-cli`: Customer-local daemon enforcing dual operator/agent socket isolation, Two-Lane AgentOS execution (Wasmtime Lane A + Firecracker / Apple Virtualization Lane B), host-vault placeholder credential swapping (`neuronedge-os-egress`), active rogue-agent defense (session-scoped placeholder tripwires, monotonic containment, out-of-process confined `neuronedge-os-honeypot`), offline counterfactual replay (`neuronedge-os-cli replay`), and opt-in outbound receipt-head anchoring (`neuronedge-os-cli receipt anchor`).
  - `neuronedge-os-pvh`: Zero-Linux PVH microVM appliance compiled for `x86_64-unknown-none`.
- **Cryptography Posture:** Hosted FIPS builds use `mindpool-fips` (`aws-lc-rs`) and are labeled strictly **FIPS-capable via `mindpool-fips` (not CMVP-validated)** unless backed by an exact CMVP certificate and validated operating environment.

## 60-Second Active Defense & Offline Replay Quickstart

Run the standalone offline walkthrough (boots a local daemon, issues a host-vault placeholder with zero guest secrets, trips a rogue-exfiltration canary with zero collateral kill on healthy sessions, exports a nonce-bound Ed25519 receipt bundle, and verifies all three `neuronedge-os-cli replay` verdicts completely offline):

```bash
cargo build --locked -p neuronedge-os-cli
cargo run --locked -p neuronedge-os-conformance --example active_defense_demo
```

Pass `--json` for structured machine output or `--out-dir /tmp/neuronedge-demo` to keep the exported Ed25519 receipt bundle, trust anchor, and candidate policies for manual inspection with `neuronedge-os-cli replay`.

## Verification

```bash
cargo check --target x86_64-unknown-none \
  -p neuronedge-os-types \
  -p neuronedge-os-crypto-traits \
  -p neuronedge-os-policy \
  -p neuronedge-os-receipts \
  -p neuronedge-os-oips
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
./scripts/check-public-boundary.sh
```

## License

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
