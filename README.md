# NeuronEdge OS

NeuronEdge OS is a memory-safe, capability-native AI operating substrate written in Rust.

Its Tier-1 core crates (`neuronedge-os-types`, `neuronedge-os-crypto-traits`, `neuronedge-os-policy`,
`neuronedge-os-receipts`, and `neuronedge-os-oips`) are pure `#![no_std]` + `alloc` with
`#![forbid(unsafe_code)]`, verified against `x86_64-unknown-none` in CI from Commit 1.

## Architecture Overview

- **Tier-1 Core (`#![no_std]`, `#![forbid(unsafe_code)]`):**
  - `neuronedge-os-types`: Canonical identifiers, RFC 8785 JCS canonicalization, `DataClass`, `SecretRef`, timestamps, and checked integer budget primitives.
  - `neuronedge-os-crypto-traits`: Zero-dependency cryptographic traits (`Hasher`, `HmacSha256`, `Ed25519Signer`, `Ed25519Verifier`, `AeadCipher`, `Csprng`, `HardwareKeyVerifier`, `SecretBytes`).
  - `neuronedge-os-policy`: OAGS v1 approval-binding digests, immutable action records, two-phase atomic budget reservation/settlement, fail-closed grant evaluation, and hardware-key assertion verification.
  - `neuronedge-os-receipts`: Hash-chained Ed25519 receipts, independent external checkpoint pre-dispatch confirmation, offline chain verification, and OAGS v1 evidence bundle manifests.
  - `neuronedge-os-oips`: OIPS v1 content-free structural placement, data-class custody gates, and attestation-key-bound remote routing checks.
- **Cryptography Posture:** Hosted FIPS builds use `mindpool-fips` (`aws-lc-rs`) and are labeled strictly **FIPS-capable via `mindpool-fips` (not CMVP-validated)** unless backed by an exact CMVP certificate and validated operating environment.

## Verification

```bash
cargo check --target x86_64-unknown-none \
  -p neuronedge-os-types \
  -p neuronedge-os-crypto-traits \
  -p neuronedge-os-policy \
  -p neuronedge-os-receipts \
  -p neuronedge-os-oips
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/check-public-boundary.sh
```

## License

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
