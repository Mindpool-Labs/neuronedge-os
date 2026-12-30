#!/usr/bin/env bash
set -euo pipefail

# Verify Tier-1 crates enforce #![no_std] and all safe crates enforce #![forbid(unsafe_code)]
# with zero unsafe blocks or local filesystem path leaks.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Keep the standalone loopback harness out of the production module graph.
python3 - <<'PYTHON'
import pathlib, re, tomllib
daemon = pathlib.Path("crates/neuronedge-osd")
lib = (daemon / "src/lib.rs").read_text()
for name in ("loopback_egress", "permit_tls", "lane_workflow", "browser_workflow"):
    if name in lib or not (daemon / f"src/{name}.rs").read_text().startswith("#![cfg(test)]"):
        raise SystemExit(f"Test harness exposed in production: {name}")
for path in [pathlib.Path("Cargo.toml"), *pathlib.Path("crates").glob("*/Cargo.toml")]:
    package = tomllib.loads(path.read_text())
    for section in [package, package.get("workspace", {}), *package.get("target", {}).values()]:
        for key in ("dependencies", "build-dependencies"):
            if "test-sinkhole-harness" in str(section.get(key, {})):
                raise SystemExit(f"Test-only sinkhole feature in {path} {key}")
manifest = tomllib.loads((daemon / "Cargo.toml").read_text())
for section in [manifest, *manifest.get("target", {}).values()]:
    if re.search(r"test-loopback|test-driver", str(section.get("dependencies", {}))):
        raise SystemExit("Test-only feature in daemon dependencies")
PYTHON

TIER1_CRATES=(
  "crates/neuronedge-os-types"
  "crates/neuronedge-os-crypto-traits"
  "crates/neuronedge-os-policy"
  "crates/neuronedge-os-receipts"
  "crates/neuronedge-os-oips"
  "crates/neuronedge-os-infer"
  "crates/neuronedge-os-crypto-nostd"
  "crates/neuronedge-os-pvh-core"
)

ISOLATED_UNSAFE_CRATES=(
  "crates/neuronedge-os-infer-simd"
  "crates/neuronedge-os-hal"
)

ISOLATED_UNSAFE_BINS=(
  "crates/neuronedge-os-pvh/src/main.rs"
)

ISOLATED_UNSAFE_HOSTED_BINS=("crates/neuronedge-os-wasm-worker/src/main.rs")

SAFE_HOSTED_CRATES=(
  "crates/neuronedge-os-honeypot"
  "crates/neuronedge-os-sensor-ingest"
  "crates/neuronedge-os-actuation-ros"
  "crates/neuronedge-os-lane-wasm"
  "crates/neuronedge-os-lane-posix"
  "crates/neuronedge-os-crypto-fips"
  "crates/neuronedge-os-egress"
  "crates/neuronedge-os-sandbox"
  "crates/neuronedge-osd"
  "crates/neuronedge-os-cli"
  "crates/neuronedge-os-conformance"
)

for crate in "${TIER1_CRATES[@]}"; do
  if [ ! -d "$crate/src" ]; then
    echo "ERROR: Missing Tier-1 crate source directory: $crate/src" >&2
    exit 1
  fi
  if ! grep -q '#!\[no_std\]' "$crate/src/lib.rs"; then
    echo "ERROR: $crate/src/lib.rs must declare #![no_std]" >&2
    exit 1
  fi
  if ! grep -q '#!\[forbid(unsafe_code)\]' "$crate/src/lib.rs"; then
    echo "ERROR: $crate/src/lib.rs must declare #![forbid(unsafe_code)]" >&2
    exit 1
  fi
  if grep -rn 'unsafe\s*{' "$crate/src"; then
    echo "ERROR: unsafe block found in Tier-1 crate $crate" >&2
    exit 1
  fi
done

for crate in "${ISOLATED_UNSAFE_CRATES[@]}"; do
  if [ ! -d "$crate/src" ]; then
    echo "ERROR: Missing isolated-unsafe crate source directory: $crate/src" >&2
    exit 1
  fi
  if ! grep -q '#!\[no_std\]' "$crate/src/lib.rs"; then
    echo "ERROR: $crate/src/lib.rs must declare #![no_std]" >&2
    exit 1
  fi
  if ! grep -q '#!\[deny(unsafe_code)\]' "$crate/src/lib.rs"; then
    echo "ERROR: $crate/src/lib.rs must declare #![deny(unsafe_code)]" >&2
    exit 1
  fi
done

for bin in "${ISOLATED_UNSAFE_BINS[@]}"; do
  if [ ! -f "$bin" ]; then
    echo "ERROR: Missing isolated-unsafe binary entry: $bin" >&2
    exit 1
  fi
  if ! grep -q '#!\[no_std\]' "$bin"; then
    echo "ERROR: $bin must declare #![no_std]" >&2
    exit 1
  fi
  if ! grep -q '#!\[deny(unsafe_code)\]' "$bin"; then
    echo "ERROR: $bin must declare #![deny(unsafe_code)]" >&2
    exit 1
  fi
done

for bin in "${ISOLATED_UNSAFE_HOSTED_BINS[@]}"; do
  if ! grep -Fxq '#![deny(unsafe_code)]' "$bin"; then
    echo "ERROR: $bin must declare #![deny(unsafe_code)]" >&2
    exit 1
  fi
done

for crate in "${SAFE_HOSTED_CRATES[@]}"; do
  if [ ! -d "$crate/src" ]; then
    echo "ERROR: Missing hosted crate source directory: $crate/src" >&2
    exit 1
  fi
  entries=("$crate/src/lib.rs")
  if [[ "$crate" == "crates/neuronedge-os-honeypot" ]]; then
    entries=("$crate/src/main.rs")
  elif [[ -f "$crate/src/main.rs" || "$crate" == "crates/neuronedge-os-sensor-ingest" ]]; then
    entries+=("$crate/src/main.rs")
  fi
  for entry in "${entries[@]}"; do
    if ! grep -Fxq '#![forbid(unsafe_code)]' "$entry"; then
      echo "ERROR: $entry must declare #![forbid(unsafe_code)]" >&2
      exit 1
    fi
  done
  if grep -rn 'unsafe\s*{' "$crate/src"; then
    echo "ERROR: unsafe block found in safe crate $crate" >&2
    exit 1
  fi
done

# Reject accidental local machine path leaks in source or docs.
if grep -rnE --exclude-dir=.git --exclude=.git --exclude-dir=target --exclude="check-public-boundary.sh" '(/Users/|/home/[a-zA-Z0-9._-]+/|C:\\Users\\)' .; then
  echo "ERROR: Local workstation path leak detected in repository tree" >&2
  exit 1
fi

echo "Public boundary and safety checks passed."
