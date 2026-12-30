"""Build the daemon and egress broker in one test crate for cfg(test) loopback."""
import json
import os
import sys
from pathlib import Path
import subprocess
import tempfile

root = Path(os.environ.get("NEURONEDGE_OS_TEST_ROOT", Path(__file__).resolve().parents[3]))
src = root / "crates/neuronedge-osd/src"
config = ["--config", os.environ["CARGO_TEST_CONFIG"]] if "CARGO_TEST_CONFIG" in os.environ else []
if "NEURONEDGE_OS_TEST_CLI" not in os.environ:
    subprocess.run(["cargo", "build", *config, "--locked", "-p", "neuronedge-os-cli"], cwd=root, check=True)
    os.environ["NEURONEDGE_OS_TEST_CLI"] = str(Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / "debug/neuronedge-os-cli")
# Cargo selects the exact locked dependencies, including the crypto provider.
build = subprocess.run(
    ["cargo", "test", *config, "--locked", "--no-run", "--manifest-path", root / "Cargo.toml", "-p", "neuronedge-osd",
     "-p", "neuronedge-os-egress", "--message-format=json-render-diagnostics"],
    cwd=root, check=True, stdout=subprocess.PIPE, text=True,
)
args = ["rustc", "--edition=2021", "-Dwarnings"]
if sys.argv[1:] in (["--sinkhole"], ["--revocation"]):
    subprocess.run(["cargo", "build", *config, "--locked", "-p", "neuronedge-os-honeypot", "-p", "neuronedge-osd"], cwd=root, check=True)
    args.extend(["--cfg", "sinkhole_scenarios"])
    os.environ["TEST_PACK_DIR"] = str(Path(os.environ["NEURONEDGE_OS_TEST_CLI"]).resolve().parent)
needed = set("""
    curve25519_dalek async_trait hex neuronedge_os_crypto_fips neuronedge_os_crypto_traits neuronedge_os_egress
    neuronedge_os_policy neuronedge_os_receipts neuronedge_os_sandbox neuronedge_os_sensor_ingest neuronedge_os_types rcgen
    nix rustix rustls serde serde_json toml subtle task_runtime_adapters task_runtime_core
    task_runtime_runtime task_runtime_store tempfile thiserror tokio tokio_rustls
    tracing tracing_subscriber zeroize base64 scoped_tls_hkt memchr parking_lot rusqlite neuronedge_os_oips neuronedge_os_infer socket2
""".split())
paths = set()
build_env = {}
for line in build.stdout.splitlines():
    item = json.loads(line)
    if item["reason"] == "build-script-executed":
        paths.update(item["linked_paths"])
        build_env.update(item["env"])
    if item["reason"] != "compiler-artifact":
        continue
    for file in item["filenames"]:
        if file.endswith((".rlib", ".dylib", ".so")):
            paths.add(f"dependency={Path(file).parent}")
    name = item["target"]["name"]
    if name not in needed:
        continue
    for file in item["filenames"]:
        if file.endswith((".rlib", ".dylib", ".so")):
            alias = "egress_support" if name == "neuronedge_os_egress" else name
            args.extend(["--extern", f"{alias}={file}"])
            needed.remove(name)
            break
if needed:
    raise SystemExit(f"Missing Cargo dependencies {sorted(needed)}")
for path in sorted(paths):
    args.extend(["-L", path])
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "permit_tls"
    env = dict(os.environ, CARGO_MANIFEST_DIR=str(src.parent), LANE_TARGET=build_env["LANE_TARGET"])
    for name, source, flags in [
        ("neuronedge_os_egress", src / "loopback_egress.rs", ["--cfg", "test"]),
        ("neuronedge_os_lane_wasm", src.parents[1] / "neuronedge-os-lane-wasm/src/lib.rs",
         ["--cfg", "test"]),
        ("neuronedge_os_lane_posix", src.parents[1] / "neuronedge-os-lane-posix/src/lib.rs",
         ["--cfg", 'feature="test-driver"']),
    ]:
        lib = Path(tmp) / f"lib{name}.rlib"
        subprocess.run(args + ["--crate-name", name, "--crate-type", "rlib", source,
                               "-o", lib] + flags, check=True, env=env)
        args.extend(["--extern", f"{name}={lib}"])
    subprocess.run(args + ["--test", src / "permit_tls.rs", "-o", exe], check=True, env=env)
    if sys.argv[1:] == ["--revocation"]:
        subprocess.run([exe, "defense_control_plane::relay::", "--nocapture", "--test-threads=1"], check=True)
        sys.exit(0)
    if sys.argv[1:] == ["--sinkhole"]:
        subprocess.run([exe, "defense_control_plane::sinkhole::", "--nocapture", "--test-threads=1"], check=True)
        sys.exit(0)
    if sys.argv[1:] == ["--friction"]:
        subprocess.run([exe, "defense_control_plane::taint::friction::", "--nocapture", "--test-threads=1"], check=True)
        sys.exit(0)
    if sys.argv[1:] == ["--defense-taint"]:
        for flags in [["--bin", "neuronedge-os-wasm-worker"], ["--features", "precompile", "--bin", "neuronedge-os-wasm-precompile"]]:
            subprocess.run(["cargo", "build", *config, "--locked", "-p", "neuronedge-os-wasm-worker", *flags], cwd=root, check=True)
        subprocess.run([exe, "defense_control_plane::taint::", "--nocapture", "--test-threads=1"], check=True)
        sys.exit(0)
    if sys.argv[1:] == ["--defense-control-plane"]:
        subprocess.run([exe, "defense_control_plane::", "--skip", "defense_control_plane::taint::", "--nocapture", "--test-threads=1"], check=True)
        sys.exit(0)
    subprocess.run([exe, "--exact", "gate3::live_signed_pack_and_held_mutation", "--nocapture"], check=True)
    subprocess.run([exe, "--exact", "pinned_permit_tls", "--nocapture"], check=True)
