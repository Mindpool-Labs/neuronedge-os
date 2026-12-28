"""Build the daemon and egress broker in one test crate for cfg(test) loopback."""
import json
import os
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
needed = set("""
    async_trait hex neuronedge_os_crypto_fips neuronedge_os_crypto_traits neuronedge_os_egress
    neuronedge_os_policy neuronedge_os_receipts neuronedge_os_sandbox neuronedge_os_types rcgen
    rustix rustls serde serde_json subtle task_runtime_adapters task_runtime_core
    task_runtime_runtime task_runtime_store tempfile thiserror tokio tokio_rustls
    tracing tracing_subscriber zeroize base64 scoped_tls_hkt neuronedge_os_lane_wasm neuronedge_os_oips neuronedge_os_infer socket2
""".split())
paths = set()
for line in build.stdout.splitlines():
    item = json.loads(line)
    if item["reason"] == "build-script-executed":
        paths.update(item["linked_paths"])
    if item["reason"] != "compiler-artifact":
        continue
    name = item["target"]["name"]
    if name not in needed:
        continue
    for file in item["filenames"]:
        if file.endswith((".rlib", ".dylib", ".so")):
            alias = "egress_support" if name == "neuronedge_os_egress" else name
            args.extend(["--extern", f"{alias}={file}"])
            paths.add(f"dependency={Path(file).parent}")
            needed.remove(name)
            break
if needed:
    raise SystemExit(f"Missing Cargo dependencies {sorted(needed)}")
for path in sorted(paths):
    args.extend(["-L", path])
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "permit_tls"
    env = dict(os.environ, CARGO_MANIFEST_DIR=str(src.parent))
    for name, source, flags in [
        ("neuronedge_os_egress", src / "loopback_egress.rs", ["--cfg", "test"]),
        ("neuronedge_os_lane_posix", src.parents[1] / "neuronedge-os-lane-posix/src/lib.rs",
         ["--cfg", 'feature="test-driver"']),
    ]:
        lib = Path(tmp) / f"lib{name}.rlib"
        subprocess.run(args + ["--crate-name", name, "--crate-type", "rlib", source,
                               "-o", lib] + flags, check=True, env=env)
        args.extend(["--extern", f"{name}={lib}"])
    subprocess.run(args + ["--test", src / "permit_tls.rs", "-o", exe], check=True, env=env)
    subprocess.run([exe, "--exact", "gate3::live_signed_pack_and_held_mutation", "--nocapture"], check=True)
    subprocess.run([exe, "--exact", "pinned_permit_tls", "--nocapture"], check=True)
