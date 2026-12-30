//! Signed customer containment and isolated local approval advice.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::unwrap_used)]
use neuronedge_os_crypto_fips::FipsEd25519Verifier;
use neuronedge_os_crypto_traits::Ed25519Verifier;
use neuronedge_os_types::RevocationDirectiveV1;
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

// The standalone build has the real motion simulator, an instrumented worker
// registry, and no live credentials. Only accept named tests that actually ran.
fn gate(name: &str) {
    static RUN: OnceLock<(bool, String)> = OnceLock::new();
    let (success, output) = RUN.get_or_init(|| {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../neuronedge-osd/src/test_permit_tls.py");
        let r = Command::new("python3")
            .arg(script)
            .arg("--revocation")
            .output()
            .unwrap();
        let log = format!(
            "{}\n{}",
            String::from_utf8_lossy(&r.stdout),
            String::from_utf8_lossy(&r.stderr)
        );
        (r.status.success(), log)
    });
    assert!(
        *success && output.contains(&format!("test defense_control_plane::relay::{name} ... ok")),
        "{output}"
    );
}
macro_rules! gates{
 ($($name:ident),+)=>{$(#[test]fn $name(){gate(stringify!($name));})+}
}
gates!(
    reordered_collisions,
    admission_and_cutoff,
    recovery_and_drains,
    session_scope_and_failed_cleanup,
    sessionless_and_storage_failures,
    relay_pagination,
    isolation_and_agent_plane,
    local_advisory,
    advisory_lifecycle,
    key_roles,
    socket_disconnect,
    oversized_and_breaker,
    interrupted_checkpoint,
    storage_with_sinkhole,
    creation_windows,
    relay_wrap,
    scope_and_ownership,
    offline_retry,
    bounded_drain
);

fn cli() -> PathBuf {
    static CLI: OnceLock<PathBuf> = OnceLock::new();
    CLI.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert!(Command::new(env!("CARGO"))
            .current_dir(root)
            .args(["build", "--locked", "-p", "neuronedge-os-cli"])
            .status()
            .unwrap()
            .success());
        std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("neuronedge-os-cli")
    })
    .clone()
}

#[test]
fn key_custody_signing_and_strict_import() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let run = |args: &[&str]| {
        Command::new(cli())
            .current_dir(root)
            .arg("defense")
            .args(args)
            .output()
            .unwrap()
    };
    let init = [
        "revocation-key",
        "init",
        "--out",
        "key",
        "--key-id",
        "customer",
    ];
    let out = run(&init);
    assert!(out.status.success(), "{out:?}");
    let pk: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pk.as_object().unwrap().len(), 2);
    assert_eq!(pk["key_id"], "customer");
    assert!(out.stderr.is_empty());
    let seed = root.join("key");
    assert_eq!(seed.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(seed.metadata().unwrap().len(), 32);
    assert!(!run(&init).status.success());
    symlink("key", root.join("link")).unwrap();
    assert!(!run(&[
        "revocation-key",
        "init",
        "--out",
        "link",
        "--key-id",
        "customer",
        "--force"
    ])
    .status
    .success());
    use std::os::unix::fs::MetadataExt;
    let previous = fs::File::open(&seed).unwrap();
    let forced = run(&[&init[..], &["--force"]].concat());
    assert!(forced.status.success());
    assert_ne!(
        previous.metadata().unwrap().ino(),
        seed.metadata().unwrap().ino()
    );
    assert_eq!(previous.metadata().unwrap().len(), 32);
    assert_eq!(seed.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let replaced: serde_json::Value = serde_json::from_slice(&forced.stdout).unwrap();
    assert_ne!(pk["public_key_hex"], replaced["public_key_hex"]);
    let pk = replaced;
    let tenant = "org_00000000000000000000000000000001";
    let sign = [
        "sign-revocation",
        "--seed",
        "key",
        "--key-id",
        "customer",
        "--tenant-id",
        tenant,
        "--scope",
        "tenant-all",
        "--reason",
        "emergency_fleet_halt",
        "--out",
        "signed",
    ];
    for args in [
        &["--epoch", "1"][..],
        &["--prev-epoch", "1", "--epoch", "1"],
        &["--prev-epoch", "1", "--epoch", "1002"],
        &["--prev-epoch", "0", "--epoch", "9007199254740991"],
        &[
            "--prev-epoch",
            "9007199254740991",
            "--epoch",
            "9007199254740992",
        ],
    ] {
        assert!(!run(&[&sign[..], args].concat()).status.success());
        assert!(!root.join("signed").exists());
    }
    let out = run(&[&sign[..], &["--prev-epoch", "0", "--epoch", "1000"]].concat());
    assert!(out.status.success(), "{out:?}");
    let json = fs::read_to_string(root.join("signed")).unwrap();
    let d: RevocationDirectiveV1 = serde_json::from_str(&json).unwrap();
    FipsEd25519Verifier
        .verify(
            &hex::decode(pk["public_key_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            &d.signing_payload().unwrap(),
            &hex::decode(&d.signature_hex).unwrap().try_into().unwrap(),
        )
        .unwrap();
    symlink("signed", root.join("redirect")).unwrap();
    fs::write(root.join("large"), format!("{json:4097}")).unwrap();
    fs::write(
        root.join("duplicate"),
        json.replacen('{', "{\"schema_version\":1,", 1),
    )
    .unwrap();
    for file in ["redirect", "large", "duplicate"] {
        let r = run(&[
            "apply-revocation",
            "--tenant-id",
            tenant,
            "--file",
            file,
            "--json",
        ]);
        assert!(!r.status.success());
        let body: serde_json::Value = serde_json::from_slice(&r.stdout).unwrap();
        assert_eq!(body["error"]["code"], "invalid_revocation");
    }
}
