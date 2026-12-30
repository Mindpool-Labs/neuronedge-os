use super::*;
use std::fs;

struct Case {
    root: tempfile::TempDir,
}

impl Case {
    fn new(confirmed: usize) -> Test<Self> {
        let root = tempfile::tempdir()?;
        let fixture = Fixture::new()?;
        let payload = fixture.bundle(5, Some(&fixture.checkpoint(confirmed, None, None)?));
        fs::write(
            root.path().join("input"),
            serde_json::to_vec_pretty(&payload)?,
        )?;
        write_anchor(
            &root.path().join("anchor"),
            serde_json::to_vec(&TrustAnchorFile {
                min_confirmed_seq: Some(1),
                ..trust_anchor(&payload)
            })?,
        )?;
        Ok(Self { root })
    }

    fn call(&self, op: &str, extra: &[&str], expected: u8) -> Test<Value> {
        self.invoke(op, extra, expected, true, true)
    }

    fn reject(&self, op: &str, extra: &[&str], exit: u8, reason: &str) -> Test {
        let report = self.call(op, extra, exit)?;
        assert_eq!(report["reason"], reason);
        assert_eq!(
            report["code"],
            match exit {
                1 => "operation_failed",
                3 => "unconfirmed_suffix",
                _ => "evidence_rejected",
            }
        );
        Ok(())
    }

    fn invoke(
        &self,
        op: &str,
        extra: &[&str],
        expected: u8,
        opt_out: bool,
        json: bool,
    ) -> Test<Value> {
        let path = |name: &str| self.root.path().join(name).into_os_string();
        let mut args: Vec<OsString> = ["cli", "compliance", op].map(Into::into).to_vec();
        if json {
            args.push("--json".into());
        }
        if op == "export" {
            args.extend([
                "--bundle".into(),
                path("input"),
                "--out".into(),
                path("out"),
            ]);
        } else {
            args.extend(["--dir".into(), path("out")]);
        }
        if !extra.contains(&"--unpinned-consistency-check") {
            args.extend(["--trust-anchor".into(), path("anchor")]);
        }
        if opt_out && !extra.contains(&"--expected-nonce") {
            args.push("--allow-unverified-nonce".into());
        }
        args.extend(extra.iter().map(|s| match *s {
            "bom" | "release" => path(s),
            _ => OsString::from(s),
        }));
        let result = run(args);
        assert_eq!(
            result.exit_code, expected,
            "{} {}",
            result.stderr, result.stdout
        );
        if expected == EXIT_USAGE {
            assert!(
                result.stderr.contains("invalid value")
                    && result.stderr.contains("--retention-years"),
                "{}",
                result.stderr
            );
        }
        if !json {
            return Ok(Value::String(result.stdout));
        }
        Ok(if result.stdout.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&result.stdout)?
        })
    }
}

#[test]
fn without_sbom() -> Test {
    let c = Case::new(5)?;
    for op in ["export", "verify"] {
        assert_eq!(c.invoke(op, &[], 2, false, true)?["reason"], LEGACY);
        let summary = c.call(op, &[], 0)?;
        assert_eq!(summary["freshness_checked"], true);
        assert_eq!(summary["nonce_verified"], false);
        assert_eq!(summary["eu_cra_sbom_present"], false);
        assert_eq!(summary["verdict"], "verified");
    }
    c.reject("verify", &["--require-sbom"], 2, "SBOM required")?;
    Ok(())
}

const LEGACY: &str = "receipt verification failed: expected a signed export head; legacy bundles require --allow-unverified-nonce without --expected-nonce";
const BOM: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#;
const PROVENANCE: &[&str] = &["--sbom", "bom", "--release-manifest", "release"];

fn sha(bytes: &[u8]) -> String {
    use neuronedge_os_crypto_traits::Hasher;
    hex::encode(FipsHasher.sha256(bytes))
}

impl Case {
    fn out(&self) -> PathBuf {
        self.root.path().join("out")
    }
    fn release(&self, digest: &str) -> Test {
        let doc = json!({"version":"v1.0.0","commit_sha":"a".repeat(40),
            "target":{"cli":"aarch64-apple-darwin"},
            "artifacts":[{"name":"cli","size":10,"sha256":"b".repeat(64)}],
            "sbom":{"sha256":digest,"bom_format":"CycloneDX","spec_version":"1.5","name":"release.cdx.json"}});
        fs::write(self.root.path().join("release"), serde_json::to_vec(&doc)?)?;
        Ok(())
    }

    // Simulate rewriting both unsigned indexes after changing a member.
    fn rehash(&self) -> Test {
        let dir = self.out();
        let path = dir.join("compliance-manifest.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&path)?)?;
        for item in doc["files"].as_array_mut().ok_or("missing files")? {
            let data = fs::read(dir.join(item["name"].as_str().ok_or("missing name")?))?;
            item["sha256"] = json!(sha(&data));
            item["size_bytes"] = json!(data.len());
        }
        fs::write(path, serde_json::to_vec(&doc)?)?;
        self.resum()
    }
    fn resum(&self) -> Test {
        let dir = self.out();
        let mut names = fs::read_dir(&dir)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        let mut lines = String::new();
        for name in names {
            if name != "SHA256SUMS.txt" {
                lines.push_str(&format!(
                    "{}  {}\n",
                    sha(&fs::read(dir.join(&name))?),
                    name.to_str().ok_or("name")?
                ));
            }
        }
        fs::write(dir.join("SHA256SUMS.txt"), lines)?;
        Ok(())
    }
}

#[test]
fn pinned_provenance_is_deterministic_and_private() -> Test {
    use std::os::unix::fs::PermissionsExt;
    let c = Case::new(5)?;
    let root = c.root.path();
    fs::write(root.join("bom"), BOM)?;
    c.release(&sha(BOM))?;
    let summary = c.call("export", PROVENANCE, 0)?;
    assert_eq!(summary["eu_cra_sbom_present"], true);
    assert_eq!(c.call("verify", &["--require-sbom"], 0)?, summary);
    let dir = c.out();
    assert_eq!(fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::read_dir(&dir)?.count(), 6);
    for (source, name) in [
        ("input", "receipt-bundle.json"),
        ("bom", "sbom.cdx.json"),
        ("release", "release-manifest.json"),
    ] {
        assert_eq!(fs::read(root.join(source))?, fs::read(dir.join(name))?);
    }
    let log: Value = serde_json::from_slice(&fs::read(dir.join("intervention-log.json"))?)?;
    assert_eq!(log["retention_years"], 5);
    assert_eq!(log["entries"][2]["intervention_category"], "approval");
    assert!(log["entries"][2].get("consumed_nonce").is_none());
    let previous = root.join("previous");
    fs::rename(&dir, &previous)?;
    fs::create_dir(&dir)?;
    c.call("export", PROVENANCE, 0)?;
    for entry in fs::read_dir(previous)? {
        let entry = entry?;
        assert_eq!(entry.metadata()?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read(entry.path())?,
            fs::read(dir.join(entry.file_name()))?
        );
    }
    Ok(())
}

#[test]
fn unpinned_is_distinct_and_wrong_anchor_fails() -> Test {
    let c = Case::new(5)?;
    for op in ["export", "verify"] {
        let result = c.call(op, &["--unpinned-consistency-check"], 4)?;
        assert_eq!(result["verdict"], "unpinned_self_consistent");
        assert_eq!(result["trust_source"], "bundle_supplied");
    }
    let other = Case::new(5)?;
    fs::copy(
        other.root.path().join("anchor"),
        c.root.path().join("anchor"),
    )?;
    c.reject(
        "verify",
        &[],
        2,
        "receipt verification failed: bundle writer_public_key_hex does not match the trust anchor",
    )?;
    Ok(())
}

#[test]
fn unconfirmed_suffix_needs_explicit_acceptance() -> Test {
    let c = Case::new(3)?;
    c.reject(
        "export",
        &[],
        3,
        "unconfirmed receipts require --allow-unconfirmed",
    )?;
    assert!(!c.out().exists());
    let summary = c.call("export", &["--allow-unconfirmed"], 0)?;
    assert_eq!(summary["verdict"], "verified_with_unconfirmed_suffix");
    assert_eq!(summary["unconfirmed_count"], 2);
    c.reject(
        "verify",
        &[],
        3,
        "unconfirmed receipts require --allow-unconfirmed",
    )?;
    assert_eq!(c.call("verify", &["--allow-unconfirmed"], 0)?, summary);
    Ok(())
}

#[test]
fn independently_rehashed_log_and_receipts_fail() -> Test {
    let c = Case::new(5)?;
    c.call("export", &[], 0)?;
    c.rehash()?;
    c.call("verify", &[], 0)?;
    let log = c.out().join("intervention-log.json");
    let original = fs::read(&log)?;
    let mut doc: Value = serde_json::from_slice(&original)?;
    doc["entries"][0]["confirmed"] = json!(false);
    fs::write(&log, serde_json::to_vec(&doc)?)?;
    c.rehash()?;
    assert_eq!(
        c.call("verify", &[], 2)?["reason"],
        "intervention log differs from receipts"
    );
    fs::write(log, original)?;
    let path = c.out().join("receipt-bundle.json");
    let mut p: Value = serde_json::from_slice(&fs::read(&path)?)?;
    p["entries"][0]["signature_hex"] = json!("00".repeat(64));
    fs::write(&path, serde_json::to_vec(&p)?)?;
    c.rehash()?;
    c.reject("verify", &[], 2, "receipt verification failed: an entry hash, chain link, identity or writer signature is wrong")?;
    Ok(())
}

#[test]
fn reject_invalid_or_replaced_provenance() -> Test {
    let c = Case::new(5)?;
    let bom = c.root.path().join("bom");
    for invalid in [
        r#"["CycloneDX","1.5",[]]"#,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.4","components":[]}"#,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[],"x":1,"x":2}"#,
        r#"{"bomFormat":"other","specVersion":"1.5","components":[]}"#,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":{}}"#,
    ] {
        fs::write(&bom, invalid)?;
        c.reject(
            "export",
            &["--sbom", "bom"],
            2,
            if invalid.contains("\"x\"") {
                "duplicate JSON key"
            } else {
                "invalid CycloneDX 1.5 SBOM"
            },
        )?;
    }
    fs::write(&bom, BOM)?;
    c.release(&"0".repeat(64))?;
    c.reject(
        "export",
        PROVENANCE,
        2,
        "release manifest SBOM digest mismatch",
    )?;
    assert!(!c.out().exists());
    c.release(&sha(BOM))?;
    c.call("export", PROVENANCE, 0)?;
    let path = c.out().join("sbom.cdx.json");
    fs::write(&path, [BOM, b" "].concat())?;
    c.reject("verify", &[], 2, "SHA256SUMS.txt mismatch")?;
    c.rehash()?;
    assert_eq!(
        c.call("verify", &[], 2)?["reason"],
        "release manifest SBOM digest mismatch"
    );
    fs::write(path, br#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#)?;
    c.rehash()?;
    c.reject("verify", &[], 2, "invalid CycloneDX 1.5 SBOM")?;
    Ok(())
}

#[test]
fn reject_extra_missing_and_corrupt_files() -> Test {
    let c = Case::new(5)?;
    c.call("export", &[], 0)?;
    for name in [
        "extra",
        "SHA256SUMS.txt",
        "compliance-manifest.json",
        "intervention-log.json",
    ] {
        let path = c.out().join(name);
        let prior = fs::read(&path).ok();
        fs::write(&path, b"bad")?;
        c.reject(
            "verify",
            &[],
            2,
            if name == "extra" {
                "unexpected directory entry"
            } else {
                "SHA256SUMS.txt mismatch"
            },
        )?;
        fs::remove_file(&path)?;
        if let Some(bytes) = prior {
            c.reject("verify", &[], 2, "missing required file")?;
            fs::write(path, bytes)?;
        }
    }
    fs::create_dir(c.out().join("nested"))?;
    c.reject("verify", &[], 2, "unexpected directory entry")?;
    Ok(())
}

#[test]
fn reject_symlinks_and_existing_output() -> Test {
    use std::os::unix::fs::symlink;
    let c = Case::new(5)?;
    let root = c.root.path();
    for name in ["input", "anchor", "bom"] {
        let path = root.join(name);
        if name == "bom" {
            fs::write(&path, BOM)?;
        }
        let saved = root.join("saved");
        fs::rename(&path, &saved)?;
        symlink(&saved, &path)?;
        c.reject(
            "export",
            if name == "bom" {
                &["--sbom", "bom"]
            } else {
                &[]
            },
            2,
            "input file is a symbolic link",
        )?;
        fs::rename(saved, path)?;
    }
    let other = root.join("other");
    fs::create_dir(&other)?;
    symlink(&other, c.out())?;
    c.reject(
        "export",
        &[],
        2,
        "expected a directory without a symbolic link",
    )?;
    assert_eq!(fs::read_dir(&other)?.count(), 0);
    fs::remove_file(c.out())?;
    c.call("export", &[], 0)?;
    c.reject("export", &[], 1, "output directory is not empty")?;
    c.call("verify", &[], 0)?;
    let path = c.out().join("receipt-bundle.json");
    fs::remove_file(&path)?;
    symlink(root.join("input"), path)?;
    c.reject("verify", &[], 2, "input file is a symbolic link")?;
    Ok(())
}

#[test]
fn enforce_retention_nonce_and_byte_limits() -> Test {
    let c = Case::new(5)?;
    for years in ["0", "51"] {
        c.call("export", &["--retention-years", years], EXIT_USAGE)?;
    }
    c.reject("export", &["--expected-nonce", &"ab".repeat(32)], 2, LEGACY)?;
    let mut padded = BOM.to_vec();
    padded.resize(16 * 1024 * 1024 + 1, b' ');
    let path = c.root.path().join("bom");
    fs::write(&path, &padded)?;
    c.reject(
        "export",
        &["--sbom", "bom"],
        2,
        "input file exceeds the 16777216 byte limit",
    )?;
    assert!(!c.out().exists());
    padded.pop();
    fs::write(path, padded)?;
    c.call("export", &["--sbom", "bom"], 0)?;
    c.call("verify", &[], 0)?;
    Ok(())
}

#[test]
fn unpinned_suffix_still_requires_opt_in() -> Test {
    let c = Case::new(3)?;
    let unpinned = "--unpinned-consistency-check";
    c.reject(
        "export",
        &[unpinned],
        3,
        "unconfirmed receipts require --allow-unconfirmed",
    )?;
    assert!(!c.out().exists());
    c.call("export", &[unpinned, "--allow-unconfirmed"], 4)?;
    c.reject(
        "verify",
        &[unpinned],
        3,
        "unconfirmed receipts require --allow-unconfirmed",
    )?;
    c.call("verify", &[unpinned, "--allow-unconfirmed"], 4)?;
    Ok(())
}

#[test]
fn refuse_shared_writable_output() -> Test {
    use std::os::unix::fs::PermissionsExt;
    let c = Case::new(5)?;
    fs::create_dir(c.out())?;
    fs::set_permissions(c.out(), fs::Permissions::from_mode(0o777))?;
    c.reject(
        "export",
        &[],
        1,
        "output must be owned by the caller and not writable by others",
    )?;
    assert_eq!(fs::read_dir(c.out())?.count(), 0);
    Ok(())
}

#[test]
fn signed_nonce_and_defense_subjects() -> Test {
    let c = Case::new(5)?;
    let payload = replay_tests::signed_export(&Fixture::new()?, &replay_tests::capture()?, 4)?;
    fs::write(c.root.path().join("input"), serde_json::to_vec(&payload)?)?;
    write_anchor(
        &c.root.path().join("anchor"),
        serde_json::to_vec(&TrustAnchorFile {
            min_confirmed_seq: Some(1),
            ..trust_anchor(&payload)
        })?,
    )?;
    for op in ["export", "verify"] {
        assert_eq!(
            c.invoke(op, &[], 2, false, true)?["reason"],
            "receipt verification failed: missing --expected-nonce"
        );
        c.reject(
            op,
            &["--expected-nonce", &"cd".repeat(32)],
            2,
            "receipt verification failed: auditor nonce mismatch",
        )?;
        let report = c.call(op, &["--expected-nonce", &"ab".repeat(32)], 0)?;
        assert_eq!(report["nonce_checked"], true);
        assert_eq!(report["nonce_verified"], true);
    }
    let log: Value = serde_json::from_slice(&fs::read(c.out().join("intervention-log.json"))?)?;
    assert_eq!(log["entries"][0]["intervention_category"], "defense_event");
    assert_eq!(log["entries"][0]["subject_type"], "session");
    assert_eq!(log["entries"][0]["action_id"], Value::Null);
    let manifest: Value =
        serde_json::from_slice(&fs::read(c.out().join("compliance-manifest.json"))?)?;
    assert_eq!(manifest["nonce_verified"], true);
    assert_eq!(
        manifest["regulatory_scope"]["eu_machinery_2023_1230_annex_iii_1_1_9"]
            ["intervention_count"],
        4
    );
    assert_eq!(manifest["ledger_summary"]["defense_event_count"], 4);
    Ok(())
}

#[test]
fn refuse_locked_directory_and_symlinked_directory() -> Test {
    use rustix::fs::{flock, FlockOperation};
    let c = Case::new(5)?;
    fs::create_dir(c.out())?;
    let dir = fs::File::open(c.out())?;
    flock(&dir, FlockOperation::NonBlockingLockExclusive)?;
    c.reject("export", &[], 1, "directory is locked")?;
    flock(&dir, FlockOperation::Unlock)?;
    c.call("export", &[], 0)?;
    flock(&dir, FlockOperation::NonBlockingLockExclusive)?;
    c.reject("verify", &[], 1, "directory is locked")?;
    drop(dir);
    let saved = c.root.path().join("saved");
    fs::rename(c.out(), &saved)?;
    std::os::unix::fs::symlink(saved, c.out())?;
    c.reject(
        "verify",
        &[],
        2,
        "expected a directory without a symbolic link",
    )?;
    Ok(())
}

#[test]
fn refuse_forged_manifest_and_duplicate_checksums() -> Test {
    let c = Case::new(5)?;
    c.call("export", &[], 0)?;
    let sums = c.out().join("SHA256SUMS.txt");
    fs::write(&sums, fs::read(&sums)?.repeat(2))?;
    c.reject("verify", &[], 2, "SHA256SUMS.txt mismatch")?;
    let path = c.out().join("compliance-manifest.json");
    let mut doc: Value = serde_json::from_slice(&fs::read(&path)?)?;
    doc["ledger_summary"]["entry_count"] = json!(99);
    fs::write(path, serde_json::to_vec(&doc)?)?;
    c.rehash()?;
    assert_eq!(
        c.call("verify", &[], 2)?["reason"],
        "compliance manifest mismatch"
    );
    Ok(())
}

#[test]
fn freshness_policy() -> Test {
    let c = Case::new(5)?;
    let payload = serde_json::from_slice(&fs::read(c.root.path().join("input"))?)?;
    write_anchor(
        &c.root.path().join("anchor"),
        serde_json::to_vec(&trust_anchor(&payload))?,
    )?;
    for op in ["export", "verify"] {
        c.reject(op,&[],2,"pinned trust anchor has no freshness bound; pass --allow-stale to allow unverified freshness")?;
        let report = c.call(op, &["--allow-stale"], 0)?;
        assert_eq!(report["freshness_checked"], false);
        assert_eq!(report["nonce_verified"], false);
    }
    let doc: Value = serde_json::from_slice(&fs::read(c.out().join("compliance-manifest.json"))?)?;
    assert_eq!(doc["freshness_checked"], false);
    assert_eq!(doc["nonce_verified"], false);
    Ok(())
}

#[test]
fn verify_rejects_wrong_sbom_version_without_release() -> Test {
    let c = Case::new(5)?;
    fs::write(c.root.path().join("bom"), BOM)?;
    c.call("export", &["--sbom", "bom"], 0)?;
    fs::write(
        c.out().join("sbom.cdx.json"),
        br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}"#,
    )?;
    c.rehash()?;
    c.reject("verify", &[], 2, "invalid CycloneDX 1.5 SBOM")
}

#[test]
fn independent_metadata_policy_and_counts() -> Test {
    let c = Case::new(5)?;
    fs::write(c.root.path().join("bom"), BOM)?;
    c.call("export", &["--sbom", "bom", "--retention-years", "7"], 0)?;
    let pin = sha(BOM);
    let report = c.call(
        "verify",
        &["--expected-sbom-sha256", &pin, "--min-retention-years", "7"],
        0,
    )?;
    assert_eq!(report["provenance_authenticated"], false);
    assert_eq!(report["retention_years"], 7);
    let doc: Value = serde_json::from_slice(&fs::read(c.out().join("compliance-manifest.json"))?)?;
    let scope = &doc["regulatory_scope"]["eu_machinery_2023_1230_annex_iii_1_1_9"];
    assert_eq!(scope["receipt_count"], 5);
    assert_eq!(scope["intervention_count"], 1);
    assert_eq!(doc["freshness_checked"], true);
    assert!(doc["honest_scope_disclaimers"]["unsigned_metadata_limit"]
        .as_str()
        .ok_or("missing disclaimer")?
        .contains("--expected-sbom-sha256"));
    c.reject(
        "verify",
        &["--min-retention-years", "8"],
        2,
        "retention years below required minimum",
    )?;
    for bad in ["A".repeat(64), "0".repeat(63), "g".repeat(64)] {
        c.reject(
            "verify",
            &["--expected-sbom-sha256", &bad],
            2,
            "expected SBOM SHA-256 must be 64 lowercase hex characters",
        )?;
    }
    fs::write(c.out().join("sbom.cdx.json"), [BOM, b" "].concat())?;
    c.rehash()?;
    c.call("verify", &[], 0)?;
    c.reject(
        "verify",
        &["--expected-sbom-sha256", &pin],
        2,
        "SBOM SHA-256 mismatch",
    )?;
    let missing = Case::new(5)?;
    missing.call("export", &[], 0)?;
    missing.reject(
        "verify",
        &["--expected-sbom-sha256", &pin],
        2,
        "SBOM required",
    )
}

#[test]
fn human_reports_current_checks() -> Test {
    let c = Case::new(5)?;
    for op in ["export", "verify"] {
        let output = c.invoke(op, &[], 0, true, false)?;
        for detail in [
            "freshness_checked=true",
            "nonce_verified=false",
            "provenance_authenticated=false",
            "retention_years=5",
        ] {
            assert!(
                output.as_str().ok_or("human output")?.contains(detail),
                "{output}"
            );
        }
    }
    Ok(())
}

#[test]
fn verify_uses_auditor_trust_mode() -> Test {
    let unpinned = &["--unpinned-consistency-check"][..];
    for (export, verify) in [(unpinned, &[][..]), (&[][..], unpinned)] {
        let c = Case::new(5)?;
        for (op, flags) in [("export", export), ("verify", verify)] {
            let pinned = flags.is_empty();
            let report = c.call(op, flags, if pinned { 0 } else { 4 })?;
            assert_eq!(report["freshness_checked"], pinned);
            assert_eq!(
                report["verdict"],
                if pinned {
                    "verified"
                } else {
                    "unpinned_self_consistent"
                }
            );
        }
    }
    Ok(())
}

#[test]
fn rehashed_receipt_unknown_fields() -> Test {
    let c = Case::new(5)?;
    c.call("export", &[], 0)?;
    let path = c.out().join("receipt-bundle.json");
    let original = fs::read(&path)?;
    for pointer in [
        "",
        "/entries/0",
        "/checkpoint",
        "/checkpoint/previous_confirmed",
        "/expected_previous_confirmed",
        "/expected_epoch_link",
    ] {
        let mut doc: Value = serde_json::from_slice(&original)?;
        doc.pointer_mut(pointer).ok_or("fixture field")?["approved_by"] = json!("forged");
        fs::write(&path, serde_json::to_vec(&doc)?)?;
        c.rehash()?;
        c.reject("verify", &[], 2, "unknown field in receipt-bundle.json")?;
    }
    Ok(())
}

#[test]
fn nested_duplicate_keys_in_every_member() -> Test {
    for (name, key, replacement) in [
        ("receipt-bundle.json", r#""seq":"#, r#""seq":1,"seq":"#),
        ("intervention-log.json", r#""seq":"#, r#""seq":1,"seq":"#),
        (
            "compliance-manifest.json",
            r#""entry_count":"#,
            r#""entry_count":5,"entry_count":"#,
        ),
        (
            "release-manifest.json",
            r#""cli":"#,
            r#""cli":"other","cli":"#,
        ),
        (
            "sbom.cdx.json",
            r#""components":[]"#,
            r#""components":[{"properties":[{"name":"a","na\u006de":"b"}]}]"#,
        ),
    ] {
        let c = Case::new(5)?;
        fs::write(c.root.path().join("bom"), BOM)?;
        c.release(&sha(BOM))?;
        c.call("export", PROVENANCE, 0)?;
        let path = c.out().join(name);
        let original = fs::read_to_string(&path)?;
        let changed = original.replacen(key, replacement, 1);
        assert_ne!(original, changed);
        fs::write(path, changed)?;
        if name == "compliance-manifest.json" {
            c.resum()?;
        } else {
            c.rehash()?;
        }
        c.reject("verify", &[], 2, "duplicate JSON key")?;
    }
    Ok(())
}

#[test]
fn reject_traversal_directory_and_reindexed_omission() -> Test {
    let c = Case::new(5)?;
    c.call("export", &[], 0)?;
    let dir = c.out();
    let path = dir.join("compliance-manifest.json");
    let original: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let sums = dir.join("SHA256SUMS.txt");
    let lines = fs::read_to_string(&sums)?;
    for bad in ["../evil", "sub/file"] {
        fs::write(&sums, lines.replace("receipt-bundle.json", bad))?;
        c.reject("verify", &[], 2, "SHA256SUMS.txt mismatch")?;
        let mut doc = original.clone();
        doc["files"][0]["name"] = json!(bad);
        fs::write(&path, serde_json::to_vec(&doc)?)?;
        c.resum()?;
        c.reject("verify", &[], 2, "compliance manifest mismatch")?;
        fs::write(&path, serde_json::to_vec(&original)?)?;
        c.resum()?;
    }
    fs::create_dir(dir.join("sbom.cdx.json"))?;
    c.reject("verify", &[], 2, "input path is not a regular file")?;
    fs::remove_dir(dir.join("sbom.cdx.json"))?;
    fs::remove_file(dir.join("intervention-log.json"))?;
    let mut doc = original;
    doc["files"]
        .as_array_mut()
        .ok_or("files")?
        .retain(|f| f["name"] != "intervention-log.json");
    fs::write(path, serde_json::to_vec(&doc)?)?;
    c.rehash()?;
    c.reject("verify", &[], 2, "missing required file")
}
