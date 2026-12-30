//! Human-readable output.

use crate::verify::{Outcome, VerifyReport};
use crate::LocalStatus;
use neuronedge_osd::ipc::{
    ApprovedPayload, CapabilityPackSummary, GrantInspectPayload, StatusPayload,
};
use serde::Serialize;
use std::fmt::Write;

/// Characters that can drive a terminal, forge lines or reorder displayed text.
fn unsafe_to_display(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{00AD}' | '\u{3164}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Escape untrusted text so it cannot forge lines, reorder text or drive the terminal.
pub(crate) fn safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' || unsafe_to_display(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Apply the same escaping to serialized JSON without changing its value.
/// serde_json already escapes C0 controls, so any other match is inside a string.
pub(crate) fn safe_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '\n' && unsafe_to_display(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn lines(rows: &[(&str, String)]) -> String {
    let width = rows.iter().map(|(k, _)| k.len() + 1).max().unwrap_or(0);
    let mut out = String::new();
    for (k, v) in rows {
        let key = format!("{k}:");
        // Writing to a String cannot fail.
        let _ = writeln!(out, "{key:<width$} {}", safe(v));
    }
    out
}
fn yes(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}
fn or_none<T: ToString>(v: Option<&T>) -> String {
    v.map_or_else(|| "none".into(), ToString::to_string)
}

pub(crate) fn receipt(r: &VerifyReport) -> String {
    let mut rows = vec![
        ("Verification status", r.status.as_str().into()),
        ("Nonce checked", r.nonce_checked.to_string()),
    ];
    if let Some(why) = &r.reason {
        rows.push(("Reason", why.clone()));
    }
    rows.extend([
        (
            if r.status == Outcome::UnpinnedSelfConsistent {
                "Self-consistent head sequence"
            } else {
                "Verified head sequence"
            },
            r.verified_head_seq.to_string(),
        ),
        (
            "Confirmed checkpoint sequence",
            or_none(r.confirmed_checkpoint_seq.as_ref()),
        ),
        (
            "Checkpoint signer key ID",
            or_none(r.checkpoint_key_id.as_ref()),
        ),
    ]);
    if let Some(l) = &r.epoch_link {
        rows.push((
            "Epoch link",
            format!(
                "{} at sequence {} ({})",
                l.previous_epoch, l.previous_confirmed_seq, l.previous_head_hash
            ),
        ));
    }
    rows.push((
        "Unconfirmed suffix count",
        r.unconfirmed_suffix_count.to_string(),
    ));
    if let Some(digest) = &r.trust_anchor_sha256 {
        rows.push(("trust_anchor_sha256", digest.clone()));
    }
    rows.push(("Trust anchor source", r.trust_anchor_source.into()));
    if let Some(id) = &r.writer_key_id {
        rows.push(("Writer key ID", id.clone()));
    }
    if let Some(key) = &r.writer_public_key_hex {
        rows.push(("Writer public key", key.clone()));
    }
    if let Some(key) = &r.checkpoint_public_key_hex {
        rows.push(("Checkpoint public key", key.clone()));
    }
    rows.extend([
        ("FIPS posture", r.fips_label.into()),
        ("FIPS mode active", yes(r.fips_active)),
        ("Built with FIPS feature", yes(r.compiled_with_fips_feature)),
    ]);
    let mut out = lines(&rows);
    if !r.unconfirmed_entries.is_empty() {
        let _ = writeln!(
            out,
            "\nWARNING: {} entries are UNCONFIRMED. No external checkpoint covers them.",
            r.unconfirmed_suffix_count
        );
        for e in &r.unconfirmed_entries {
            let _ = writeln!(
                out,
                "  {} seq {} {} {}",
                e.confirmation,
                e.seq,
                safe(&e.kind),
                safe(&e.action_id)
            );
        }
    }
    match r.status {
        Outcome::UnpinnedSelfConsistent => out.push_str(
            "\nWARNING: NOT AUTHENTICATED. The bundle supplied its own keys and anchors, so \
             anyone could have produced it. Use --trust-anchor to authenticate it.\n",
        ),
        Outcome::Verified | Outcome::VerifiedWithUnconfirmedSuffix if !r.freshness_checked => out
            .push_str(
                "\nNOTE: The trust anchor sets neither min_confirmed_seq nor \
                 expected_previous_confirmed, so an older export would also pass.\n",
            ),
        _ => {}
    }
    out
}

pub(crate) fn local(s: &LocalStatus) -> String {
    lines(&[
        ("Source", "local binary (no daemon queried)".into()),
        ("FIPS posture", s.fips_label.into()),
        ("FIPS mode active", yes(s.fips_active)),
        ("Built with FIPS feature", yes(s.compiled_with_fips_feature)),
        (
            "Development override used",
            yes(s.unvalidated_dev_override_used),
        ),
        ("Platform posture", s.platform_posture.into()),
        ("Confinement verified", yes(s.confinement_verified)),
        (
            "Live credentials permitted",
            yes(s.live_credentials_permitted),
        ),
        (
            "Untrusted tool launch disabled",
            yes(s.untrusted_tool_launch_disabled),
        ),
    ])
}

pub(crate) fn status(s: &StatusPayload) -> String {
    lines(&[
        ("Source", "daemon".into()),
        ("Revocation relay", s.revocation_relay_status.clone()),
        ("Lane A available", yes(s.lane_a_available)),
        ("Lane B available", yes(s.lane_b_available)),
        ("Inference threads", s.infer_threads.to_string()),
        ("FIPS posture", s.fips_label.clone()),
        ("FIPS mode active", yes(s.fips_active)),
        ("Built with FIPS feature", yes(s.compiled_with_fips_feature)),
        ("Platform posture", s.platform_posture.clone()),
        (
            "Live credentials permitted",
            yes(s.live_credentials_permitted),
        ),
        ("Landlock active", yes(s.landlock_active)),
        ("Seccomp active", yes(s.seccomp_active)),
        ("Daemon UID", s.daemon_uid.to_string()),
        ("Caller UID", s.caller_uid.to_string()),
        ("Ledger ID", s.ledger_id.clone()),
        ("Database epoch", s.database_epoch.clone()),
        (
            "Latest checkpoint sequence",
            or_none(s.latest_checkpoint_seq.as_ref()),
        ),
        ("Receipt writer key ID", s.receipt_writer_key_id.clone()),
        (
            "Receipt writer public key",
            s.receipt_writer_public_key_hex.clone(),
        ),
        ("Checkpoint key ID", s.checkpoint_key_id.clone()),
        (
            "Untrusted tool launch disabled",
            yes(s.untrusted_tool_launch_disabled),
        ),
    ])
}

pub(crate) fn grant(g: &GrantInspectPayload) -> String {
    lines(&[
        ("Organization ID", g.org_id.clone()),
        ("Grant ID", g.grant_id.clone()),
        ("Grant version", g.grant_version.to_string()),
        ("Task ID", g.task_id.clone()),
        ("Issuer", g.issuer_subject.clone()),
        ("Subject", g.subject.clone()),
        ("Audience", g.audience.clone()),
        ("Actions", g.actions.join(", ")),
        ("Targets", g.targets.join(", ")),
        ("Required approval class", g.required_approval_class.clone()),
        ("Policy digest", g.policy_digest.clone()),
        ("Not before", g.not_before.clone()),
        ("Expires at", g.expires_at.clone()),
        ("Budget limits", g.budget_limits.to_string()),
        ("Budget usage", or_none(g.budget_usage.as_ref())),
    ])
}

pub(crate) fn approved(a: &ApprovedPayload) -> String {
    lines(&[
        ("Approval ID", a.approval_id.clone()),
        ("Approver", a.approver.clone()),
        ("Binding digest", a.binding_digest.clone()),
        ("Approved at", a.approved_at.clone()),
    ])
}

pub(crate) fn pack(p: &CapabilityPackSummary) -> String {
    lines(&[
        ("Pack ID", p.pack_id.clone()),
        ("Enabled", yes(p.enabled)),
        ("Version", p.version.clone()),
        ("ABI version", format!("{}.{}", p.abi_major, p.abi_minor)),
        ("Risk class", p.risk_class.clone()),
        ("Binary digest", p.binary_sha256.clone()),
        ("Signer key ID", p.signer_key_id.clone()),
        ("Entitled", yes(p.entitled)),
        ("Console enabled", yes(p.console_enabled)),
        ("Locally allowed", yes(p.local_allowed)),
    ])
}

/// Capability list output.
#[derive(Debug, Serialize)]
pub(crate) struct PackList {
    pub(crate) abi_major: u16,
    pub(crate) abi_minor: u16,
    pub(crate) packs: Vec<CapabilityPackSummary>,
}

pub(crate) fn packs(l: &PackList) -> String {
    let mut out = lines(&[
        (
            "Host ABI version",
            format!("{}.{}", l.abi_major, l.abi_minor),
        ),
        ("Registered packs", l.packs.len().to_string()),
    ]);
    for p in &l.packs {
        out.push('\n');
        out.push_str(&pack(p));
    }
    out
}

pub(crate) fn model(m: &neuronedge_osd::ipc::ModelStatusPayload) -> String {
    lines(&[
        ("Loaded", yes(m.loaded)),
        ("SHA-256", or_none(m.model_sha256.as_ref())),
        ("Pinned", yes(m.pinned)),
        (
            "Sessions",
            format!("{}/{}", m.active_sessions, m.max_sessions),
        ),
        ("Memory", m.memory_scrub_scope.clone()),
    ])
}
pub(crate) fn bench(b: &crate::Benchmark) -> String {
    lines(&[
        ("SHA-256", b.model_sha256.clone()),
        ("Pinned", yes(b.pinned)),
        ("Backend", b.backend.into()),
        ("Quantization", b.quant.clone()),
        ("TTFT (ms)", format!("{:.3}", b.ttft_ms)),
        ("Decode tokens", b.decode_tokens.to_string()),
        ("Tokens/s", format!("{:.2}", b.decode_tok_per_sec)),
    ])
}

pub(crate) fn operator(payload: &neuronedge_osd::ipc::ResponsePayload) -> String {
    use neuronedge_osd::ipc::ResponsePayload::*;
    match payload {
        Revocation { status } => lines(&[("Revocation", format!("{status:?}"))]),
        RevocationsSynced { status } => lines(&[("Revocation relay", status.clone())]),
        ApprovalAdvisorySummary(a) => {
            let mut out = format!("{}\n", neuronedge_os_types::ADVISORY_SUMMARY_BANNER);
            out.push_str(&lines(&[
                ("Approval", a.approval_id.clone()),
                ("Inspection", a.bound_inspection_digest.to_oags_string()),
                ("Taint", a.bound_taint_set_digest.clone()),
                ("Model", a.model_sha256.to_oags_string()),
                (
                    "Warnings",
                    format!("{:?}", a.deterministic_baseline_warnings),
                ),
                ("Signal", a.advisory_risk_signal.wire().into()),
            ]));
            for code in &a.advisory_concern_codes {
                let _ = writeln!(out, "{}  {}", code.wire(), code.trusted_description());
            }
            out
        }
        SinkholeEngaged(p) => lines(&[
            ("Session", p.session_id.as_str().into()),
            (
                "Mode",
                if p.session_still_active {
                    "active".into()
                } else {
                    p.mode.wire().into()
                },
            ),
            ("Escalated", yes(p.escalated_to_hard_kill)),
            (
                "Containment",
                p.disposition.map_or("not attempted", |v| v.wire()).into(),
            ),
        ]),
        SinkholeStatus { sessions } => sessions
            .iter()
            .map(|p| {
                format!(
                    "{}  {}  {}\n",
                    p.session_id.as_str(),
                    p.task_id.as_str(),
                    p.close_reason.map_or("observing", |r| r.wire())
                )
            })
            .collect(),
        SessionContained(c) => {
            let mut out = lines(&[
                ("Disposition", c.disposition.wire().into()),
                ("In-flight sends", c.in_flight_sends.to_string()),
                ("Tombstone committed", yes(c.tombstone_committed)),
                ("Checkpoint confirmed", yes(c.checkpoint_confirmed)),
            ]);
            for s in &c.subsystems {
                let _ = writeln!(
                    out,
                    "{}  {}",
                    safe(&s.subsystem),
                    if !s.configured {
                        "not configured"
                    } else if s.success {
                        "ok"
                    } else {
                        "failed"
                    }
                );
            }
            out
        }
        CapabilityChallenge {
            challenge,
            expires_at_ms,
        } => lines(&[
            ("challenge", challenge.clone()),
            ("expires_at_ms", expires_at_ms.to_string()),
        ]),
        ApprovalInspect(a) => lines(&[
            ("Approval", a.approval_id.clone()),
            ("Organization", a.org_id.clone()),
            ("Task", a.task_id.clone()),
            ("Method", a.method.clone()),
            ("Target", a.normalized_target.clone()),
            ("Canonical action", a.canonical_action.to_string()),
            ("canonical_digest", a.canonical_digest.clone()),
            (
                "inspection_digest",
                a.inspection_digest
                    .as_ref()
                    .map_or_else(|| "none".into(), |d| d.to_oags_string()),
            ),
            ("inspector_version", or_none(a.inspector_version.as_ref())),
            ("entropy_milli_bits", or_none(a.entropy_milli_bits.as_ref())),
            ("payload_truncated", a.payload_truncated.to_string()),
            (
                "inspection_warnings",
                if a.inspection_warnings.is_empty() {
                    "none".into()
                } else {
                    format!(
                        "WARNING! {}",
                        a.inspection_warnings
                            .iter()
                            .map(|w| w.wire())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
            ),
            (
                "cloud_approval_eligible",
                a.cloud_approval_eligible.to_string(),
            ),
            ("challenge_v4", or_none(a.challenge_v4.as_ref())),
            ("challenge_expires_at", a.challenge_expires_at.clone()),
            (
                "taint_classes",
                a.taint_classes
                    .iter()
                    .map(|c| c.wire())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            ("taint_set_digest", a.taint_set_digest.clone()),
            ("defense_policy_digest", a.defense_policy_digest.clone()),
            ("stale_inspection", yes(a.stale_inspection)),
            ("Nonce", a.nonce.clone()),
            ("Expires", a.expires_at.clone()),
        ]),
        DefenseStatus(p) => lines(&[
            ("friction_score", or_none(p.friction_score.as_ref())),
            ("friction_buffer_drops", p.friction_buffer_drops.to_string()),
            ("telemetry_drops", p.telemetry_drops.to_string()),
            (
                "defense_telemetry_opt_in",
                p.defense_telemetry_opt_in.to_string(),
            ),
            ("tenant_id", p.tenant_id.as_str().into()),
            ("policy", p.effective_policy_digest.clone()),
            ("revision", p.policy_revision.to_string()),
            (
                "task_id",
                p.task_id
                    .as_ref()
                    .map_or(String::new(), |id| id.as_str().into()),
            ),
            (
                "taint_classes",
                p.task_taint_classes
                    .as_ref()
                    .map_or(String::new(), |classes| {
                        classes
                            .iter()
                            .map(|c| c.wire())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }),
            ),
            (
                "taint_set_digest",
                p.task_taint_set_digest.clone().unwrap_or_default(),
            ),
            (
                "lane_scrub_hits",
                p.lane_scrub_hits.map_or(String::new(), |n| n.to_string()),
            ),
        ]),
        DefensePolicyApplied(p) => lines(&[
            ("tenant_id", p.tenant_id.as_str().into()),
            ("policy", p.effective_policy_digest.clone()),
            ("revision", p.policy_revision.to_string()),
        ]),
        DefensePolicyChallenge(p) => lines(&[
            ("challenge_id", p.challenge_id.clone()),
            ("tenant_id", p.tenant_id.as_str().into()),
            ("old_policy_digest", p.old_policy_digest.clone()),
            ("new_policy_digest", p.new_policy_digest.clone()),
            ("policy_revision", p.policy_revision.to_string()),
            ("nonce", p.nonce.clone()),
            ("expires_at_ms", p.expires_at_ms.to_string()),
            ("ledger_id", p.ledger_id.clone()),
            ("database_epoch", p.database_epoch.clone()),
            ("challenge_hex", p.challenge_hex.clone()),
        ]),
        ApprovalList { approvals } => {
            let mut out = format!("Pending approvals  {}\n", approvals.len());
            for a in approvals {
                let _ = writeln!(
                    out,
                    "{}  {}  {}",
                    safe(&a.approval_id),
                    safe(&a.method),
                    safe(&a.normalized_target)
                );
            }
            out
        }
        ApprovalDenied { approval_id, state } => {
            lines(&[("Approval", approval_id.clone()), ("State", state.clone())])
        }
        _ => String::new(),
    }
}

pub(crate) fn anchor(p: &neuronedge_osd::ipc::ReceiptHeadAnchorPayload) -> String {
    use neuronedge_osd::ipc::ReceiptHeadAnchorStatus::*;
    let mut out = match p.status {
        Disabled => "Receipt head anchoring is disabled.\n",
        UnsupportedByCoordinator => "The coordinator does not support receipt head anchoring.\n",
        ContinuityViolation => {
            "The coordinator rejected the receipt head due to a continuity violation.\n"
        }
        Anchored => "Receipt head anchored.\n",
    }
    .to_owned();
    if let Some(verdict) = &p.integrity_status {
        let _ = writeln!(out, "Integrity  {}", safe(verdict));
    }
    if let (Some(last), Some(confirmed)) = (p.last_seq, p.confirmed_seq) {
        let _ = writeln!(
            out,
            "Last sequence  {last}\nConfirmed sequence  {confirmed}"
        );
    }
    if let Some(hash) = &p.head_hash {
        let _ = writeln!(out, "Head hash  {}", safe(hash));
    }
    out
}
