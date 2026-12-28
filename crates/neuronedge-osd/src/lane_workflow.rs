#![cfg(test)]
//! Test-only guest, pinned transport and offline verification.
use super::*;
use neuronedge_os_lane_posix::*;
use neuronedge_os_types::{SecretRef, SessionId, TenantId};
use serde_json::json;
use std::{path::PathBuf, process::Command, time::Instant};
pub(super) const SECRET: &[u8] = b"fixture-upstream-only-87401";

struct Custody(TenantId, SessionId, SecretRef);
impl KnownSecrets for Custody {
    fn check(&self, bytes: &[u8]) -> Result<()> {
        SecretScrubber::check(bytes, &[SECRET]).map_err(|_| PosixLaneError::Denied)
    }
    fn permits(&self, t: &TenantId, s: &SessionId, r: &SecretRef) -> bool {
        t == &self.0 && s == &self.1 && r == &self.2
    }
}

#[test]
fn guest() {
    let Some(path) = std::env::args()
        .next_back()
        .filter(|p| p.ends_with("agent.sock"))
    else {
        return;
    };
    let mut stream = std::os::unix::net::UnixStream::connect(path).unwrap();
    let GuestCommand::Exec {
        args, env, files, ..
    } = read_frame(&mut stream).unwrap()
    else {
        unreachable!()
    };
    assert!(Command::new("/usr/bin/git")
        .args(["init", "--bare", "source"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("/usr/bin/git")
        .args(args)
        .status()
        .unwrap()
        .success());
    std::fs::write("test.sh", &files["test.sh"]).unwrap();
    assert!(Command::new("/bin/bash")
        .arg("test.sh")
        .status()
        .unwrap()
        .success());
    let event = GuestEvent::EgressRequest {
        connector_id: "forge".into(),
        operation_name: "push".into(),
        method: "POST".into(),
        route: "/group/project/push".into(),
        headers: vec![],
        body: files["push.json"].clone(),
        secret_ref: Some(SecretRef::parse(&env["REF"]).unwrap()),
        action_id: env["ACTION"].clone(),
    };
    write_frame(&mut stream, &event).unwrap();
    let GuestCommand::EgressResponse(reply) = read_frame(&mut stream).unwrap() else {
        unreachable!()
    };
    assert_eq!(reply, json!({}));
    write_frame(
        &mut stream,
        &GuestEvent::ExecResult {
            exit_code: 0,
            stdout: b"tests passed".to_vec(),
            stderr: vec![],
            duration_ms: 10,
        },
    )
    .unwrap();
}

pub(super) fn run(
    a: tests::LaneAttempt,
    lost: bool,
    notify: &tokio::sync::mpsc::UnboundedSender<(PathBuf, Arc<NeuronEdgeOsDaemon>)>,
    placeholder: &std::sync::OnceLock<SecretRef>,
) {
    let t = TenantId::parse("org_00000000000000000000000000000001").unwrap();
    let s = SessionId::parse(&a.task.as_str().replacen("task_", "sess_", 1)).unwrap();
    let key = placeholder
        .get_or_init(|| {
            issue(
                a.daemon.secret_vault(),
                SecretBindingMeta {
                    tenant_id: t.clone(),
                    session_id: s.clone(),
                    grant_id: neuronedge_os_types::GrantId::parse(a.grant.as_str()).unwrap(),
                    connector_id: "forge".into(),
                    operation_name: "push".into(),
                    credential_slot: CredentialSlot::AuthorizationBearer,
                    credential_scope: neuronedge_os_policy::CredentialScope::SingleUseOperationScoped,
                    credential_version: 1,
                    expires_at_ms: neuronedge_os_types::TimestampMs::new(
                        Clock.now_ms().unwrap().get() + 100000,
                    )
                    .unwrap(),
                },
                SecretBytes::new(SECRET.to_vec()),
            )
        })
        .clone();
    let authority = a
        .daemon
        .lane_b_bridge(t.clone(), a.task, a.action.clone(), Some(key.clone()))
        .unwrap();
    let input = PosixWorkspaceInput {
        command: PosixToolCommand::Git,
        args: vec!["clone".into(), "source".into(), "work".into()],
        env: [
            ("REF".into(), key.as_str().into()),
            ("ACTION".into(), a.action.to_string()),
        ]
        .into(),
        files: [
            (
                "test.sh".into(),
                b"test -d work/.git && test $((2+2)) -eq 4".to_vec(),
            ),
            ("push.json".into(), a.body),
        ]
        .into(),
        egress_placeholders: vec![key.clone()],
    };
    let driver = VsockSessionDriver {
        program: std::env::current_exe().unwrap(),
        args: vec!["--exact".into(), "lane_workflow::guest".into()],
    };
    if a.approved {
        notify.send((a.socket.clone(), a.daemon.clone())).unwrap()
    }
    let result = authority.run(
        PosixRunRequest {
            authorized_at: Instant::now(),
            tenant: &t,
            session: &s,
            handle: if a.approved { "approved" } else { "pending" },
            input,
        },
        &driver,
        &Custody(t.clone(), s.clone(), key),
        None,
    );
    if a.approved {
        let response = tokio::runtime::Handle::current().block_on(tests::request(
            &a.socket,
            ipc::DaemonRequest::ExportReceipts {
                after_seq: None,
                limit: None,
            },
        ));
        SecretScrubber::check(&serde_json::to_vec(&response).unwrap(), &[SECRET]).unwrap();
        let ipc::DaemonResponse::Ok {
            payload: ipc::ResponsePayload::ReceiptExport(bundle),
        } = response
        else {
            unreachable!()
        };
        assert_eq!(
            bundle.entries.last().unwrap().kind,
            if lost {
                "dispatch_outcome_unknown"
            } else {
                "dispatch_outcome_known"
            }
        );
        assert_eq!(
            bundle.total_entries,
            bundle.checkpoint.unwrap().confirmed_seq + 1
        );
    }
    if !a.approved {
        assert!(matches!(result, Err(PosixLaneError::Denied)), "{result:?}");
        assert_eq!(a.daemon.secret_vault().lookup_count(), 0);
    } else if lost {
        assert!(
            matches!(result, Err(PosixLaneError::OutcomeUnknownAfterSend)),
            "{result:?}"
        );
    } else {
        assert!(
            matches!(&result,Ok(GuestEvent::ExecResult{exit_code:0,stdout,..}) if stdout==b"tests passed"),
            "{result:?}"
        );
    }
}

pub(super) async fn verify(
    socket: PathBuf,
    daemon: Arc<NeuronEdgeOsDaemon>,
    header: &str,
    body: &[u8],
    lost: bool,
) {
    let expected = format!(
        "Authorization: Bearer {}",
        std::str::from_utf8(SECRET).unwrap()
    );
    assert_eq!(header.lines().filter(|l| *l == expected).count(), 1);
    SecretScrubber::check(header.replace(&expected, "").as_bytes(), &[SECRET]).unwrap();
    SecretScrubber::check(body, &[SECRET]).unwrap();
    let res = tests::request(
        &socket,
        ipc::DaemonRequest::ExportReceipts {
            after_seq: None,
            limit: None,
        },
    )
    .await;
    SecretScrubber::check(&serde_json::to_vec(&res).unwrap(), &[SECRET]).unwrap();
    let ipc::DaemonResponse::Ok {
        payload: ipc::ResponsePayload::ReceiptExport(bundle),
    } = res
    else {
        unreachable!()
    };
    assert_eq!(bundle.entries.last().unwrap().kind, "dispatch_started");
    assert_eq!(
        bundle.checkpoint.as_ref().unwrap().confirmed_seq,
        bundle.total_entries
    );
    let (ledger, epoch) = daemon.runtime().hardware_identity().unwrap();
    let anchor = json!({"ledger_id":ledger,"database_epoch":epoch,"writer_key_id":daemon.writer.0,"writer_public_key_hex":hex::encode(daemon.writer.1),"checkpoint_key_id":daemon.checkpoint.0,"checkpoint_public_key_hex":hex::encode(daemon.checkpoint.1),"min_confirmed_seq":bundle.total_entries});
    let dir = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let pin = dir.path().join("anchor.json");
    let file = dir.path().join("bundle.json");
    crate::tests::private(&pin, &serde_json::to_vec(&anchor).unwrap());
    std::fs::write(&file, serde_json::to_vec(&bundle).unwrap()).unwrap();
    let out = Command::new(std::env::var_os("NEURONEDGE_OS_TEST_CLI").unwrap())
        .args(["verify-receipt", "--bundle"])
        .arg(file)
        .arg("--trust-anchor")
        .arg(pin)
        .arg("--strict-confirmed")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    if lost {
        // Poll revocation through cancellation until it waits for the active
        // broker call. The server drops the connection only after that point.
        let registry = daemon.lane_b.as_ref().unwrap().registry;
        let (ready, wait) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let t = TenantId::parse("org_00000000000000000000000000000001").unwrap();
            let s = SessionId::parse(&format!("sess_{:032x}", 401)).unwrap();
            let revoke = registry.revoke_session(&t, &s);
            tokio::pin!(revoke);
            tokio::select! {
                biased;
                _=&mut revoke=>unreachable!("revocation did not wait for the fenced call"),
                _=std::future::ready(())=>ready.send(()).unwrap(),
            }
            revoke.await.unwrap();
        });
        wait.await.unwrap();
    }
}
