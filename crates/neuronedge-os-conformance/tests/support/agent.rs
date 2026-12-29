//! Seed disposable tasks, then obtain real sessions through the agent socket.
use neuronedge_os_types::{SessionId, TaskId, TenantId};
use neuronedge_osd::ipc::{DaemonRequest, DaemonResponse, ResponsePayload};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
};
use task_runtime_store::{OpenOptions, Store};

pub fn operator_gid() -> u32 {
    let account = std::process::Command::new("/usr/bin/id")
        .args(["-G", &rustix::process::geteuid().as_raw().to_string()])
        .output()
        .unwrap();
    assert!(account.status.success());
    let mut groups: Vec<_> = String::from_utf8(account.stdout)
        .unwrap()
        .split_whitespace()
        .map(|id| id.parse::<u32>().unwrap())
        .collect();
    groups.extend(
        rustix::process::getgroups()
            .unwrap()
            .iter()
            .map(|g| g.as_raw()),
    );
    groups.push(rustix::process::getegid().as_raw());
    groups.push(rustix::process::getgid().as_raw());
    (1..=65533).rev().find(|g| !groups.contains(g)).unwrap()
}

pub fn seed_tasks(root: &Path, tenant: &TenantId, count: u32) {
    let store = Store::open(
        &root.join("state/store.db"),
        OpenOptions {
            busy_timeout_ms: 1000,
            new_epoch: task_runtime_runtime::ids::mint("db").unwrap(),
        },
    )
    .unwrap();
    let digest = format!("sha-256:{}", "0".repeat(64));
    store
        .immediate(|tx| {
            for n in 1..=count {
                let task = serde_json::from_value(serde_json::json!({
                    "schema_version":"1.0","task_id":format!("task_{n:032x}"),"org_id":tenant.as_str(),
                    "workflow_id":"change-review","workflow_version":1,"workflow_digest":digest,
                    "initiator_subject":"local:operator-4","trigger_kind":"person","trigger_ref":"local",
                    "input_digest":digest,"context_refs":[],"state":"Created","state_version":0,"run_epoch":0,
                    "execution_profile_ref":null,"execution_profile_acceptance_ref":null,
                    "execution_admission_ref":null,"execution_lease_ref":null,"active_action_id":null,
                    "terminal_at":null,"cancel_requested_at":null,"cancel_requested_by":null,
                    "grant_ids":[],"retention_class":"default","created_at":"2026-09-16T12:00:00.000+00:00",
                    "updated_at":"2026-09-16T12:00:00.000+00:00","external_refs":[]
                })).unwrap();
                tx.insert_task(&task)?;
            }
            Ok(())
        })
        .unwrap();
}
pub fn open(root: &Path, tenant: TenantId, n: u32) -> SessionId {
    let mut socket = UnixStream::connect(root.join("agent")).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    serde_json::to_writer(
        &mut socket,
        &DaemonRequest::OpenSession {
            tenant_id: tenant,
            task_id: TaskId::parse(&format!("task_{n:032x}")).unwrap(),
        },
    )
    .unwrap();
    socket.write_all(b"\n").unwrap();
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line).unwrap();
    let DaemonResponse::Ok {
        payload: ResponsePayload::SessionOpened { session_id, .. },
    } = serde_json::from_str(&line).unwrap()
    else {
        unreachable!("{line}")
    };
    session_id
}
