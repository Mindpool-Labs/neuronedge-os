#![cfg(test)]
//! Combined test crate. Only the broker's own test build exposes its loopback
//! resolver. Compile the original modules together without a production override.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::unwrap_used)]
// Guest and CLI subprocesses run outside the real startup gate. This harness
// has no confinement report and cannot issue a live credential.
const STANDALONE_FIXTURE: bool = true;
use neuronedge_os_egress::*;
pub mod inference;
pub use inference::*;
mod adapter;
mod capability;
mod config;
mod coordinator;
mod daemon;
mod export;
pub mod lanes;

#[path = "browser_workflow.rs"]
mod gate3;
mod ipc;
mod lane_workflow;
mod socket;
mod tests;
pub use adapter::EgressActionAdapter;
pub use config::open_trust_anchor;
pub use capability::CapabilityHost;
pub use daemon::{DaemonError, NeuronEdgeOsDaemon, NeuronEdgeOsDaemonConfig};
pub use socket::{UnixSocketServer,SocketPlane,DualSocketServer};

use neuronedge_os_crypto_fips::{
    tls::{server_config, SpkiPinSet},
    FipsHasher, FipsPolicy,
};
use neuronedge_os_crypto_traits::{Hasher, SecretBytes};
use std::sync::Arc;
use task_runtime_adapters::{
    config::MergeChangeConfig, reference::target_merge_change::MergeChange, transport::Origin,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret,
};
use task_runtime_core::{ids::Id, reason::ReasonCode};
struct Resolver(u16, MergeChange, bool);
#[async_trait::async_trait]
impl ActionAdapter for Resolver {
    fn id(&self) -> &str {
        "merge_change"
    }
    fn version(&self) -> &str {
        "1"
    }
    fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
        self.1.capabilities()
    }
    fn resolve(&self, raw: &serde_json::Value) -> Result<ResolvedAction, ReasonCode> {
        let mut action = self.1.resolve(raw)?;
        action.normalized_target = action
            .normalized_target
            .replace(".com/", &format!(".com:{}/", self.0));
        if self.2 {
            action.method = "push".into();
            action.normalized_target =
                format!("https://changes.example.com:{}/group/project/push", self.0);
        }
        Ok(action)
    }
    async fn dispatch(
        &self,
        _: &ResolvedAction,
        _: &Id,
        _: &Id,
        _: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        unreachable!("only the permit-bound adapter can send")
    }
}
#[derive(Debug)]
struct Clock;
impl BrokerClock for Clock {
    fn now_ms(&self) -> Result<neuronedge_os_types::TimestampMs, EgressError> {
        let ms = task_runtime_core::instant::Instant::parse("2026-10-31T12:00:00.000+00:00")
            .unwrap()
            .unix_ms();
        Ok(neuronedge_os_types::TimestampMs::new(ms).unwrap())
    }
}
#[tokio::test]
async fn pinned_permit_tls() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    for (lane, lost, echo) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let host = "changes.example.com";
        let operation = if lane { "push" } else { "merge" };
        let route = if lane {
            "/group/project/push"
        } else {
            "/group/project/42"
        };
        let placeholder = std::sync::OnceLock::new();
        let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
        let pin = FipsHasher.sha256(&cert.key_pair.public_key_der());
        let server = tokio_rustls::TlsAcceptor::from(Arc::new(
            server_config(
                FipsPolicy::BestEffort,
                vec![cert.cert.der().clone()],
                &SecretBytes::new(cert.key_pair.serialize_der()),
            )
            .unwrap(),
        ));
        let run = tests::exercise_with_lane(
            lost || echo,
            |cfg| {
                if lane {
                    cfg.lane_b = Some(Arc::new(neuronedge_os_lane_posix::PosixLaneSupervisor {
                        registry: Box::leak(Box::new(
                            neuronedge_os_lane_posix::RevocationRegistry::new(128),
                        )),
                        timeout: std::time::Duration::from_secs(8),
                        max_output_bytes: 4096,
                    }));
                }
                cfg.tls_roots.add(cert.cert.der().clone()).unwrap();
                cfg.connectors = ConnectorRegistry::new([ConnectorSpec {
                    connector_id: "forge".into(),
                    canonical_host: host.into(),
                    port,
                    recipient_trust: neuronedge_os_policy::RecipientTrust::Trusted,
                    attested_identity: None,
                    allowed_operations: [(
                        operation.into(),
                        OperationSpec {
                            method: HttpMethod::Post,
                            route_pattern: route.into(),
                            credential_slot: lane.then_some(CredentialSlot::AuthorizationBearer),
                            allowed_request_headers: Default::default(),
                            max_request_bytes: 1024,
                            max_response_bytes: 128,
                            allowed_response_fields: Default::default(),
                            tls_pins: SpkiPinSet::new(vec![pin]).unwrap(),
                        },
                    )]
                    .into(),
                }])
                .unwrap();
                cfg.test_transport = Some(daemon::TestTransport {
                    addr,
                    connect: loopback,
                    clock: |vault| set_clock(vault, Arc::new(Clock)),
                });
                for scope in cfg.settings.approval_scopes.values_mut() {
                    scope.methods = vec![operation.into()];
                    scope.targets = vec![format!("https://{host}:{port}{route}")];
                }
                cfg.bind_egress(
                    "forge".into(),
                    Arc::new(Resolver(
                        port,
                        MergeChange::new(
                            MergeChangeConfig {
                                origin: Origin::parse("https://changes.example.com").unwrap(),
                                merge_methods: vec!["squash".into()],
                                timeout_ms: 10000,
                                credential_ref: "unused".into(),
                            },
                            None,
                        )
                        .unwrap(),
                        lane,
                    )),
                    vec![],
                );
            },
            if lane {
                Some(Arc::new(move |a| {
                    lane_workflow::run(a, lost || echo, &tx, &placeholder)
                }))
            } else {
                None
            },
        );
        let serve = async {
            let mut stream = server
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert_eq!(
                stream.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"\r\n\r\n") {
                bytes.push(stream.read_u8().await.unwrap());
                assert!(bytes.len() < 1024);
            }
            let header = String::from_utf8(bytes).unwrap();
            assert!(header.starts_with(&format!(
                "POST {route} HTTP/1.1\r\nHost: changes.example.com:{port}\r\n"
            )));
            let size: usize = header
                .lines()
                .find_map(|s| s.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            assert!(size <= 1024);
            let mut body = vec![0; size];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()["merge_method"],
                "squash"
            );
            if lane {
                let (path, daemon) = rx.recv().await.unwrap();
                lane_workflow::verify(path, daemon, &header, &body, lost).await;
            }
            if echo {
                let body=serde_json::json!({"result":std::str::from_utf8(lane_workflow::SECRET).unwrap()}).to_string();
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(wire.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
            } else if !lost {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(run, serve)
        })
        .await
        .unwrap();
    }
}

#[path = "../../neuronedge-os-conformance/tests/defense_control_plane/scenarios.rs"]
mod defense_control_plane;
