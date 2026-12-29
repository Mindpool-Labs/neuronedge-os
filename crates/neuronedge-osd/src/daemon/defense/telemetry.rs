use super::*;
use neuronedge_os_crypto_traits::Csprng;
use neuronedge_os_receipts::{ReceiptEntryV2, ReceiptKindV2, ReceiptSubject};
use neuronedge_os_types::{
    DefenseEventId, DefenseFindingV1, ATLAS_CATALOG_VERSION, OCSF_DETECTION_FINDING_CLASS_UID,
};
use std::sync::atomic::AtomicU64;
use task_runtime_runtime::DefenseTelemetryDelivery;

pub(in crate::daemon) struct DefenseTelemetryEmitter {
    pub(super) tenant: Option<TenantId>,
    pub(super) drops: Arc<AtomicU64>,
    rates: Arc<Mutex<BTreeMap<SessionId, Window>>>,
    sender: Option<mpsc::Sender<(Runtime, DefenseFindingV1)>>,
}
impl DefenseTelemetryEmitter {
    pub(in crate::daemon) fn new(tenant: Option<TenantId>) -> Result<Self, DaemonError> {
        let drops = Arc::new(AtomicU64::new(0));
        let mut sender = None;
        if tenant.is_some() {
            let executor = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let (tx, mut rx) = mpsc::channel::<(Runtime, DefenseFindingV1)>(256);
            let lost = drops.clone();
            std::thread::Builder::new()
                .name("defense-telemetry".into())
                .spawn(move || {
                    executor.block_on(async move {
                        while let Some((rt, finding)) = rx.recv().await {
                            let sinkhole = matches!(
                                finding.kind,
                                DefenseEventKind::SinkholeEngaged
                                    | DefenseEventKind::SinkholeClosed
                            );
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                rt.emit_defense_telemetry(vec![finding]),
                            )
                            .await
                            {
                                Ok(Ok(DefenseTelemetryDelivery::Delivered { .. })) => continue,
                                Ok(Ok(DefenseTelemetryDelivery::UnsupportedByCoordinator))
                                    if sinkhole =>
                                {
                                    continue
                                }
                                _ => {
                                    lost.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    })
                })?;
            sender = Some(tx);
        }
        Ok(Self {
            tenant,
            drops,
            rates: Default::default(),
            sender,
        })
    }
    pub(in crate::daemon) fn offer(&self, d: &NeuronEdgeOsDaemon, entry: &ReceiptEntryV2) {
        let (Some(t), Some(tx)) = (&self.tenant, &self.sender) else {
            return;
        };
        if !matches!(entry.subject, ReceiptSubject::Session { .. }) {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Reserve before spawning so preparation and queued findings share one bound.
        let Ok(permit) = tx.clone().try_reserve_owned() else {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let runtime = d.runtime.clone();
        let reader = d.reader.clone();
        let fence = d.broker.containment_fence();
        let rates = self.rates.clone();
        let lost = self.drops.clone();
        let t = t.clone();
        let entry = entry.clone();
        tokio::task::spawn_blocking(move || {
            let ReceiptSubject::Session {
                session_id: s,
                task_id: task,
            } = &entry.subject
            else {
                return;
            };
            let ReceiptKindV2::DefenseEvent { kind, severity, .. } = entry.kind else {
                return;
            };
            let enqueue = move || -> Result<(), DaemonError> {
                let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
                let Some((friction_score, classes)) = reader.read(|db| {
                    if !db
                        .get_task(&id)?
                        .is_some_and(|row| row.org_id.as_str() == t.as_str())
                    {
                        return Ok(None);
                    }
                    Ok(Some((
                        db.task_friction_score(&id)?,
                        db.task_taint_classes(&id)?.0,
                    )))
                })?
                else {
                    return Ok(());
                };

                let event_id = random_id()?;
                let finding = DefenseFindingV1 {
                    schema_version: 1,
                    event_id,
                    receipt_seq: entry.seq,
                    receipt_hash: entry.entry_hash,
                    occurred_at_ms: entry.timestamp_ms,
                    local_session_id: s.clone(),
                    coordinator_unit_id: None,
                    ocsf_class_uid: OCSF_DETECTION_FINDING_CLASS_UID,
                    severity_id: severity.ocsf_severity_id(),
                    kind,
                    atlas_version: ATLAS_CATALOG_VERSION.into(),
                    atlas_ttp_id: kind.default_atlas_ttp(),
                    friction_score,
                    taint_classes: classes.into_iter().collect(),
                    containment_disposition: fence.disposition(&t, Some(task), Some(s)),
                };
                finding.validate().map_err(|_| Denied)?;
                DefenseFindingV1::check_raw_len(&serde_json::to_vec(&finding).map_err(|_| Denied)?)
                    .map_err(|_| Denied)?;
                let mut rates = rates.lock().map_err(|_| Denied)?;
                let ring = window(&mut rates, s, Tick::now()).ok_or(Denied)?;
                if ring.len() >= 16 {
                    return Err(Denied);
                }
                ring.push_back(Tick::now());
                permit.send((runtime, finding));
                Ok(())
            };
            if enqueue().is_err() {
                lost.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
}
#[cfg(test)]
impl NeuronEdgeOsDaemon {
    pub(crate) fn hold_telemetry_capacity(&self) -> Result<impl Drop, DaemonError> {
        let tx = self.telemetry.sender.as_ref().ok_or(Denied)?;
        (0..256)
            .map(|_| tx.clone().try_reserve_owned().map_err(|_| Denied))
            .collect::<Result<Vec<_>, _>>()
    }
}
fn random_id() -> Result<DefenseEventId, DaemonError> {
    let mut bytes = [0; 16];
    FipsCsprng.fill_bytes(&mut bytes).map_err(|_| Denied)?;
    DefenseEventId::parse(&format!("dfe_{}", hex::encode(bytes))).map_err(|_| Denied)
}

#[cfg(test)]
#[tokio::test]
async fn unsupported_telemetry_counts_only_non_sinkhole_drops(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tests::{config, open_test_session, session_daemon, task_id, ORG};
    use neuronedge_os_types::{DatabaseEpoch, LedgerId, TimestampMs};
    use task_runtime_adapters::{
        fakes::transport::ScriptedTransport,
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::Origin,
    };
    let dir = tempfile::tempdir()?;
    let tenant = TenantId::parse(ORG).map_err(|_| "tenant")?;
    let mut cfg = config(dir.path());
    cfg.defense_telemetry_opt_in_tenant = Some(tenant.clone());
    let d = session_daemon(cfg, dir.path(), &[0], &[13]);
    let session_id = open_test_session(&d, 0, 1).await;
    let rt = d.runtime();
    let transport = Arc::new(ScriptedTransport::new(vec![]));
    rt.attach_coordinator(Arc::new(HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "coord".into(),
            origin: Origin::parse("https://coord.example.com")?,
            keyid: "test".into(),
            timeout_ms: 1000,
        },
        &[41; 32],
        Some(transport.clone()),
    )?))
    .map_err(|_| "attach coordinator")?;
    assert!(rt.defense_telemetry_opt_in());
    let (ledger, epoch) = rt.hardware_identity().map_err(|_| "identity")?;
    let emitter = DefenseTelemetryEmitter::new(Some(tenant))?;
    let drops = emitter.drops.clone();
    let zero = Sha256Digest::from_bytes([0; 32]);
    for (seq, kind) in [
        (1, DefenseEventKind::SinkholeEngaged),
        (2, DefenseEventKind::SinkholeClosed),
        (3, DefenseEventKind::CanaryTripped),
    ] {
        emitter.offer(
            &d,
            &ReceiptEntryV2 {
                schema_version: 2,
                seq,
                ledger_id: LedgerId::parse(&ledger).map_err(|_| "ledger")?,
                database_epoch: DatabaseEpoch::parse(&epoch).map_err(|_| "epoch")?,
                subject: ReceiptSubject::Session {
                    session_id: session_id.clone(),
                    task_id: TaskId::parse(task_id(1).as_str()).map_err(|_| "task")?,
                },
                kind: ReceiptKindV2::DefenseEvent {
                    kind,
                    severity: DefenseSeverity::High,
                    ttp_id: None,
                    metadata_digest: zero,
                },
                timestamp_ms: TimestampMs::new(42).map_err(|_| "time")?,
                payload_digest: zero,
                consumed_nonce: None,
                prev_hash: zero,
                entry_hash: zero,
                signer_key_id: "writer".into(),
                signature: [0; 64],
            },
        );
    }
    // Wait for all producers and the delivery thread to release the counter.
    drop(emitter);
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while Arc::strong_count(&drops) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(transport.requests().len(), 0);
    assert_eq!(drops.load(Ordering::Relaxed), 1);
    Ok(())
}

#[cfg(test)]
impl NeuronEdgeOsDaemon {
    pub(crate) fn telemetry_counter(&self) -> Arc<AtomicU64> {
        self.telemetry.drops.clone()
    }
}

#[cfg(test)]
#[tokio::test]
async fn signed_sinkhole_findings_require_negotiation() -> Result<(), Box<dyn std::error::Error>> {
    use crate::tests::{
        config, negotiate_test_capabilities, open_test_session, session_daemon, task_id, ORG,
    };
    for supported in [false, true] {
        let dir = tempfile::tempdir()?;
        let mut cfg = config(dir.path());
        cfg.defense_telemetry_opt_in_tenant = Some(TenantId::parse(ORG).map_err(|_| "tenant")?);
        let d = session_daemon(cfg, dir.path(), &[0], &[13]);
        let mut caps = vec!["defense_telemetry_v1"];
        if supported {
            caps.push("sinkhole_telemetry_v1");
        }
        let http = negotiate_test_capabilities(&d, dir.path(), &caps).await;
        let session = open_test_session(&d, 0, 1).await;
        let task = TaskId::parse(task_id(1).as_str()).map_err(|_| "task")?;
        for kind in [
            DefenseEventKind::SinkholeEngaged,
            DefenseEventKind::SinkholeClosed,
            DefenseEventKind::CanaryTripped,
        ] {
            d.record_event(&task, &session, kind, Sha256Digest::from_bytes([1; 32]))
                .await?;
        }
        let drops = d.telemetry_counter();
        drop(d);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while Arc::strong_count(&drops) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        let mut kinds = Vec::new();
        for request in http.requests().iter().skip(1) {
            assert_eq!(request.path, "/v1/coordination/defense-telemetry");
            let body: serde_json::Value =
                serde_json::from_slice(request.body.as_deref().ok_or("body")?)?;
            kinds.push(
                body["findings"][0]["kind"]
                    .as_str()
                    .ok_or("kind")?
                    .to_owned(),
            );
        }
        kinds.sort();
        let mut expected = vec!["canary_tripped"];
        if supported {
            expected.extend(["sinkhole_closed", "sinkhole_engaged"]);
        }
        assert_eq!(kinds, expected);
    }
    Ok(())
}
