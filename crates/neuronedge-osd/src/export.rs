//! Translate signed material without changing the provider's canonical bytes.
use crate::{ipc::*, DaemonError, NeuronEdgeOsDaemon};
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHasher};
use neuronedge_os_receipts::*;
use neuronedge_os_types::{ActionId, DatabaseEpoch, LedgerId, Sha256Digest};
use DaemonError::Denied;
impl From<ReceiptEntry> for SerializedReceiptEntry {
    fn from(e: ReceiptEntry) -> Self {
        use ReceiptKind::*;
        Self {
            schema_version: None,
            subject: None,
            defense: None,
            seq: e.seq,
            ledger_id: e.ledger_id.as_str().into(),
            database_epoch: e.database_epoch.as_str().into(),
            action_id: e.action_id.as_str().into(),
            kind: match e.kind {
                GrantIssued => "grant_issued",
                IntentRecorded => "intent_recorded",
                BudgetReserved => "budget_reserved",
                ApprovalConsumed => "approval_consumed",
                DispatchStarted => "dispatch_started",
                DispatchOutcomeKnown => "dispatch_outcome_known",
                DispatchOutcomeUnknown => "dispatch_outcome_unknown",
                Reconciled => "reconciled",
                Revoked => "revoked",
            }
            .into(),
            timestamp_ms: e.timestamp_ms.get(),
            payload_digest: e.payload_digest.to_oags_string(),
            consumed_nonce: e.consumed_nonce,
            prev_hash: e.prev_hash.to_oags_string(),
            entry_hash: e.entry_hash.to_oags_string(),
            signer_key_id: e.signer_key_id,
            signature_hex: hex::encode(e.signature),
        }
    }
}
impl From<ExternalCheckpoint> for SerializedExternalCheckpoint {
    fn from(c: ExternalCheckpoint) -> Self {
        Self {
            ledger_id: c.ledger_id.as_str().into(),
            database_epoch: c.database_epoch.as_str().into(),
            confirmed_seq: c.confirmed_seq,
            head_hash: c.head_hash.to_oags_string(),
            previous_confirmed: c.previous_confirmed.map(|a| SerializedCheckpointAnchor {
                seq: a.seq,
                head_hash: a.head_hash.to_oags_string(),
            }),
            consumed_approvals_digest: c.consumed_approvals_digest.to_oags_string(),
            active_reservations_digest: c.active_reservations_digest.to_oags_string(),
            checkpointed_at: c.checkpointed_at.get(),
            checkpoint_key_id: c.checkpoint_key_id,
            sink_challenge_hex: hex::encode(c.sink_challenge),
            epoch_link: c.epoch_link.map(|l| SerializedEpochLink {
                previous_epoch: l.previous_epoch.as_str().into(),
                previous_confirmed_seq: l.previous_confirmed_seq,
                previous_head_hash: l.previous_head_hash.to_oags_string(),
            }),
            signature_hex: hex::encode(c.signature),
        }
    }
}
impl NeuronEdgeOsDaemon {
    pub(crate) async fn validate_startup(
        &self,
        ledger: &str,
        epoch: &str,
    ) -> Result<(), DaemonError> {
        let (entries, cp) = self.runtime.export_neuronedge_os_ledger().await?;
        let cp = cp.ok_or(Denied)?;
        if cp.ledger_id.as_str() != ledger {
            return Err(Denied);
        }
        let keys = TrustKeys {
            writer: TrustedKey {
                id: &self.writer.0,
                public_key: &self.writer.1,
            },
            checkpoint: TrustedKey {
                id: &self.checkpoint.0,
                public_key: &self.checkpoint.1,
            },
        };
        let base = self.reader.read(|tx| tx.epoch_base())?;
        let snapshot = base
            .as_deref()
            .map(serde_json::from_slice::<task_runtime_runtime::checkpoint::RestoreSnapshot>)
            .transpose()
            .map_err(|_| Denied)?;
        let prior_epoch = cp.database_epoch.as_str() != epoch;
        if prior_epoch && snapshot.as_ref().map(|s| &s.checkpoint) != Some(&cp) {
            return Err(Denied);
        }
        let mut carry = LiveStateIndex::default();
        let mut link = None;
        if let Some(base) = snapshot.filter(|s| s.checkpoint.confirmed_seq > 0) {
            let prior = base.checkpoint;
            if prior.ledger_id != cp.ledger_id || prior.database_epoch.as_str() == epoch {
                return Err(Denied);
            }
            prior
                .verify_checkpoint(
                    keys.checkpoint,
                    keys.writer,
                    &FipsHasher,
                    &FipsEd25519Verifier,
                )
                .map_err(|_| Denied)?;
            for row in base.live {
                let id = ActionId::parse(&row.action_id).map_err(|_| Denied)?;
                if let Some(hold) = row.reservation {
                    carry
                        .holds
                        .insert(id.clone(), Sha256Digest::from_bytes(hold));
                }
                let set = if row.grant {
                    &mut carry.grants
                } else {
                    &mut carry.approvals
                };
                set.insert((id, row.digest, row.nonce));
            }
            if live_state_roots(&carry.approvals, &carry.grants, &carry.holds, &FipsHasher)
                != (
                    prior.consumed_approvals_digest,
                    prior.active_reservations_digest,
                )
            {
                return Err(Denied);
            }
            link = Some(EpochLink {
                previous_epoch: prior.database_epoch,
                previous_confirmed_seq: prior.confirmed_seq,
                previous_head_hash: prior.head_hash,
            });
        }
        let confirmed = if cp.confirmed_seq == 0 {
            task_runtime_runtime::checkpoint::verify_genesis(&cp, keys.checkpoint)?;
            if entries.is_empty() {
                return Ok(());
            }
            None
        } else {
            if prior_epoch {
                if entries.is_empty() {
                    return Ok(());
                }
                None
            } else {
                Some(&cp)
            }
        };
        let report = verify_receipt_chain_ledger(
            &entries,
            confirmed,
            &LedgerId::parse(ledger).map_err(|_| Denied)?,
            &DatabaseEpoch::parse(epoch).map_err(|_| Denied)?,
            confirmed.and_then(|c| c.previous_confirmed.as_ref()),
            confirmed.and(link.as_ref()),
            confirmed.and(link.as_ref()).map(|_| &carry),
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        );
        match report.status {
            VerificationStatus::Verified | VerificationStatus::VerifiedWithUnconfirmedSuffix => {
                Ok(())
            }
            _ => Err(Denied),
        }
    }
    pub(crate) async fn export(
        &self,
        after_seq: Option<u64>,
        limit: Option<u32>,
        orgs: &[task_runtime_core::ids::Id],
        nonce: Option<String>,
        pin: Option<u64>,
    ) -> Result<ReceiptExportPayload, DaemonError> {
        let (ledger_id, database_epoch) = self.runtime.hardware_identity()?;
        let (entries, cp, head) = if let Some(n) = nonce {
            let snapshot = self
                .runtime
                .export_neuronedge_os_ledger_with_head(&n)
                .await
                .map_err(|e| match e.reason_code {
                    task_runtime_core::reason::ReasonCode::DependencyUnavailable => {
                        DaemonError::Operator(
                            neuronedge_os_types::OperatorErrorCode::CheckpointUnavailable,
                        )
                    }
                    _ => Denied,
                })?;
            (
                snapshot.entries,
                snapshot.checkpoint,
                Some(snapshot.export_head),
            )
        } else {
            let (entries, cp) = self.runtime.export_neuronedge_os_ledger().await?;
            if pin.is_some()
                || entries
                    .iter()
                    .any(|e| matches!(e, LedgerReceiptEntry::V2(_)))
            {
                return Err(Denied);
            }
            (entries, cp, None)
        };
        // The chain spans the entire ledger. Never disclose a partial set of organizations.
        if orgs.is_empty()
            || !self.reader.read(|tx| {
                for entry in &entries {
                    if let LedgerReceiptEntry::V2(e) = entry {
                        match &e.subject {
                            ReceiptSubject::Session { session_id, .. } => {
                                if !tx.get_session(session_id)?.is_some_and(|s| {
                                    orgs.iter().any(|o| o.as_str() == s.tenant_id.as_str())
                                }) {
                                    return Ok(false);
                                }
                            }
                            ReceiptSubject::Tenant { tenant_id } => {
                                if !orgs.iter().any(|o| o.as_str() == tenant_id.as_str()) {
                                    return Ok(false);
                                }
                            }
                            ReceiptSubject::Action { .. } => {}
                        }
                    }
                }
                for (id, _) in tx.grant_statuses()? {
                    if !tx
                        .current_grant(&id)?
                        .is_some_and(|g| orgs.contains(&g.org_id))
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?
        {
            return Err(Denied);
        }
        let total_entries = pin.unwrap_or(entries.len() as u64);
        if total_entries > entries.len() as u64
            || after_seq.unwrap_or_default() > total_entries
            || (pin.is_some()
                && after_seq.unwrap_or_default() == 0
                && total_entries != entries.len() as u64)
        {
            return Err(Denied);
        }
        let snapshot_head_seq = head.as_ref().map(|_| total_entries);
        let snapshot_head_hash = snapshot_head_seq.map(|n| {
            entries
                .get((n as usize).wrapping_sub(1))
                .map_or(
                    Sha256Digest::from_bytes([0; 32]),
                    LedgerReceiptEntry::entry_hash,
                )
                .to_oags_string()
        });
        let epoch_link = head
            .as_ref()
            .and_then(|h| h.epoch_link.clone())
            .map(Into::into);
        let export_head = head.filter(|h| h.last_seq == total_entries).map(Into::into);
        let entries = entries
            .into_iter()
            .filter(|e| e.seq() > after_seq.unwrap_or_default() && e.seq() <= total_entries)
            .take(150)
            .map(Into::into)
            .collect();
        // Sequence zero is the sink's private genesis format, not a receipt confirmation.
        let checkpoint = cp
            .filter(|c| c.confirmed_seq > 0)
            .map(SerializedExternalCheckpoint::from);
        let prior = checkpoint
            .as_ref()
            .filter(|c| c.database_epoch != database_epoch);
        let link = prior.map(|c| SerializedEpochLink {
            previous_epoch: c.database_epoch.clone(),
            previous_confirmed_seq: c.confirmed_seq,
            previous_head_hash: c.head_hash.clone(),
        });
        let page = ReceiptExportPayload {
            total_entries,
            has_more: false,
            schema_version: if snapshot_head_seq.is_some() {
                "neuronedge-os-receipt-export/v2"
            } else {
                "neuronedge-os-receipt-export/v1"
            }
            .into(),
            snapshot_head_seq,
            snapshot_head_hash,
            export_head,
            ledger_id,
            database_epoch,
            writer_key_id: self.writer.0.clone(),
            writer_public_key_hex: hex::encode(self.writer.1),
            checkpoint_key_id: self.checkpoint.0.clone(),
            checkpoint_public_key_hex: hex::encode(self.checkpoint.1),
            entries,
            expected_previous_confirmed: checkpoint
                .as_ref()
                .filter(|_| prior.is_none())
                .and_then(|c| c.previous_confirmed.clone()),
            expected_epoch_link: epoch_link
                .or(link)
                .or_else(|| checkpoint.as_ref().and_then(|c| c.epoch_link.clone())),
            checkpoint,
        };
        paginate(page, limit)
    }
}
pub(crate) fn paginate(
    mut page: ReceiptExportPayload,
    limit: Option<u32>,
) -> Result<ReceiptExportPayload, DaemonError> {
    let cap = limit.unwrap_or(150).min(150) as usize;
    if cap == 0 {
        return Err(Denied);
    }
    page.entries.truncate(cap);
    loop {
        page.has_more = page
            .entries
            .last()
            .is_some_and(|e| e.seq < page.total_entries);
        // Reserve room for the constant success envelope and newline.
        if serde_json::to_vec(&page).map_err(|_| Denied)?.len() + 64 <= MAX_IPC_FRAME_BYTES {
            return Ok(page);
        }
        if page.entries.len() <= 1 {
            return Err(Denied);
        }
        page.entries.truncate(page.entries.len() / 2);
    }
}

impl From<EpochLink> for SerializedEpochLink {
    fn from(l: EpochLink) -> Self {
        Self {
            previous_epoch: l.previous_epoch.as_str().into(),
            previous_confirmed_seq: l.previous_confirmed_seq,
            previous_head_hash: l.previous_head_hash.to_oags_string(),
        }
    }
}
impl From<ExportHeadV1> for SerializedExportHeadV1 {
    fn from(h: ExportHeadV1) -> Self {
        Self {
            ledger_id: h.ledger_id.as_str().into(),
            database_epoch: h.database_epoch.as_str().into(),
            signer_key_id: h.signer_key_id,
            epoch_link: h.epoch_link.map(Into::into),
            first_seq: h.first_seq,
            last_seq: h.last_seq,
            total_entries: h.total_entries,
            head_hash: h.head_hash.to_oags_string(),
            confirmed_seq: h.confirmed_seq,
            confirmed_head_hash: h.confirmed_head_hash.map(|v| v.to_oags_string()),
            checkpoint_digest: h.checkpoint_digest.map(|v| v.to_oags_string()),
            exported_at_ms: h.exported_at_ms.get(),
            auditor_nonce_hex: h.auditor_nonce_hex,
            signature_hex: hex::encode(h.signature),
        }
    }
}
impl From<LedgerReceiptEntry> for SerializedReceiptEntry {
    fn from(entry: LedgerReceiptEntry) -> Self {
        let e = match entry {
            LedgerReceiptEntry::V1(e) => return e.into(),
            LedgerReceiptEntry::V2(e) => e,
        };
        let subject = Some(match e.subject {
            ReceiptSubject::Action { action_id } => SerializedSubject::Action { action_id },
            ReceiptSubject::Session {
                session_id,
                task_id,
            } => SerializedSubject::Session {
                session_id,
                task_id,
            },
            ReceiptSubject::Tenant { tenant_id } => SerializedSubject::Tenant { tenant_id },
        });
        let kind = e.kind.wire_kind().into();
        let defense = match e.kind {
            ReceiptKindV2::DefenseEvent {
                kind,
                severity,
                ttp_id,
                metadata_digest,
            } => Some(SerializedDefense {
                kind,
                severity,
                ttp_id,
                metadata_digest: metadata_digest.to_oags_string(),
            }),
            _ => None,
        };
        Self {
            schema_version: Some(e.schema_version),
            subject,
            defense,
            seq: e.seq,
            ledger_id: e.ledger_id.as_str().into(),
            database_epoch: e.database_epoch.as_str().into(),
            action_id: String::new(),
            kind,
            timestamp_ms: e.timestamp_ms.get(),
            payload_digest: e.payload_digest.to_oags_string(),
            consumed_nonce: e.consumed_nonce,
            prev_hash: e.prev_hash.to_oags_string(),
            entry_hash: e.entry_hash.to_oags_string(),
            signer_key_id: e.signer_key_id,
            signature_hex: hex::encode(e.signature),
        }
    }
}
