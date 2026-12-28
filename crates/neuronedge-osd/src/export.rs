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
        let (entries, cp) = self.runtime.export_neuronedge_os_receipts().await?;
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
        let report = verify_receipt_chain(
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
    ) -> Result<ReceiptExportPayload, DaemonError> {
        let (ledger_id, database_epoch) = self.runtime.hardware_identity()?;
        let (entries, cp) = self.runtime.export_neuronedge_os_receipts().await?;
        // The chain spans the entire ledger. Never disclose a partial set of organizations.
        if orgs.is_empty()
            || !self.reader.read(|tx| {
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
        let total_entries = entries.len() as u64;
        let entries = entries
            .into_iter()
            .filter(|e| e.seq > after_seq.unwrap_or_default())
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
            schema_version: "neuronedge-os-receipt-export/v1".into(),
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
            expected_epoch_link: link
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
