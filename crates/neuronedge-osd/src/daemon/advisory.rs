//! Read-only approval advice. No router dispatch or tool handles enter the worker.
use super::*;
use neuronedge_os_crypto_traits::Csprng;
use neuronedge_os_policy::advisory::{
    build_advisory_prompt, parse_advisory_output, AdvisoryPromptInput,
};
use neuronedge_os_types::{
    ApprovalAdvisorySummaryV1, InspectionDigestV1, MAX_ADVISORY_PROMPT_BYTES,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use zeroize::Zeroizing;

pub(super) struct Advisory {
    settings: config::AdvisorySettings,
    permit: Arc<tokio::sync::Semaphore>,
    circuit_broken: Arc<AtomicBool>,
}
impl Advisory {
    pub(super) fn new(settings: config::AdvisorySettings) -> Self {
        Self {
            settings,
            permit: Arc::new(tokio::sync::Semaphore::new(1)),
            circuit_broken: Default::default(),
        }
    }
}
struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
fn unavailable() -> DaemonError {
    DaemonError::Operator(OperatorErrorCode::AdvisoryUnavailable)
}
fn stale() -> DaemonError {
    DaemonError::Operator(OperatorErrorCode::StaleInspection)
}

impl NeuronEdgeOsDaemon {
    pub(super) async fn summarize(
        &self,
        p: &Principal,
        approval_id: String,
        expected: Option<InspectionDigestV1>,
    ) -> Result<ResponsePayload, DaemonError> {
        let id = Id::parse(&approval_id).map_err(|_| Denied)?;
        let a = self.runtime.get_approval_request(p, &id).await?;
        let advisory = &self.advisory;
        let cfg = &advisory.settings;
        if !cfg.enabled || advisory.circuit_broken.load(Ordering::Acquire) || a.payload_truncated {
            return Err(unavailable());
        }
        let digest = a.inspection_digest.ok_or_else(stale)?;
        if a.stale_inspection || expected.is_some_and(|e| e != digest) {
            return Err(stale());
        }
        let local = self
            .inference_router
            .as_ref()
            .and_then(|r| r.local.clone())
            .ok_or_else(unavailable)?;
        if local.advisory_circuit_broken.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        let permit = advisory
            .permit
            .clone()
            .try_acquire_owned()
            .map_err(|_| unavailable())?;
        let mut nonce = [0; 16];
        FipsCsprng
            .fill_bytes(&mut nonce)
            .map_err(|_| unavailable())?;
        let action = &a.core.action;
        let canonical =
            Zeroizing::new(task_runtime_core::canonical::bytes(action).map_err(|_| unavailable())?);
        let prompt = Zeroizing::new(
            build_advisory_prompt(
                &AdvisoryPromptInput {
                    approval_id: &approval_id,
                    method: &action.method,
                    normalized_target: &action.normalized_target,
                    canonical_action_json: std::str::from_utf8(&canonical)
                        .map_err(|_| unavailable())?,
                    inspection_digest: digest,
                    taint_classes: &a.taint_classes,
                    deterministic_warnings: &a.inspection_warnings,
                },
                &hex::encode(nonce),
                MAX_ADVISORY_PROMPT_BYTES,
            )
            .map_err(|_| unavailable())?,
        );
        let tokens = cfg.max_output_tokens;
        if local.tokenize_len(&prompt).map_err(|_| unavailable())? + tokens as usize
            > local.sequence_limit()
        {
            return Err(unavailable());
        }
        let duration = Duration::from_secs(cfg.max_duration_secs);
        let cancel = Cancel(Default::default());
        let flag = cancel.0.clone();
        let broken = advisory.circuit_broken.clone();
        let (done, finished) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::task::spawn_blocking(move || {
            let _done = done;
            let _permit = permit;
            let prompt = prompt;
            local.infer_advisory_isolated(&prompt, tokens, flag, duration)
        });
        // The monitor survives cancellation of the socket task.
        tokio::spawn(async move {
            if tokio::time::timeout(duration + Duration::from_secs(5), finished)
                .await
                .is_err()
            {
                broken.store(true, Ordering::Release);
            }
        });
        let (raw, model) = tokio::time::timeout(duration, worker)
            .await
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?
            .map_err(|_| unavailable())?;
        let (signal, codes) = parse_advisory_output(&raw).map_err(|_| unavailable())?;
        let live = self
            .runtime
            .get_approval_request(p, &id)
            .await
            .map_err(|_| stale())?;
        if live.stale_inspection
            || live.payload_truncated
            || live.inspection_digest != Some(digest)
            || live.taint_set_digest != a.taint_set_digest
        {
            return Err(stale());
        }
        Ok(ResponsePayload::ApprovalAdvisorySummary(
            ApprovalAdvisorySummaryV1::new(
                approval_id,
                digest,
                a.taint_set_digest.to_oags_string(),
                model,
                signal,
                a.inspection_warnings,
                codes,
            )
            .map_err(|_| unavailable())?,
        ))
    }
}
#[cfg(test)]
impl NeuronEdgeOsDaemon {
    #[allow(dead_code)]
    pub(crate) fn advisory_permits(&self) -> usize {
        self.advisory.permit.available_permits()
    }
}
