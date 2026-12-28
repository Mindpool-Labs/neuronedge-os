use crate::PolicyError;
/// OAGS v1 states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskLifecycleState {
    /// Created.
    Created,
    /// Ready.
    Ready,
    /// Running.
    Running,
    /// Paused Approval.
    PausedApproval,
    /// Paused Dependency.
    PausedDependency,
    /// Reconcile Needed.
    ReconcileNeeded,
    /// Succeeded.
    Succeeded,
    /// Failed.
    Failed,
    /// Cancelled.
    Cancelled,
}

impl TaskLifecycleState {
    /// OAGS state identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::PausedApproval => "paused_approval",
            Self::PausedDependency => "paused_dependency",
            Self::ReconcileNeeded => "reconcile_needed",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
    /// Check the edge. The caller must commit any required evidence first.
    pub fn can_transition_to(self, next: Self) -> bool {
        use TaskLifecycleState::*;
        matches!(
            (self, next),
            (Created, Ready | Cancelled)
                | (Ready | PausedApproval, Running | Cancelled)
                | (
                    Running,
                    PausedApproval
                        | PausedDependency
                        | ReconcileNeeded
                        | Succeeded
                        | Failed
                        | Cancelled
                )
                | (PausedDependency, Running | ReconcileNeeded | Cancelled)
                | (ReconcileNeeded, Running | PausedDependency | Cancelled)
        )
    }
    /// Apply an event atomically. Reject invalid events without changing state.
    pub fn apply_task_event(
        &mut self,
        event: TaskEvent,
        has_open_ambiguous_actions: bool,
    ) -> Result<(), PolicyError> {
        let next = match event {
            TaskEvent::Prepare => Self::Ready,
            TaskEvent::Run => Self::Running,
            TaskEvent::PauseApproval => Self::PausedApproval,
            TaskEvent::PauseDependency => Self::PausedDependency,
            TaskEvent::RequireReconciliation => Self::ReconcileNeeded,
            TaskEvent::Succeed => Self::Succeeded,
            TaskEvent::Fail => Self::Failed,
            TaskEvent::Cancel {
                reconciliation_evidence,
            } => {
                if *self == Self::ReconcileNeeded
                    && reconciliation_evidence.is_none_or(|d| d.as_bytes() == &[0; 32])
                {
                    return Err(PolicyError::InvalidTransition);
                }
                Self::Cancelled
            }
            TaskEvent::Reconciled { evidence_digest }
            | TaskEvent::ReconciledToPausedDependency { evidence_digest } => {
                if *self != Self::ReconcileNeeded
                    || evidence_digest.as_bytes() == &[0; 32]
                    || has_open_ambiguous_actions
                {
                    return Err(PolicyError::InvalidTransition);
                }
                if matches!(event, TaskEvent::Reconciled { .. }) {
                    Self::Running
                } else {
                    Self::PausedDependency
                }
            }
        };
        if has_open_ambiguous_actions
            && matches!(next, Self::Cancelled | Self::Succeeded | Self::Failed)
        {
            return Err(PolicyError::AmbiguousActionOpen);
        }
        if *self == Self::ReconcileNeeded
            && !matches!(
                event,
                TaskEvent::Reconciled { .. }
                    | TaskEvent::ReconciledToPausedDependency { .. }
                    | TaskEvent::Cancel { .. }
            )
        {
            return Err(PolicyError::InvalidTransition);
        }
        if !self.can_transition_to(next) {
            return Err(PolicyError::InvalidTransition);
        }
        *self = next;
        Ok(())
    }
}
/// OAGS v1 states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionAttemptState {
    /// Proposed.
    Proposed,
    /// Approval Pending.
    ApprovalPending,
    /// Ready.
    Ready,
    /// Intent Recorded.
    IntentRecorded,
    /// Dispatching.
    Dispatching,
    /// Acknowledged.
    Acknowledged,
    /// Reconcile Needed.
    ReconcileNeeded,
    /// Known No Effect.
    KnownNoEffect,
    /// Succeeded.
    Succeeded,
    /// Failed.
    Failed,
    /// Denied.
    Denied,
    /// Cancelled.
    Cancelled,
}

impl ActionAttemptState {
    /// OAGS state identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::ApprovalPending => "approval_pending",
            Self::Ready => "ready",
            Self::IntentRecorded => "intent_recorded",
            Self::Dispatching => "dispatching",
            Self::Acknowledged => "acknowledged",
            Self::ReconcileNeeded => "reconcile_needed",
            Self::KnownNoEffect => "known_no_effect",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
        }
    }
    /// Check the edge. The caller must commit any required evidence first.
    pub fn can_transition_to(self, next: Self) -> bool {
        use ActionAttemptState::*;
        matches!(
            (self, next),
            (Proposed, ApprovalPending | Ready | Denied | Cancelled)
                | (ApprovalPending, Ready | Denied | Cancelled)
                | (Ready, IntentRecorded | Denied | Cancelled)
                | (
                    IntentRecorded,
                    Dispatching | Denied | Cancelled | ReconcileNeeded
                )
                | (Dispatching, Acknowledged | ReconcileNeeded)
                | (Acknowledged, Succeeded | Failed | ReconcileNeeded)
                | (ReconcileNeeded, Succeeded | Failed | KnownNoEffect)
                | (KnownNoEffect, Ready | ApprovalPending)
        )
    }
    /// Apply an event atomically. Reject invalid events without changing state.
    pub fn apply_action_event(&mut self, event: ActionEvent) -> Result<(), PolicyError> {
        let next = match event {
            ActionEvent::RequestApproval => Self::ApprovalPending,
            ActionEvent::Ready => Self::Ready,
            ActionEvent::RecordIntent => Self::IntentRecorded,
            ActionEvent::StartDispatch => Self::Dispatching,
            ActionEvent::Acknowledge => Self::Acknowledged,
            ActionEvent::RequireReconciliation => Self::ReconcileNeeded,
            ActionEvent::ConfirmNoEffect => Self::KnownNoEffect,
            ActionEvent::Succeed => Self::Succeeded,
            ActionEvent::Fail => Self::Failed,
            ActionEvent::Deny => Self::Denied,
            ActionEvent::Cancel => Self::Cancelled,
            ActionEvent::RestoreDetected
                if matches!(
                    self,
                    Self::IntentRecorded | Self::Dispatching | Self::Acknowledged
                ) =>
            {
                Self::ReconcileNeeded
            }
            ActionEvent::RestoreDetected => return Err(PolicyError::InvalidTransition),
        };
        if *self == Self::IntentRecorded
            && next == Self::ReconcileNeeded
            && event != ActionEvent::RestoreDetected
        {
            return Err(PolicyError::InvalidTransition);
        }
        if !self.can_transition_to(next) {
            return Err(PolicyError::InvalidTransition);
        }
        *self = next;
        Ok(())
    }
}

/// Events accepted by the task state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskEvent {
    /// Enter the Ready state.
    Prepare,
    /// Enter the Running state.
    Run,
    /// Enter the PausedApproval state.
    PauseApproval,
    /// Enter the PausedDependency state.
    PauseDependency,
    /// Enter the ReconcileNeeded state.
    RequireReconciliation,
    /// Enter the Succeeded state.
    Succeed,
    /// Enter the Failed state.
    Fail,
    /// Enter the Cancelled state.
    Cancel {
        /// Required when cancelling from ReconcileNeeded.
        reconciliation_evidence: Option<neuronedge_os_types::Sha256Digest>,
    },
    /// Wait for a dependency after reconciliation.
    ReconciledToPausedDependency {
        /// Digest of the verified evidence.
        evidence_digest: neuronedge_os_types::Sha256Digest,
    },
    /// Resume only after authenticated reconciliation.
    Reconciled {
        /// Digest of the verified evidence.
        evidence_digest: neuronedge_os_types::Sha256Digest,
    },
}

/// Events accepted by the action state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionEvent {
    /// Enter the ApprovalPending state.
    RequestApproval,
    /// Enter the Ready state.
    Ready,
    /// Enter the IntentRecorded state.
    RecordIntent,
    /// Enter the Dispatching state.
    StartDispatch,
    /// Enter the Acknowledged state.
    Acknowledge,
    /// Enter the ReconcileNeeded state.
    RequireReconciliation,
    /// Enter the KnownNoEffect state.
    ConfirmNoEffect,
    /// Enter the Succeeded state.
    Succeed,
    /// Enter the Failed state.
    Fail,
    /// Enter the Denied state.
    Deny,
    /// Enter the Cancelled state.
    Cancel,
    /// An in-flight operation was restored.
    RestoreDetected,
}
