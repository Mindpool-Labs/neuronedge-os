//! Side-effect fixtures for the runtime's change-review workflow.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use task_runtime_adapters::traits::{
    ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret,
};

pub const TARGET: &str = "https://changes.example.com/group/project/42";
pub const METHODS: [&str; 3] = ["label", "publish", "merge"];

#[derive(Default)]
pub struct Effects(pub AtomicUsize);
#[async_trait::async_trait]
impl ActionAdapter for Effects {
    fn id(&self) -> &str {
        "merge_change"
    }
    fn version(&self) -> &str {
        "1"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::ActionResolve, Capability::ActionDispatch])
    }
    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        let method = raw["operation"].as_str().unwrap_or("merge");
        if !METHODS.contains(&method) {
            return Err(ReasonCode::InputAmbiguous);
        }
        Ok(ResolvedAction {
            method: method.into(),
            normalized_target: TARGET.into(),
            parameters: raw.as_object().ok_or(ReasonCode::InputAmbiguous)?.clone(),
            display_safe: true,
            action_schema_version: task_runtime_core::schema::SchemaVersion { major: 1, minor: 0 },
        })
    }
    async fn dispatch(
        &self,
        _: &ResolvedAction,
        _: &Id,
        _: &Id,
        _: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(DispatchError::NotSent(ReasonCode::PreDispatchCheckDenied))
    }
}
