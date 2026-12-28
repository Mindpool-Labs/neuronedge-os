use crate::Error;
use serde::{Deserialize, Serialize};

/// Current containment state for a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentDisposition {
    /// The session is draining.
    Draining,
    /// The session is contained.
    Contained,
}

impl ContainmentDisposition {
    /// Return the exact wire value.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Draining => "draining",
            Self::Contained => "contained",
        }
    }

    /// Parse an exact wire value.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "draining" => Ok(Self::Draining),
            "contained" => Ok(Self::Contained),
            _ => Err(Error::Invalid),
        }
    }
}

/// Kind of defense event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseEventKind {
    /// A session entered containment.
    SessionContained,
    /// A canary was tripped.
    CanaryTripped,
    /// Taint was escalated.
    TaintEscalated,
    /// Friction caused a freeze.
    FrictionFreeze,
    /// Defense policy changed.
    DefensePolicyChanged,
}

impl DefenseEventKind {
    /// Return the exact wire value.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::SessionContained => "session_contained",
            Self::CanaryTripped => "canary_tripped",
            Self::TaintEscalated => "taint_escalated",
            Self::FrictionFreeze => "friction_freeze",
            Self::DefensePolicyChanged => "defense_policy_changed",
        }
    }

    /// Parse an exact wire value.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "session_contained" => Ok(Self::SessionContained),
            "canary_tripped" => Ok(Self::CanaryTripped),
            "taint_escalated" => Ok(Self::TaintEscalated),
            "friction_freeze" => Ok(Self::FrictionFreeze),
            "defense_policy_changed" => Ok(Self::DefensePolicyChanged),
            _ => Err(Error::Invalid),
        }
    }
}

/// Severity of a defense event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseSeverity {
    /// Informational event.
    Info,
    /// Low severity event.
    Low,
    /// Medium severity event.
    Medium,
    /// High severity event.
    High,
    /// Critical severity event.
    Critical,
}

impl DefenseSeverity {
    /// Return the exact wire value.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parse an exact wire value.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(Error::Invalid),
        }
    }
}

/// Operator-facing error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorErrorCode {
    /// The session is contained.
    SessionContained,
    /// The inspection is stale.
    StaleInspection,
    /// A checkpoint is not available.
    CheckpointUnavailable,
    /// The capability is not supported.
    UnsupportedCapability,
}

impl OperatorErrorCode {
    /// Return the exact wire value.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::SessionContained => "session_contained",
            Self::StaleInspection => "stale_inspection",
            Self::CheckpointUnavailable => "checkpoint_unavailable",
            Self::UnsupportedCapability => "unsupported_capability",
        }
    }

    /// Parse an exact wire value.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "session_contained" => Ok(Self::SessionContained),
            "stale_inspection" => Ok(Self::StaleInspection),
            "checkpoint_unavailable" => Ok(Self::CheckpointUnavailable),
            "unsupported_capability" => Ok(Self::UnsupportedCapability),
            _ => Err(Error::Invalid),
        }
    }
}
