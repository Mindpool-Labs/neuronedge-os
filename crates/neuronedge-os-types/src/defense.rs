use crate::{canonical::object, CanonicalValue, Error, Sha256Digest};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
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

/// Source of potentially untrusted input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaintClass {
    /// Content from the web.
    UntrustedWeb,
    /// Content from a repository.
    UntrustedRepoContent,
    /// Input from an external feed.
    UntrustedExternalFeed,
    /// Output from a tool.
    UntrustedToolOutput,
    /// Artifact from another session.
    CrossSessionArtifact,
}

impl Serialize for TaintClass {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.wire())
    }
}

impl<'de> Deserialize<'de> for TaintClass {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl TaintClass {
    /// All classes in declaration order. Canonical sets use wire string order.
    pub const ALL: [Self; 5] = [
        Self::UntrustedWeb,
        Self::UntrustedRepoContent,
        Self::UntrustedExternalFeed,
        Self::UntrustedToolOutput,
        Self::CrossSessionArtifact,
    ];

    /// Return the exact wire value.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::UntrustedWeb => "untrusted_web",
            Self::UntrustedRepoContent => "untrusted_repo_content",
            Self::UntrustedExternalFeed => "untrusted_external_feed",
            Self::UntrustedToolOutput => "untrusted_tool_output",
            Self::CrossSessionArtifact => "cross_session_artifact",
        }
    }

    /// Parse an exact wire value.
    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|class| class.wire() == s)
            .ok_or(Error::Invalid)
    }

    /// Treat unclassified external input as untrusted.
    pub const fn default_unknown_source() -> Self {
        Self::UntrustedExternalFeed
    }
}

/// Domain for canonical taint sets.
pub const TAINT_SET_DIGEST_DOMAIN: &str = "neuronedge-os.taint-set.v1";
/// Domain for canonical defense policies.
pub const DEFENSE_POLICY_DIGEST_DOMAIN: &str = "neuronedge-os.defense-policy.v1";
/// Lowest permitted freeze threshold.
pub const MIN_FRICTION_FREEZE_THRESHOLD: u32 = 10;
/// Freeze threshold for the strict default policy.
pub const DEFAULT_FRICTION_FREEZE_THRESHOLD: u32 = 25;
/// Highest permitted freeze threshold.
pub const MAX_FRICTION_FREEZE_THRESHOLD: u32 = 10_000;

/// SHA-256 digest of a canonical taint set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaintSetDigest(Sha256Digest);

/// SHA-256 digest of a canonical defense policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefensePolicyDigest(Sha256Digest);

macro_rules! impl_oags_digest {
    ($ty:ident) => {
        impl $ty {
            /// Wrap a SHA-256 digest.
            pub const fn from_digest(digest: Sha256Digest) -> Self {
                Self(digest)
            }

            /// Wrap the raw SHA-256 output.
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(Sha256Digest::from_bytes(bytes))
            }

            /// Borrow the SHA-256 digest.
            pub const fn as_digest(&self) -> &Sha256Digest {
                &self.0
            }

            /// Borrow the raw SHA-256 output.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }

            /// Encode the digest in OAGS format.
            pub fn to_oags_string(&self) -> String {
                self.0.to_oags_string()
            }

            /// Require the OAGS prefix and 64 lowercase hexadecimal digits.
            pub fn parse_oags(s: &str) -> Result<Self, Error> {
                Sha256Digest::parse_oags(s).map(Self)
            }
        }

        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_oags_string())
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::parse_oags(&String::deserialize(deserializer)?)
                    .map_err(serde::de::Error::custom)
            }
        }

        impl From<$ty> for CanonicalValue {
            fn from(digest: $ty) -> Self {
                digest.0.into()
            }
        }
    };
}

impl_oags_digest!(TaintSetDigest);
impl_oags_digest!(DefensePolicyDigest);

fn canonical_classes<'a>(classes: impl IntoIterator<Item = &'a TaintClass>) -> CanonicalValue {
    let names: BTreeSet<&'static str> = classes.into_iter().map(|class| class.wire()).collect();
    CanonicalValue::Array(names.into_iter().map(CanonicalValue::from).collect())
}

impl TaintSetDigest {
    /// Encode unique classes in lexicographic wire order as canonical JSON.
    pub fn canonical_bytes(classes: &[TaintClass]) -> Result<Vec<u8>, Error> {
        object([
            ("domain", TAINT_SET_DIGEST_DOMAIN.into()),
            ("schema_version", 1u64.into()),
            ("taint_classes", canonical_classes(classes)),
        ])
        .canonical_bytes()
    }

    /// Hash the canonical set with the supplied SHA-256 function.
    pub fn compute<F>(classes: &[TaintClass], hash: F) -> Result<Self, Error>
    where
        F: FnOnce(&[u8]) -> [u8; 32],
    {
        Ok(Self::from_bytes(hash(&Self::canonical_bytes(classes)?)))
    }
}

/// Defense settings. Validate after direct changes to public fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefensePolicyV1 {
    /// Policy schema version. Must be one.
    pub schema_version: u32,
    /// Enable the placeholder tripwire.
    pub placeholder_tripwire_enabled: bool,
    /// Apply the placeholder tripwire to the inference relay.
    pub placeholder_tripwire_inference_relay: bool,
    /// Input classes that require additional approval.
    pub taint_step_up_classes: BTreeSet<TaintClass>,
    /// Enable the friction engine.
    pub friction_engine_enabled: bool,
    /// Friction score at which the session freezes.
    pub friction_freeze_threshold: u32,
    /// Inspect requests before approval.
    pub pre_approval_inspector_enabled: bool,
}

impl Serialize for DefensePolicyV1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        self.validate().map_err(serde::ser::Error::custom)?;
        let mut s = serializer.serialize_struct("DefensePolicyV1", 7)?;
        s.serialize_field("schema_version", &self.schema_version)?;
        s.serialize_field(
            "placeholder_tripwire_enabled",
            &self.placeholder_tripwire_enabled,
        )?;
        s.serialize_field(
            "placeholder_tripwire_inference_relay",
            &self.placeholder_tripwire_inference_relay,
        )?;
        s.serialize_field("taint_step_up_classes", &self.taint_step_up_classes)?;
        s.serialize_field("friction_engine_enabled", &self.friction_engine_enabled)?;
        s.serialize_field("friction_freeze_threshold", &self.friction_freeze_threshold)?;
        s.serialize_field(
            "pre_approval_inspector_enabled",
            &self.pre_approval_inspector_enabled,
        )?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for DefensePolicyV1 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{self, MapAccess, Visitor};

        struct PolicyVisitor;

        impl<'de> Visitor<'de> for PolicyVisitor {
            type Value = DefensePolicyV1;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a defense policy JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut schema_version: Option<u32> = None;
                let mut placeholder_tripwire_enabled: Option<bool> = None;
                let mut placeholder_tripwire_inference_relay: Option<bool> = None;
                let mut taint_step_up_classes: Option<Vec<TaintClass>> = None;
                let mut friction_engine_enabled: Option<bool> = None;
                let mut friction_freeze_threshold: Option<u32> = None;
                let mut pre_approval_inspector_enabled: Option<bool> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "schema_version" => {
                            if schema_version.replace(map.next_value()?).is_some() {
                                return Err(de::Error::duplicate_field("schema_version"));
                            }
                        }
                        "placeholder_tripwire_enabled" => {
                            if placeholder_tripwire_enabled
                                .replace(map.next_value()?)
                                .is_some()
                            {
                                return Err(de::Error::duplicate_field(
                                    "placeholder_tripwire_enabled",
                                ));
                            }
                        }
                        "placeholder_tripwire_inference_relay" => {
                            if placeholder_tripwire_inference_relay
                                .replace(map.next_value()?)
                                .is_some()
                            {
                                return Err(de::Error::duplicate_field(
                                    "placeholder_tripwire_inference_relay",
                                ));
                            }
                        }
                        "taint_step_up_classes" => {
                            if taint_step_up_classes.replace(map.next_value()?).is_some() {
                                return Err(de::Error::duplicate_field("taint_step_up_classes"));
                            }
                        }
                        "friction_engine_enabled" => {
                            if friction_engine_enabled.replace(map.next_value()?).is_some() {
                                return Err(de::Error::duplicate_field("friction_engine_enabled"));
                            }
                        }
                        "friction_freeze_threshold" => {
                            if friction_freeze_threshold
                                .replace(map.next_value()?)
                                .is_some()
                            {
                                return Err(de::Error::duplicate_field(
                                    "friction_freeze_threshold",
                                ));
                            }
                        }
                        "pre_approval_inspector_enabled" => {
                            if pre_approval_inspector_enabled
                                .replace(map.next_value()?)
                                .is_some()
                            {
                                return Err(de::Error::duplicate_field(
                                    "pre_approval_inspector_enabled",
                                ));
                            }
                        }
                        _ => return Err(de::Error::custom("unknown defense policy field")),
                    }
                }

                let raw_classes = taint_step_up_classes
                    .ok_or_else(|| de::Error::missing_field("taint_step_up_classes"))?;
                let mut deduped = BTreeSet::new();
                for class in raw_classes {
                    if !deduped.insert(class) {
                        return Err(de::Error::custom(Error::Duplicate));
                    }
                }

                let policy = DefensePolicyV1 {
                    schema_version: schema_version
                        .ok_or_else(|| de::Error::missing_field("schema_version"))?,
                    placeholder_tripwire_enabled: placeholder_tripwire_enabled
                        .ok_or_else(|| de::Error::missing_field("placeholder_tripwire_enabled"))?,
                    placeholder_tripwire_inference_relay: placeholder_tripwire_inference_relay
                        .ok_or_else(|| {
                            de::Error::missing_field("placeholder_tripwire_inference_relay")
                        })?,
                    taint_step_up_classes: deduped,
                    friction_engine_enabled: friction_engine_enabled
                        .ok_or_else(|| de::Error::missing_field("friction_engine_enabled"))?,
                    friction_freeze_threshold: friction_freeze_threshold
                        .ok_or_else(|| de::Error::missing_field("friction_freeze_threshold"))?,
                    pre_approval_inspector_enabled: pre_approval_inspector_enabled.ok_or_else(
                        || de::Error::missing_field("pre_approval_inspector_enabled"),
                    )?,
                };
                policy.validate().map_err(de::Error::custom)?;
                Ok(policy)
            }
        }

        deserializer.deserialize_map(PolicyVisitor)
    }
}

impl DefensePolicyV1 {
    /// Enable all controls and require additional approval for every taint class.
    pub fn strict_default() -> Self {
        Self {
            schema_version: 1,
            placeholder_tripwire_enabled: true,
            placeholder_tripwire_inference_relay: true,
            taint_step_up_classes: TaintClass::ALL.into_iter().collect(),
            friction_engine_enabled: true,
            friction_freeze_threshold: DEFAULT_FRICTION_FREEZE_THRESHOLD,
            pre_approval_inspector_enabled: true,
        }
    }

    /// Check the schema, freeze threshold, and tripwire dependency.
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema_version != 1 {
            return Err(Error::Invalid);
        }
        if !(MIN_FRICTION_FREEZE_THRESHOLD..=MAX_FRICTION_FREEZE_THRESHOLD)
            .contains(&self.friction_freeze_threshold)
        {
            return Err(Error::Limit);
        }
        if !self.placeholder_tripwire_enabled && self.placeholder_tripwire_inference_relay {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Return true if either policy is invalid or any protection weakens, even when another gets stronger.
    pub fn is_relaxation_from(&self, current: &Self) -> bool {
        if self.validate().is_err() || current.validate().is_err() {
            return true;
        }
        (current.placeholder_tripwire_enabled && !self.placeholder_tripwire_enabled)
            || (current.placeholder_tripwire_inference_relay
                && !self.placeholder_tripwire_inference_relay)
            || !current
                .taint_step_up_classes
                .is_subset(&self.taint_step_up_classes)
            || (current.friction_engine_enabled && !self.friction_engine_enabled)
            || self.friction_freeze_threshold > current.friction_freeze_threshold
            || (current.pre_approval_inspector_enabled && !self.pre_approval_inspector_enabled)
    }

    /// Return true only when both policies are valid and no protection weakens.
    pub fn is_tightening_from(&self, current: &Self) -> bool {
        !self.is_relaxation_from(current) && self != current
    }

    /// Validate and encode the policy as canonical JSON in the policy domain.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        object([
            ("domain", DEFENSE_POLICY_DIGEST_DOMAIN.into()),
            (
                "friction_engine_enabled",
                self.friction_engine_enabled.into(),
            ),
            (
                "friction_freeze_threshold",
                u64::from(self.friction_freeze_threshold).into(),
            ),
            (
                "placeholder_tripwire_enabled",
                self.placeholder_tripwire_enabled.into(),
            ),
            (
                "placeholder_tripwire_inference_relay",
                self.placeholder_tripwire_inference_relay.into(),
            ),
            (
                "pre_approval_inspector_enabled",
                self.pre_approval_inspector_enabled.into(),
            ),
            ("schema_version", u64::from(self.schema_version).into()),
            (
                "taint_step_up_classes",
                canonical_classes(&self.taint_step_up_classes),
            ),
        ])
        .canonical_bytes()
    }

    /// Validate and hash the canonical policy with the supplied SHA-256 function.
    pub fn digest<F>(&self, hash: F) -> Result<DefensePolicyDigest, Error>
    where
        F: FnOnce(&[u8]) -> [u8; 32],
    {
        Ok(DefensePolicyDigest::from_bytes(hash(
            &self.canonical_bytes()?,
        )))
    }
}
