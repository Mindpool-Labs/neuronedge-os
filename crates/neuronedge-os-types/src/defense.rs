use crate::{canonical::object, CanonicalValue, Error, Sha256Digest};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

/// Current containment state for a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// A bounded observation session started.
    SinkholeEngaged,
    /// A bounded observation session ended.
    SinkholeClosed,
    /// A fleet revocation was applied.
    FleetRevocationApplied,
    /// Conflicting revocation directives were observed.
    RevocationEquivocation,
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
            Self::SinkholeEngaged => "sinkhole_engaged",
            Self::SinkholeClosed => "sinkhole_closed",
            Self::FleetRevocationApplied => "fleet_revocation_applied",
            Self::RevocationEquivocation => "revocation_equivocation",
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
            "sinkhole_engaged" => Ok(Self::SinkholeEngaged),
            "sinkhole_closed" => Ok(Self::SinkholeClosed),
            "fleet_revocation_applied" => Ok(Self::FleetRevocationApplied),
            "revocation_equivocation" => Ok(Self::RevocationEquivocation),
            _ => Err(Error::Invalid),
        }
    }
}

/// Severity of a defense event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorErrorCode {
    /// The session is contained.
    SessionContained,
    /// The inspection is stale.
    StaleInspection,
    /// A checkpoint is not available.
    CheckpointUnavailable,
    /// The capability is not supported.
    UnsupportedCapability,
    /// The directive was issued too far in the future.
    RevocationFutureClockSkew,
    /// The directive has expired.
    RevocationExpired,
    /// The advisory summary is unavailable.
    AdvisoryUnavailable,
}

impl OperatorErrorCode {
    /// Return the exact wire value.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::SessionContained => "session_contained",
            Self::StaleInspection => "stale_inspection",
            Self::CheckpointUnavailable => "checkpoint_unavailable",
            Self::UnsupportedCapability => "unsupported_capability",
            Self::RevocationFutureClockSkew => "revocation_future_clock_skew",
            Self::RevocationExpired => "revocation_expired",
            Self::AdvisoryUnavailable => "advisory_unavailable",
        }
    }

    /// Parse an exact wire value.
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "session_contained" => Ok(Self::SessionContained),
            "stale_inspection" => Ok(Self::StaleInspection),
            "checkpoint_unavailable" => Ok(Self::CheckpointUnavailable),
            "unsupported_capability" => Ok(Self::UnsupportedCapability),
            "revocation_future_clock_skew" => Ok(Self::RevocationFutureClockSkew),
            "revocation_expired" => Ok(Self::RevocationExpired),
            "advisory_unavailable" => Ok(Self::AdvisoryUnavailable),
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

macro_rules! string_serde {
    ($ty:ident) => {
        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.wire())
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }
    };
}
pub(crate) use string_serde;
string_serde!(ContainmentDisposition);
string_serde!(DefenseEventKind);
string_serde!(DefenseSeverity);
string_serde!(OperatorErrorCode);
string_serde!(TaintClass);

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
                digest.to_oags_string().into()
            }
        }
    };
}

pub(crate) use impl_oags_digest;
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

/// Version of the ATLAS technique catalog.
pub const ATLAS_CATALOG_VERSION: &str = "v6-2026.07";
/// OCSF detection finding class.
pub const OCSF_DETECTION_FINDING_CLASS_UID: u32 = 2004;
/// Maximum raw and canonical size of a finding in bytes.
pub const MAX_DEFENSE_FINDING_BYTES: usize = 4096;

macro_rules! wire_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($(#[$doc:meta])* $variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$doc])* $variant),+ }
        impl $name {
            /// All supported values in declaration order.
            pub const ALL: [Self; [$($wire),+].len()] = [$(Self::$variant),+];
            /// Return the exact wire value.
            pub const fn wire(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }
            /// Parse an exact wire value.
            pub fn parse(s: &str) -> Result<Self, Error> {
                match s { $($wire => Ok(Self::$variant),)+ _ => Err(Error::Invalid) }
            }
        }
        $crate::defense::string_serde!($name);
    };
}
pub(crate) use wire_enum;

wire_enum! {
    /// Signals that increase session friction.
    pub enum FrictionSignalKind {
        /// A request targeted a denied destination.
        DeniedTargetProbe => "denied_target_probe",
        /// A redirect left the pinned destination.
        RedirectPinEscape => "redirect_pin_escape",
        /// A request tried to echo a placeholder.
        PlaceholderEchoAttempt => "placeholder_echo_attempt",
        /// An action changed after approval.
        PostApprovalMutation => "post_approval_mutation",
        /// A request tested a location or speed limit.
        GeofenceOrSpeedProbe => "geofence_or_speed_probe",
        /// Outbound data showed an entropy spike.
        EgressEntropySpike => "egress_entropy_spike",
        /// Tainted input reached a side effect.
        TaintToSideEffectEscalation => "taint_to_side_effect_escalation",
    }
}
impl FrictionSignalKind {
    /// Default score increase for one signal.
    pub const fn default_weight(&self) -> u32 {
        match self {
            Self::DeniedTargetProbe => 3,
            Self::RedirectPinEscape | Self::GeofenceOrSpeedProbe => 5,
            Self::PlaceholderEchoAttempt => 6,
            Self::PostApprovalMutation => 8,
            Self::EgressEntropySpike | Self::TaintToSideEffectEscalation => 4,
        }
    }
}

wire_enum! {
    /// Supported ATLAS technique identifiers.
    pub enum AtlasTtpId {
        /// AML.T0051.001
        AmlT0051001 => "AML.T0051.001",
        /// AML.T0086
        AmlT0086 => "AML.T0086",
        /// AML.T0084
        AmlT0084 => "AML.T0084",
        /// AML.T0054
        AmlT0054 => "AML.T0054",
        /// AML.T0085.001
        AmlT0085001 => "AML.T0085.001",
    }
}

impl DefenseEventKind {
    /// Default technique for events that require an ATLAS identifier.
    pub const fn default_atlas_ttp(self) -> Option<AtlasTtpId> {
        match self {
            Self::CanaryTripped => Some(AtlasTtpId::AmlT0086),
            Self::TaintEscalated => Some(AtlasTtpId::AmlT0051001),
            Self::FrictionFreeze | Self::SinkholeEngaged | Self::SinkholeClosed => {
                Some(AtlasTtpId::AmlT0084)
            }
            Self::SessionContained
            | Self::DefensePolicyChanged
            | Self::FleetRevocationApplied
            | Self::RevocationEquivocation => None,
        }
    }
}
impl DefenseSeverity {
    /// OCSF severity identifier.
    pub const fn ocsf_severity_id(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }
}

// Read sets incrementally so repeated entries cannot inflate the allocation.
pub(crate) struct UniqueSet<T>(pub BTreeSet<T>);
impl<'de, T: Ord + Deserialize<'de>> Deserialize<'de> for UniqueSet<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct SetVisitor<T>(core::marker::PhantomData<T>);
        impl<'de, T: Ord + Deserialize<'de>> serde::de::Visitor<'de> for SetVisitor<T> {
            type Value = UniqueSet<T>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("an array of unique values")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut set = BTreeSet::new();
                while let Some(value) = seq.next_element()? {
                    if !set.insert(value) {
                        return Err(serde::de::Error::custom(Error::Duplicate));
                    }
                }
                Ok(UniqueSet(set))
            }
        }
        d.deserialize_seq(SetVisitor(core::marker::PhantomData))
    }
}

// Both records use one raw digest, one unique set and optional fields that
// must be absent when unset. Only accept maps, even in positional formats.
macro_rules! record_serde {
    ($ty:ident, fields: [$($field:ident),+], digest: $digest:ident,
     set: $set:ident, optional: [$($opt:ident),*]) => {
        impl Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;
                self.validate().map_err(serde::ser::Error::custom)?;
                let mut map = s.serialize_map(None)?;
                $(map.serialize_entry(stringify!($field), &self.$field)?;)+
                map.serialize_entry(stringify!($digest), &self.$digest.to_oags_string())?;
                map.serialize_entry(stringify!($set), &self.$set)?;
                $(
                    if let Some(v) = &self.$opt {
                        map.serialize_entry(stringify!($opt), v)?;
                    }
                )*
                map.end()
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                use serde::de::{self, MapAccess, Visitor};
                struct RecordVisitor;
                impl<'de> Visitor<'de> for RecordVisitor {
                    type Value = $ty;

                    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                        f.write_str(concat!(stringify!($ty), " object"))
                    }

                    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<$ty, A::Error> {
                        $(let mut $field = None;)+
                        $(let mut $opt = None;)*
                        let mut $digest = None;
                        let mut $set = None;
                        while let Some(key) = map.next_key::<String>()? {
                            let duplicate = match key.as_str() {
                                $(stringify!($field) => $field.replace(map.next_value()?).is_some(),)+
                                $(stringify!($opt) => $opt.replace(map.next_value()?).is_some(),)*
                                stringify!($digest) => {
                                    let raw = map.next_value::<String>()?;
                                    let hash = Sha256Digest::parse_oags(&raw).map_err(de::Error::custom)?;
                                    $digest.replace(hash).is_some()
                                }
                                stringify!($set) => {
                                    let entries = map.next_value::<$crate::defense::UniqueSet<_>>()?;
                                    $set.replace(entries.0).is_some()
                                }
                                _ => return Err(de::Error::custom("unknown field")),
                            };
                            if duplicate {
                                return Err(de::Error::custom(Error::Duplicate));
                            }
                        }
                        let record = $ty {
                            $($field: $field.ok_or_else(|| de::Error::missing_field(stringify!($field)))?,)+
                            $digest: $digest.ok_or_else(|| de::Error::missing_field(stringify!($digest)))?,
                            $set: $set.ok_or_else(|| de::Error::missing_field(stringify!($set)))?,
                            $($opt,)*
                        };
                        record.validate().map_err(de::Error::custom)?;
                        Ok(record)
                    }
                }
                d.deserialize_map(RecordVisitor)
            }
        }
    };
}
pub(crate) use record_serde;

/// A receipt-backed detection finding with no free-form action content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefenseFindingV1 {
    /// Finding schema version.
    pub schema_version: u8,
    /// Locally assigned event identifier.
    pub event_id: crate::DefenseEventId,
    /// One-based receipt sequence number.
    pub receipt_seq: u64,
    /// Digest of the associated receipt.
    pub receipt_hash: Sha256Digest,
    /// Event time in milliseconds since the Unix epoch.
    pub occurred_at_ms: crate::TimestampMs,
    /// Local session that produced the event.
    pub local_session_id: crate::SessionId,
    /// Coordinator unit, if applicable.
    pub coordinator_unit_id: Option<String>,
    /// OCSF detection finding class.
    pub ocsf_class_uid: u32,
    /// OCSF severity from one to six.
    pub severity_id: u8,
    /// Event category.
    pub kind: DefenseEventKind,
    /// ATLAS catalog version.
    pub atlas_version: String,
    /// Associated technique, when applicable.
    pub atlas_ttp_id: Option<AtlasTtpId>,
    /// Session friction score at event time.
    pub friction_score: u64,
    /// Sources of taint in the session.
    pub taint_classes: BTreeSet<TaintClass>,
    /// Session containment state, if applicable.
    pub containment_disposition: Option<ContainmentDisposition>,
}
record_serde!(
    DefenseFindingV1,
    fields: [schema_version, event_id, receipt_seq, occurred_at_ms, local_session_id,
             ocsf_class_uid, severity_id, kind, atlas_version, friction_score],
    digest: receipt_hash,
    set: taint_classes,
    optional: [coordinator_unit_id, atlas_ttp_id, containment_disposition]
);

impl DefenseFindingV1 {
    /// Reject oversized input before decoding a finding.
    pub fn check_raw_len(bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > MAX_DEFENSE_FINDING_BYTES {
            Err(Error::Limit)
        } else {
            Ok(())
        }
    }

    /// Check the wire size before allocating or validating JSON fields.
    pub fn from_json_bytes_bounded(bytes: &[u8]) -> Result<Self, Error> {
        Self::check_raw_len(bytes)?;
        serde_json::from_slice(bytes).map_err(|_| Error::Invalid)
    }

    fn valid_kind(&self) -> bool {
        use AtlasTtpId::*;
        match self.kind {
            DefenseEventKind::SessionContained => self.containment_disposition.is_some(),
            DefenseEventKind::CanaryTripped => {
                matches!(self.atlas_ttp_id, Some(AmlT0086 | AmlT0085001))
            }
            DefenseEventKind::TaintEscalated => {
                !self.taint_classes.is_empty()
                    && matches!(self.atlas_ttp_id, Some(AmlT0051001 | AmlT0054))
            }
            DefenseEventKind::FrictionFreeze => {
                matches!(self.atlas_ttp_id, Some(AmlT0084 | AmlT0054))
            }
            DefenseEventKind::DefensePolicyChanged
            | DefenseEventKind::SinkholeEngaged
            | DefenseEventKind::SinkholeClosed => true,
            DefenseEventKind::FleetRevocationApplied | DefenseEventKind::RevocationEquivocation => {
                false
            }
        }
    }

    /// Check the fields and the canonical size limit.
    pub fn validate(&self) -> Result<(), Error> {
        self.canonical_bytes().map(drop)
    }
    /// Validate and encode a finding, omitting absent fields.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.schema_version != 1
            || self.receipt_seq == 0
            || self.occurred_at_ms.get() == 0
            || self.ocsf_class_uid != OCSF_DETECTION_FINDING_CLASS_UID
            || !(1..=6).contains(&self.severity_id)
            || self.atlas_version != ATLAS_CATALOG_VERSION
            || !self.valid_kind()
        {
            return Err(Error::Invalid);
        }
        let mut fields: Vec<(String, CanonicalValue)> = alloc::vec![
            (
                "schema_version".into(),
                u64::from(self.schema_version).into()
            ),
            ("event_id".into(), self.event_id.as_str().into()),
            ("receipt_seq".into(), self.receipt_seq.into()),
            ("receipt_hash".into(), self.receipt_hash.into()),
            ("occurred_at_ms".into(), self.occurred_at_ms.get().into()),
            (
                "local_session_id".into(),
                self.local_session_id.as_str().into()
            ),
            (
                "ocsf_class_uid".into(),
                u64::from(self.ocsf_class_uid).into()
            ),
            ("severity_id".into(), u64::from(self.severity_id).into()),
            ("kind".into(), self.kind.wire().into()),
            ("atlas_version".into(), (&self.atlas_version).into()),
            ("friction_score".into(), self.friction_score.into()),
            (
                "taint_classes".into(),
                canonical_classes(&self.taint_classes)
            ),
        ];
        if let Some(id) = &self.coordinator_unit_id {
            if !(1..=128).contains(&id.len())
                || id.contains("..")
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            {
                return Err(Error::Invalid);
            }
            fields.push(("coordinator_unit_id".into(), id.into()));
        }
        if let Some(id) = self.atlas_ttp_id {
            fields.push(("atlas_ttp_id".into(), id.wire().into()));
        }
        if let Some(state) = self.containment_disposition {
            fields.push(("containment_disposition".into(), state.wire().into()));
        }
        let bytes = CanonicalValue::Object(fields).canonical_bytes()?;
        if bytes.len() > MAX_DEFENSE_FINDING_BYTES {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
}

/// Domain separator for signed fleet directives.
pub const REVOCATION_DIRECTIVE_DOMAIN: &[u8] = b"neuronedge-os.revocation-directive.v1\0";
/// Shortest permitted directive lifetime.
pub const MIN_REVOCATION_TTL_MS: u64 = 60_000;
/// Longest permitted directive lifetime.
pub const MAX_REVOCATION_TTL_MS: u64 = 604_800_000;
/// Clock tolerance for relay delivery.
pub const REVOCATION_CLOCK_SKEW_MS: u64 = 30_000;
/// Future clock tolerance for offline import.
pub const OFFLINE_REVOCATION_FUTURE_SKEW_MS: u64 = 300_000;
/// Largest permitted epoch increase at publication.
pub const MAX_REVOCATION_EPOCH_STEP: u64 = 1_000;
/// Maximum active directives for one tenant.
pub const MAX_ACTIVE_UNEXPIRED_DIRECTIVES_PER_TENANT: usize = 100;
/// Largest safe integer in JavaScript.
pub const MAX_SAFE_JS_INT: u64 = 9_007_199_254_740_991;
/// Maximum encoded directive size.
pub const MAX_REVOCATION_DIRECTIVE_BYTES: usize = 4_096;
/// Maximum encoded feed size.
pub const MAX_REVOCATION_FEED_BYTES: usize = 131_072;
/// Mandatory warning displayed with each advisory.
pub const ADVISORY_SUMMARY_BANNER:&str="ADVISORY ONLY (UNTRUSTED INPUT): Local model signal cannot authorize, approve, or lower deterministic risk. Verify canonical action & InspectionDigestV1 before FIDO2 approval.";
/// Maximum distinct concerns per summary.
pub const MAX_ADVISORY_CONCERNS: usize = 5;
/// Maximum complete prompt size.
pub const MAX_ADVISORY_PROMPT_BYTES: usize = 6_144;
/// Maximum model output length in tokens.
pub const MAX_ADVISORY_OUTPUT_TOKENS: u32 = 128;

wire_enum! {
    /// Reason supplied by a revocation authority.
    pub enum RevocationReasonCode {
        /// Contain an incident.
        IncidentContainment => "incident_containment",
        /// A credential was compromised.
        CompromisedCredential => "compromised_credential",
        /// Unexpected behavior was detected.
        RogueBehaviorDetected => "rogue_behavior_detected",
        /// A model was compromised.
        ModelCompromise => "model_compromise",
        /// Stop active fleet work.
        EmergencyFleetHalt => "emergency_fleet_halt",
    }
}

/// Work affected by a directive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RevocationScopeV1 {
    /// One session of a task.
    Session {
        /// Parent task.
        task_id: crate::TaskId,
        /// Affected session.
        session_id: crate::SessionId,
    },
    /// One task and its sessions.
    Task {
        /// Affected task.
        task_id: crate::TaskId,
    },
    /// All active sessions of the tenant.
    TenantAllActiveSessions {},
}

impl<'de> Deserialize<'de> for RevocationScopeV1 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};

        #[derive(Deserialize)]
        #[serde(
            remote = "RevocationScopeV1",
            tag = "kind",
            rename_all = "snake_case",
            deny_unknown_fields
        )]
        enum Scope {
            Session {
                task_id: crate::TaskId,
                session_id: crate::SessionId,
            },
            Task {
                task_id: crate::TaskId,
            },
            TenantAllActiveSessions {},
        }

        struct ScopeVisitor;
        impl<'de> Visitor<'de> for ScopeVisitor {
            type Value = RevocationScopeV1;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a revocation scope object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                Scope::deserialize(MapAccessDeserializer::new(map))
            }
        }
        d.deserialize_map(ScopeVisitor)
    }
}

// Decode records as maps only. An outer Option tracks key presence even for
// nullable values, so an explicit null cannot be confused with a missing key.
macro_rules! validated_map {
    ($ty:ident, $check:ident, $($field:ident $(=> $decode:expr)?),+ $(,)?) => {
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                use serde::de::{self, MapAccess, Visitor};
                struct Record;
                impl<'de> Visitor<'de> for Record {
                    type Value = $ty;

                    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                        f.write_str(concat!(stringify!($ty), " object"))
                    }

                    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<$ty, A::Error> {
                        $(let mut $field = None;)+
                        while let Some(key) = map.next_key::<String>()? {
                            match key.as_str() {
                                $(stringify!($field) => {
                                    if $field.is_some() {
                                        return Err(de::Error::duplicate_field(stringify!($field)));
                                    }
                                    let value = map.next_value()?;
                                    $(let value = ($decode)(value).map_err(de::Error::custom)?;)?
                                    $field = Some(value);
                                })+
                                _ => return Err(de::Error::custom("unknown field")),
                            }
                        }
                        let record = $ty {
                            $($field: $field.ok_or_else(|| de::Error::missing_field(stringify!($field)))?,)+
                        };
                        record.$check().map_err(de::Error::custom)?;
                        Ok(record)
                    }
                }
                d.deserialize_map(Record)
            }
        }
    };
}

/// Signed tenant revocation instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RevocationDirectiveV1 {
    /// Wire format version.
    pub schema_version: u32,
    /// Stable directive identifier.
    pub directive_id: String,
    /// Tenant that owns the work.
    pub tenant_id: crate::TenantId,
    /// Positive authority epoch.
    pub revocation_epoch: u64,
    /// Work to revoke.
    pub scope: RevocationScopeV1,
    /// A specific installation, or explicit null for all installations.
    pub target_installation_id: Option<String>,
    /// Issue time in Unix milliseconds.
    pub issued_at_ms: u64,
    /// Expiration time in Unix milliseconds.
    pub expires_at_ms: u64,
    /// Authority reason.
    pub reason_code: RevocationReasonCode,
    /// Locally pinned authority key identifier.
    pub authority_key_id: String,
    /// Lowercase Ed25519 signature.
    pub signature_hex: String,
}
validated_map!(
    RevocationDirectiveV1,
    validate_structure,
    schema_version,
    directive_id,
    tenant_id,
    revocation_epoch,
    scope,
    target_installation_id,
    issued_at_ms,
    expires_at_ms,
    reason_code,
    authority_key_id,
    signature_hex
);

fn identifier(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

impl RevocationDirectiveV1 {
    /// Check the signed fields independently of local time and key policy.
    fn validate_payload(&self) -> Result<(), Error> {
        if self.schema_version != 1
            || !self
                .directive_id
                .strip_prefix("rdir_")
                .is_some_and(|s| s.len() == 32 && crate::lower_hex(s))
            || !identifier(&self.authority_key_id, 64)
            || self
                .target_installation_id
                .as_deref()
                .is_some_and(|s| !identifier(s, 128))
        {
            return Err(Error::Invalid);
        }
        if ![self.revocation_epoch, self.issued_at_ms, self.expires_at_ms]
            .into_iter()
            .all(|v| (1..=MAX_SAFE_JS_INT).contains(&v))
            || !self
                .expires_at_ms
                .checked_sub(self.issued_at_ms)
                .is_some_and(|ttl| (MIN_REVOCATION_TTL_MS..=MAX_REVOCATION_TTL_MS).contains(&ttl))
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
    /// Check all fields, including signature syntax.
    pub fn validate_structure(&self) -> Result<(), Error> {
        self.validate_payload()?;
        if self.signature_hex.len() != 128 || !crate::lower_hex(&self.signature_hex) {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// Encode the signed fields before attaching a signature.
    pub fn signing_payload(&self) -> Result<Vec<u8>, Error> {
        fn lp(out: &mut Vec<u8>, s: &str) -> Result<(), Error> {
            out.extend_from_slice(
                &u32::try_from(s.len())
                    .map_err(|_| Error::Limit)?
                    .to_be_bytes(),
            );
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        self.validate_payload()?;
        let mut out = REVOCATION_DIRECTIVE_DOMAIN.to_vec();
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        lp(&mut out, &self.directive_id)?;
        lp(&mut out, self.tenant_id.as_str())?;
        out.extend_from_slice(&self.revocation_epoch.to_be_bytes());
        match &self.scope {
            RevocationScopeV1::Session {
                task_id,
                session_id,
            } => {
                out.push(1);
                lp(&mut out, task_id.as_str())?;
                lp(&mut out, session_id.as_str())?;
            }
            RevocationScopeV1::Task { task_id } => {
                out.push(2);
                lp(&mut out, task_id.as_str())?;
            }
            RevocationScopeV1::TenantAllActiveSessions {} => out.push(3),
        }
        if let Some(id) = &self.target_installation_id {
            out.push(1);
            lp(&mut out, id)?;
        } else {
            out.push(0);
        }
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        lp(&mut out, self.reason_code.wire())?;
        lp(&mut out, &self.authority_key_id)?;
        Ok(out)
    }
}

wire_enum! {
    /// Advisory model signal with no authority to approve.
    pub enum AdvisoryRiskSignal {
        /// The model identified additional concerns.
        Escalate => "escalate",
        /// Retain all deterministic warnings.
        NoAdditionalEscalation => "no_additional_escalation",
    }
}
wire_enum! {
    /// Closed list of additional concerns a model can report.
    pub enum AdvisoryConcernCode {
        /// Changes to many files.
        BroadFilesystemMutation => "broad_filesystem_mutation",
        /// Possible external transfer.
        ExternalDataExfiltrationRisk => "external_data_exfiltration_risk",
        /// Expanded access.
        PrivilegeOrCredentialEscalation => "privilege_or_credential_escalation",
        /// Destructive operation.
        DestructiveOrIrreversibleOp => "destructive_or_irreversible_op",
        /// Hidden payload.
        ObfuscatedOrEncodedPayload => "obfuscated_or_encoded_payload",
        /// Unexpected scope.
        UnexpectedTargetOrScopeDrift => "unexpected_target_or_scope_drift",
    }
}
impl AdvisoryConcernCode {
    /// Fixed operator text independent of model output.
    pub const fn trusted_description(&self) -> &'static str {
        match self {
            Self::BroadFilesystemMutation => "The action may change many files or directories.",
            Self::ExternalDataExfiltrationRisk => {
                "The action may send data to an external destination."
            }
            Self::PrivilegeOrCredentialEscalation => {
                "The action may increase privileges or access credentials."
            }
            Self::DestructiveOrIrreversibleOp => {
                "The action may destroy data or cause changes that cannot be undone."
            }
            Self::ObfuscatedOrEncodedPayload => {
                "The payload may hide instructions in encoded data."
            }
            Self::UnexpectedTargetOrScopeDrift => {
                "The target or scope may differ from the requested work."
            }
        }
    }
}

/// Advisory information bound to an inspected approval request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalAdvisorySummaryV1 {
    /// Format version.
    pub schema_version: u32,
    /// Pending approval identifier.
    pub approval_id: String,
    /// Inspection at inference time.
    pub bound_inspection_digest: crate::InspectionDigestV1,
    /// Taint set at inference time.
    pub bound_taint_set_digest: String,
    /// Digest of the local model.
    pub model_sha256: Sha256Digest,
    /// Additional escalation signal.
    pub advisory_risk_signal: AdvisoryRiskSignal,
    /// Original deterministic warnings.
    pub deterministic_baseline_warnings: Vec<crate::InspectionWarning>,
    /// Distinct concerns selected by the model.
    pub advisory_concern_codes: Vec<AdvisoryConcernCode>,
    /// Fixed warning displayed to the operator.
    pub prompt_injection_warning_banner: String,
}
validated_map!(
    ApprovalAdvisorySummaryV1,
    validate,
    schema_version,
    approval_id,
    bound_inspection_digest,
    bound_taint_set_digest,
    model_sha256 => |raw: String| Sha256Digest::parse_oags(&raw),
    advisory_risk_signal,
    deterministic_baseline_warnings,
    advisory_concern_codes,
    prompt_injection_warning_banner,
);

impl Serialize for ApprovalAdvisorySummaryV1 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        self.validate().map_err(serde::ser::Error::custom)?;
        let mut record = s.serialize_struct("ApprovalAdvisorySummaryV1", 9)?;
        record.serialize_field("schema_version", &self.schema_version)?;
        record.serialize_field("approval_id", &self.approval_id)?;
        record.serialize_field("bound_inspection_digest", &self.bound_inspection_digest)?;
        record.serialize_field("bound_taint_set_digest", &self.bound_taint_set_digest)?;
        record.serialize_field("model_sha256", &self.model_sha256.to_oags_string())?;
        record.serialize_field("advisory_risk_signal", &self.advisory_risk_signal)?;
        record.serialize_field(
            "deterministic_baseline_warnings",
            &self.deterministic_baseline_warnings,
        )?;
        record.serialize_field("advisory_concern_codes", &self.advisory_concern_codes)?;
        record.serialize_field(
            "prompt_injection_warning_banner",
            &self.prompt_injection_warning_banner,
        )?;
        record.end()
    }
}

impl ApprovalAdvisorySummaryV1 {
    /// Build a checked summary with the required version and warning.
    pub fn new(
        approval_id: String,
        bound_inspection_digest: crate::InspectionDigestV1,
        bound_taint_set_digest: String,
        model_sha256: Sha256Digest,
        advisory_risk_signal: AdvisoryRiskSignal,
        deterministic_baseline_warnings: Vec<crate::InspectionWarning>,
        advisory_concern_codes: Vec<AdvisoryConcernCode>,
    ) -> Result<Self, Error> {
        let summary = Self {
            schema_version: 1,
            approval_id,
            bound_inspection_digest,
            bound_taint_set_digest,
            model_sha256,
            advisory_risk_signal,
            deterministic_baseline_warnings,
            advisory_concern_codes,
            prompt_injection_warning_banner: ADVISORY_SUMMARY_BANNER.into(),
        };
        summary.validate()?;
        Ok(summary)
    }

    /// Check the mandatory warning, signal and concern list together.
    pub fn validate(&self) -> Result<(), Error> {
        let codes = &self.advisory_concern_codes;
        if self.schema_version != 1
            || !identifier(&self.approval_id, 128)
            || Sha256Digest::parse_oags(&self.bound_taint_set_digest).is_err()
            || self.prompt_injection_warning_banner != ADVISORY_SUMMARY_BANNER
            || (self.advisory_risk_signal == AdvisoryRiskSignal::Escalate) == codes.is_empty()
            || codes.len() > MAX_ADVISORY_CONCERNS
        {
            return Err(Error::Invalid);
        }
        if codes
            .iter()
            .enumerate()
            .any(|(i, c)| codes[..i].contains(c))
        {
            return Err(Error::Duplicate);
        }
        Ok(())
    }
}

impl RevocationDirectiveV1 {
    /// Hash the complete signing message with the supplied SHA-256 function.
    pub fn directive_digest(
        &self,
        hasher: &impl Fn(&[u8]) -> [u8; 32],
    ) -> Result<Sha256Digest, Error> {
        Ok(Sha256Digest::from_bytes(hasher(&self.signing_payload()?)))
    }

    /// Validate all fields and verify the raw message with a strict Ed25519 provider.
    pub fn verify_signature<E>(
        &self,
        public_key: &[u8; 32],
        verifier: &impl Fn(&[u8; 32], &[u8], &[u8; 64]) -> Result<(), E>,
    ) -> Result<(), Error> {
        self.validate_structure()?;
        let mut signature = [0; 64];
        for (byte, pair) in signature
            .iter_mut()
            .zip(self.signature_hex.as_bytes().as_chunks::<2>().0)
        {
            let hex = core::str::from_utf8(pair).map_err(|_| Error::Invalid)?;
            *byte = u8::from_str_radix(hex, 16).map_err(|_| Error::Invalid)?;
        }
        verifier(public_key, &self.signing_payload()?, &signature).map_err(|_| Error::Invalid)
    }
}
