//! Check keys before typed decoding. Keep only the keys of open objects in
//! memory. In particular, never materialize an arbitrary SBOM as a Value.
use super::{Error, Result};
use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
enum Shape {
    Any,
    Bundle,
    Entries,
    Entry,
    Head,
    Checkpoint,
    Anchor,
    Link,
}

impl Shape {
    // The IPC types accept extra fields for forward compatibility. Evidence
    // files use a closed profile. Subject and defense already deny unknowns.
    fn child(self, key: &str) -> Option<Self> {
        use Shape::*;
        Some(match (self, key) {
            (Bundle, "entries") => Entries,
            (Bundle, "checkpoint") => Checkpoint,
            (Bundle, "export_head") => Head,
            (Bundle, "expected_previous_confirmed") | (Checkpoint, "previous_confirmed") => Anchor,
            (Bundle, "expected_epoch_link") | (Checkpoint | Head, "epoch_link") => Link,
            (
                Bundle,
                "snapshot_head_seq"
                | "snapshot_head_hash"
                | "has_more"
                | "total_entries"
                | "schema_version"
                | "ledger_id"
                | "database_epoch"
                | "writer_key_id"
                | "writer_public_key_hex"
                | "checkpoint_key_id"
                | "checkpoint_public_key_hex",
            )
            | (
                Entry,
                "schema_version" | "subject" | "defense" | "seq" | "ledger_id" | "database_epoch"
                | "action_id" | "kind" | "timestamp_ms" | "payload_digest" | "consumed_nonce"
                | "prev_hash" | "entry_hash" | "signer_key_id" | "signature_hex",
            )
            | (
                Checkpoint,
                "ledger_id"
                | "database_epoch"
                | "confirmed_seq"
                | "head_hash"
                | "consumed_approvals_digest"
                | "active_reservations_digest"
                | "checkpointed_at"
                | "checkpoint_key_id"
                | "sink_challenge_hex"
                | "signature_hex",
            )
            | (Anchor, "seq" | "head_hash")
            | (Link, "previous_epoch" | "previous_confirmed_seq" | "previous_head_hash")
            | (Head | Any, _) => Any,
            _ => return None,
        })
    }
}

impl<'de> DeserializeSeed<'de> for Shape {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> std::result::Result<(), D::Error> {
        de.deserialize_any(self)
    }
}

const DUPLICATE: &str = "duplicate JSON key";
const UNKNOWN: &str = "unknown field in receipt-bundle.json";

impl<'de> Visitor<'de> for Shape {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON with unique object keys")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let child = self.child(&key).ok_or_else(|| A::Error::custom(UNKNOWN))?;
            if !keys.insert(key) {
                return Err(A::Error::custom(DUPLICATE));
            }
            map.next_value_seed(child)?;
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<(), A::Error> {
        let child = match self {
            Shape::Entries => Shape::Entry,
            Shape::Any => Shape::Any,
            _ => return Err(A::Error::custom("expected receipt object")),
        };
        while seq.next_element_seed(child)?.is_some() {}
        Ok(())
    }
    fn visit_unit<E>(self) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> {
        Ok(())
    }
}

pub(super) fn validate(name: &str, data: &[u8]) -> Result<()> {
    // Serde also accepts positional arrays for derived structs. Each
    // evidence document must be a JSON object.
    if data.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error::Invalid(if name == super::SBOM {
            "invalid CycloneDX 1.5 SBOM"
        } else {
            "invalid evidence JSON"
        }));
    }
    let shape = if name == super::RECEIPT {
        Shape::Bundle
    } else {
        Shape::Any
    };
    let mut de = serde_json::Deserializer::from_slice(data);
    shape
        .deserialize(&mut de)
        .and_then(|()| de.end())
        .map_err(|error| {
            let message = error.to_string();
            Error::Invalid(if message.starts_with(DUPLICATE) {
                DUPLICATE
            } else if message.starts_with(UNKNOWN) {
                UNKNOWN
            } else if name == super::SBOM {
                "invalid CycloneDX 1.5 SBOM"
            } else {
                "invalid evidence JSON"
            })
        })
}
