//! Static connector policy.
use crate::EgressError::{self, *};
use neuronedge_os_crypto_fips::tls::SpkiPinSet;
use neuronedge_os_policy::RecipientTrust;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

/// Permitted wire methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// GET.
    Get,
    /// POST.
    Post,
    /// PUT.
    Put,
    /// PATCH.
    Patch,
    /// DELETE.
    Delete,
}
impl HttpMethod {
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}
/// Only the broker can populate this header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSlot {
    /// Authorization with the Bearer scheme.
    AuthorizationBearer,
    /// Custom token header.
    Header(String),
}
impl CredentialSlot {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::AuthorizationBearer => "Authorization",
            Self::Header(n) => n,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        matches!(self, Self::AuthorizationBearer) || safe_header(self.name())
    }
}
pub(crate) fn safe_header(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        && !matches!(
            n.to_ascii_lowercase().replace('_', "-").as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "cookie"
                | "cookie2"
                | "authorization"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "expect"
                | "keep-alive"
                | "forwarded"
                | "x-http-method-override"
                | "x-method-override"
                | "x-http-method"
                | "x-original-url"
                | "x-rewrite-url"
                | "http2-settings"
        )
        && !n
            .to_ascii_lowercase()
            .replace('_', "-")
            .starts_with("x-forwarded-")
}
/// A single exact route.
#[derive(Debug, Clone)]
pub struct OperationSpec {
    /// Required verb.
    pub method: HttpMethod,
    /// Literal origin-form path.
    pub route_pattern: String,
    /// Required injection slot, if any.
    pub credential_slot: Option<CredentialSlot>,
    /// Caller headers, in canonical lowercase.
    pub allowed_request_headers: BTreeSet<String>,
    /// Request body limit.
    pub max_request_bytes: usize,
    /// Decoded response limit.
    pub max_response_bytes: usize,
    /// Top-level projection.
    pub allowed_response_fields: BTreeSet<String>,
    /// Allowed leaf keys.
    pub tls_pins: SpkiPinSet,
}
/// One administratively configured origin.
#[derive(Debug, Clone)]
pub struct ConnectorSpec {
    /// Stable identifier.
    pub connector_id: String,
    /// Lowercase DNS name.
    pub canonical_host: String,
    /// TLS port.
    pub port: u16,
    /// Recipient custody classification.
    pub recipient_trust: RecipientTrust,
    /// Expected deployment identity for authenticated evidence.
    pub attested_identity: Option<AttestedIdentity>,
    /// Operations by name.
    pub allowed_operations: BTreeMap<String, OperationSpec>,
}
/// Deployment approved by the connector administrator.
#[derive(Debug, Clone)]
pub struct AttestedIdentity {
    /// Expected deployment owner.
    pub expected_owner: String,
    /// Expected measured workload.
    pub workload_digest: neuronedge_os_types::Sha256Digest,
}
/// Immutable validated connectors.
#[derive(Debug, Default)]
pub struct ConnectorRegistry(pub(crate) BTreeMap<String, ConnectorSpec>);
fn label(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
impl ConnectorRegistry {
    /// Validate every origin, operation and credential header before use.
    pub fn new(specs: impl IntoIterator<Item = ConnectorSpec>) -> Result<Self, EgressError> {
        let mut registry = Self::default();
        for c in specs {
            let h = &c.canonical_host;
            if !label(&c.connector_id)
                || c.port == 0
                || c.attested_identity
                    .as_ref()
                    .is_some_and(|id| id.expected_owner.trim().is_empty())
                || !valid_host(h)
            {
                return Err(InvalidConnector);
            }
            for (name, op) in &c.allowed_operations {
                let r = &op.route_pattern;
                if !label(name)
                    || !valid_route(r)
                    || op.credential_slot.as_ref().is_some_and(|s| !s.valid())
                    || op.allowed_request_headers.iter().any(|name| {
                        !safe_header(name)
                            || name != &name.to_ascii_lowercase()
                            || op.credential_slot.as_ref().is_some_and(|s| {
                                s.name()
                                    .replace('_', "-")
                                    .eq_ignore_ascii_case(&name.replace('_', "-"))
                            })
                    })
                    || op.allowed_response_fields.len() > 64
                    || !op.allowed_response_fields.iter().all(|s| label(s))
                    || op.max_response_bytes > 16 * 1024 * 1024
                    || op.max_request_bytes > 16 * 1024 * 1024
                {
                    return Err(InvalidConnector);
                }
            }
            if registry.0.insert(c.connector_id.clone(), c).is_some() {
                return Err(InvalidConnector);
            }
        }
        Ok(registry)
    }
}
/// Permit only public unicast addresses. The loopback override is test-only.
pub fn validate_resolved_ip(ip: IpAddr, allow_loopback_for_tests: bool) -> Result<(), EgressError> {
    if cfg!(test) && allow_loopback_for_tests && ip.is_loopback() {
        return Ok(());
    }
    let blocked = match ip {
        IpAddr::V4(v) => {
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_documentation()
                || matches!(
                    v.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [168, 63, 129, 16]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(v) => {
            !matches!(v.segments(), [0x2000..=0x3fff, ..])
                || matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    };
    if blocked {
        Err(AddressDenied)
    } else {
        Ok(())
    }
}

pub(crate) fn valid_host(h: &str) -> bool {
    !(h.len() > 253
        || !h.contains('.')
        || !h
            .rsplit('.')
            .next()
            .is_some_and(|t| t.bytes().all(|b| b.is_ascii_lowercase()))
        || h.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }))
}
pub(crate) fn valid_route(r: &str) -> bool {
    !(!r.starts_with('/')
        || r.len() > 2048
        || r.contains("..")
        || r.contains("//")
        || r.split('/').any(|s| s == ".")
        || !r
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b)))
}
