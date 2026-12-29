//! Hosted egress controls.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! Only typed, exact-route HTTP/1.1 calls over pinned TLS 1.3 are supported.
pub mod broker;
pub mod connector;
pub mod fence;
pub use fence::*;
mod http;
pub mod inference_relay;
pub use inference_relay::*;
pub mod scrubber;
pub mod tripwire;
pub use tripwire::*;
pub mod vault;
pub use broker::*;
pub use connector::*;
pub use scrubber::*;
pub use vault::*;

/// Bounded failures. Never include peer data, credentials or request contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressError {
    /// Missing, stale or mismatched authenticated evidence.
    AttestationRequired,
    /// The host cannot issue live credentials.
    LiveCredentialsNotPermitted,
    /// The operation does not authorize this header.
    ForbiddenHeader,
    /// The request may have taken effect. Keep the reservation and reconcile before retry.
    OutcomeUnknownAfterSend,
    /// Connector configuration rejected.
    InvalidConnector,
    /// Unauthorized or malformed request.
    RequestDenied,
    /// Prohibited destination.
    AddressDenied,
    /// Uniform lookup refusal.
    CredentialDenied,
    /// Reusable credentials require trusted custody.
    UntrustedRecipientForReusableCredential,
    /// Redirects require a new authorization.
    RedirectNotPermitted,
    /// Invalid framing or projection.
    InvalidResponse,
    /// Response exceeded its byte budget.
    ResponseTooLarge,
    /// Potential credential disclosure.
    SecretEchoDetected,
    /// The sender exposed a live placeholder or decoy before dispatch.
    PlaceholderTripwireTriggered,
    /// A different session or a retired reference supplied the matching fingerprint.
    ForeignPlaceholderDetected,
    /// DNS, TCP or TLS failure.
    Transport,
}
#[cfg(test)]
mod tests;
