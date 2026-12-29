use crate::{lower_hex, Error};
use alloc::string::String;
use serde::{Deserialize, Serialize};
macro_rules! identifier {
    ($name:ident,$valid:expr) => {
        #[doc=concat!("Validated ",stringify!($name),".")]
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);
        impl $name {
            /// Validate a wire identifier.
            pub fn parse(s: &str) -> Result<Self, Error> {
                if ($valid)(s) {
                    Ok(Self(s.into()))
                } else {
                    Err(Error::Invalid)
                }
            }
            /// Borrow the original identifier.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(s: String) -> Result<Self, Error> {
                Self::parse(&s)
            }
        }
    };
}
fn typed(s: &str, prefixes: &[&str]) -> bool {
    s.split_once('_')
        .is_some_and(|(p, h)| prefixes.contains(&p) && h.len() == 32 && lower_hex(h))
}
identifier!(TenantId, |s: &str| typed(s, &["org", "ten"]));
identifier!(WorkspaceStorageId, |s: &str| typed(s, &["ws", "wks"]));
identifier!(TaskId, |s: &str| typed(s, &["task"]));
identifier!(OperationId, |s: &str| typed(s, &["op"]));
identifier!(ActionId, |s: &str| typed(s, &["act"]));
identifier!(SessionId, |s: &str| typed(s, &["sess"]));
identifier!(DefenseEventId, |s: &str| typed(s, &["dfe"]));
identifier!(GrantId, |s: &str| typed(s, &["grant", "grt"]));
identifier!(PolicyId, |s: &str| typed(s, &["pol"]));
identifier!(ApprovalId, |s: &str| typed(s, &["apr"]));
identifier!(ProfileId, |s: &str| typed(s, &["prof"]));
identifier!(BundleId, |s: &str| typed(s, &["bundle", "bun"]));
identifier!(AttemptId, |s: &str| typed(s, &["att"]));
identifier!(LedgerId, |s: &str| typed(s, &["ldg"]));
identifier!(DatabaseEpoch, |s: &str| typed(s, &["db", "ep"]));
identifier!(BootSessionEpoch, |s: &str| typed(s, &["boot"]));
identifier!(EndpointId, |s: &str| (1..=128).contains(&s.len())
    && !s.contains("..")
    && !s.starts_with('/')
    && !s.ends_with('/')
    && !s.contains("//")
    && s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)));
identifier!(CapabilityPackId, |s: &str| s
    .strip_prefix("cap-")
    .is_some_and(|v| (1..=48).contains(&v.len())
        && v.bytes().all(|b| b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || b == b'-')));
