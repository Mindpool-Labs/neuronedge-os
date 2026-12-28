use crate::{
    canonical::{object, CanonicalValue as V},
    Error,
};
use alloc::{borrow::Cow, collections::BTreeMap, string::String};
use serde::{Deserialize, Serialize};
/// Largest interoperable integer.
pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
/// Nonnegative interoperable amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64")]
pub struct BudgetAmount(u64);
impl TryFrom<u64> for BudgetAmount {
    type Error = Error;
    fn try_from(v: u64) -> Result<Self, Error> {
        Self::new(v)
    }
}
impl BudgetAmount {
    /// Check the wire range.
    pub fn new(v: u64) -> Result<Self, Error> {
        if v <= MAX_SAFE_INT {
            Ok(Self(v))
        } else {
            Err(Error::Limit)
        }
    }
    /// Return the amount.
    pub fn get(self) -> u64 {
        self.0
    }
}
/// A named cost dimension.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct BudgetUnit(Cow<'static, str>);
impl TryFrom<String> for BudgetUnit {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        Self::parse(&s)
    }
}
impl BudgetUnit {
    /// Unit for calls.
    pub const CALLS: Self = Self(Cow::Borrowed("calls"));
    /// Unit for input tokens.
    pub const INPUT_TOKENS: Self = Self(Cow::Borrowed("input_tokens"));
    /// Unit for output tokens.
    pub const OUTPUT_TOKENS: Self = Self(Cow::Borrowed("output_tokens"));
    /// Unit for egress bytes.
    pub const EGRESS_BYTES: Self = Self(Cow::Borrowed("egress_bytes"));
    /// Unit for micro units.
    pub const MICRO_UNITS: Self = Self(Cow::Borrowed("micro_units"));
    /// Unit for operations.
    pub const OPERATIONS: Self = Self(Cow::Borrowed("operations"));
    /// Validate a unit.
    pub fn parse(s: &str) -> Result<Self, Error> {
        if s.len() <= 64
            && s.starts_with(|c: char| c.is_ascii_lowercase())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            Ok(Self(Cow::Owned(s.into())))
        } else {
            Err(Error::Invalid)
        }
    }
    /// Borrow the unit name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
/// Up to 64 distinct, ordered cost dimensions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BudgetValues(BTreeMap<BudgetUnit, u64>);
impl BudgetValues {
    /// Reject duplicate units, including equal amounts.
    pub fn new(items: impl IntoIterator<Item = (BudgetUnit, u64)>) -> Result<Self, Error> {
        let mut m = BTreeMap::new();
        for (k, v) in items {
            BudgetAmount::new(v)?;
            if m.insert(k, v).is_some() {
                return Err(Error::Duplicate);
            }
            if m.len() > 64 {
                return Err(Error::Limit);
            }
        }
        Ok(Self(m))
    }
    /// Read an explicitly supplied dimension.
    pub fn get(&self, k: &BudgetUnit) -> Option<u64> {
        self.0.get(k).copied()
    }
    /// Iterate in unit order.
    pub fn iter(&self) -> impl Iterator<Item = (&BudgetUnit, u64)> {
        self.0.iter().map(|(k, v)| (k, *v))
    }
    /// Test for an empty quote.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Add each dimension, rejecting overflow.
    pub fn checked_add(&self, rhs: &Self) -> Result<Self, Error> {
        let mut m = self.0.clone();
        for (k, v) in rhs.iter() {
            let a = m.entry(k.clone()).or_default();
            *a = a.checked_add(v).ok_or(Error::Limit)?
        }
        Self::new(m)
    }
    /// Subtract each dimension, rejecting underflow.
    pub fn checked_sub(&self, rhs: &Self) -> Result<Self, Error> {
        let mut m = self.0.clone();
        for (k, v) in rhs.iter() {
            let a = m.get_mut(k).ok_or(Error::Invalid)?;
            *a = a.checked_sub(v).ok_or(Error::Limit)?
        }
        Ok(Self(m))
    }
    /// Compute remaining capacity, flooring each result at zero.
    pub fn saturating_sub(&self, rhs: &Self) -> Self {
        Self(
            self.iter()
                .map(|(k, v)| (k.clone(), v.saturating_sub(rhs.get(k).unwrap_or_default())))
                .collect(),
        )
    }
    /// Encode sorted OAGS amounts.
    pub fn canonical_value(&self) -> V {
        V::Array(
            self.iter()
                .map(|(k, v)| object([("unit", k.as_str().into()), ("amount", v.into())]))
                .collect(),
        )
    }
}
