//! Session-owned key and value storage.
use crate::{
    InferError::{self, *},
    SessionId, Sha256Digest, TenantId,
};
use alloc::vec::Vec;
use zeroize::Zeroize;
/// Wipes NeuronEdge OS-allocated KV memory on drop. On Path 2 development hosts
/// this cannot remove copies retained in OS swap or compressed memory.
pub struct SessionKvCache {
    tenant: TenantId,
    session: SessionId,
    model: Sha256Digest,
    pub(crate) rope: Option<crate::RopeType>,
    pub(crate) layers: usize,
    pub(crate) capacity: usize,
    pub(crate) width: usize,
    pub(crate) k_cache: Vec<f32>,
    pub(crate) v_cache: Vec<f32>,
    pub(crate) logits: Vec<f32>,
    pub(crate) seq_len: usize,
    pub(crate) wiped: bool,
}
impl core::fmt::Debug for SessionKvCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionKvCache")
            .field("seq_len", &self.seq_len)
            .finish_non_exhaustive()
    }
}
impl SessionKvCache {
    /// Allocate K, V and logits once within the combined byte limit.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tenant: TenantId,
        session: SessionId,
        model: Sha256Digest,
        layers: usize,
        capacity: usize,
        width: usize,
        vocab_size: usize,
        max_kv_bytes: usize,
    ) -> Result<Self, InferError> {
        let n = layers
            .checked_mul(capacity)
            .and_then(|n| n.checked_mul(width))
            .ok_or(BoundsExceeded)?;
        let elements = n
            .checked_mul(2)
            .and_then(|v| v.checked_add(vocab_size))
            .ok_or(BoundsExceeded)?;
        if n == 0 || vocab_size == 0 || elements > max_kv_bytes / size_of::<f32>() {
            return Err(BoundsExceeded);
        }
        Ok(Self {
            tenant,
            session,
            model,
            rope: None,
            layers,
            capacity,
            width,
            k_cache: crate::quant::buffer(n)?,
            v_cache: crate::quant::buffer(n)?,
            logits: crate::quant::buffer(vocab_size)?,
            seq_len: 0,
            wiped: false,
        })
    }
    /// Check all three coordinates before handing a session to a caller.
    pub fn verify_owner(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        model: &Sha256Digest,
    ) -> Result<(), InferError> {
        if (&self.tenant, &self.session, &self.model) != (tenant, session, model) {
            return Err(SessionMismatch);
        }
        Ok(())
    }
    /// Maximum committed positions.
    pub fn max_seq_len(&self) -> usize {
        self.capacity
    }
    /// Number of committed input positions.
    pub fn seq_len(&self) -> usize {
        self.seq_len
    }
    /// Whether an explicit wipe occurred since the last evaluation.
    pub fn wiped(&self) -> bool {
        self.wiped
    }
    /// Clear all slots, retaining the original allocation and owner.
    pub fn wipe(&mut self) {
        self.k_cache.as_mut_slice().zeroize();
        self.v_cache.as_mut_slice().zeroize();
        self.logits.as_mut_slice().zeroize();
        self.seq_len = 0;
        self.wiped = true;
    }
    /// Test every K, V and logit bit, including unused positions and the sign of zero.
    pub fn assert_zeroed_backing(&self) -> bool {
        self.k_cache
            .iter()
            .chain(&self.v_cache)
            .chain(&self.logits)
            .all(|x| x.to_bits() == 0)
    }
}
impl Drop for SessionKvCache {
    fn drop(&mut self) {
        self.wipe();
        // Inspect live backing memory before Rust frees the vectors.
        #[cfg(test)]
        assert!(self.wiped && self.assert_zeroed_backing());
    }
}

#[cfg(test)]
#[test]
fn wipe_and_drop_backing() -> Result<(), InferError> {
    let t = TenantId::parse("ten_00000000000000000000000000000001").map_err(|_| SessionMismatch)?;
    let s =
        SessionId::parse("sess_00000000000000000000000000000001").map_err(|_| SessionMismatch)?;
    let mut kv = SessionKvCache::new(t, s, Sha256Digest::from_bytes([0; 32]), 1, 2, 1, 2, 24)?;
    kv.logits.fill(-0.);
    assert!(!kv.assert_zeroed_backing());
    kv.wipe();
    assert!(kv.assert_zeroed_backing());
    kv.wiped = false;
    kv.logits.fill(1.);
    kv.k_cache.fill(2.);
    kv.v_cache.fill(3.);
    drop(kv); // Drop checks all three planes before deallocation in test builds.
    Ok(())
}
