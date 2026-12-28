//! Startup screening and domain-separated SHA-256 generation.
//! These internal runtime repetition, proportion and progression screens are
//! inspired by SP 800-90B. They have no independent NIST/CMVP certification
//! and provide no min-entropy estimate. Apply them on startup and every reseed.
use crate::HalError;
use alloc::boxed::Box;
use neuronedge_os_crypto_traits::{CryptoError, Csprng};
use sha2::{Digest, Sha256};
use spin::Mutex;
use zeroize::{ZeroizeOnDrop, Zeroizing};
const DOMAIN: &[u8; 23] = b"neuronedge-os:hal:entv1";
/// Origin of a complete sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySourceKind {
    /// Seed instruction.
    RdSeed,
    /// Random instruction.
    RdRand,
    /// Guest random device.
    VirtioRng,
    /// Two independent inputs.
    CombinedHardwareAndVirtio,
}
/// A source must fill the complete buffer on success.
pub trait RawEntropySource {
    /// Obtain unconditioned input.
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<EntropySourceKind, HalError>;
}
const SAMPLE_BYTES: usize = 1024;
type Sample = Zeroizing<[u8; SAMPLE_BYTES]>;
fn screen(bytes: &[u8; SAMPLE_BYTES]) -> Result<(), HalError> {
    // Five identical bytes or eight bytes advancing by the same modular step.
    if bytes.windows(5).any(|w| w.iter().all(|x| *x == w[0]))
        || bytes.windows(8).any(|w| {
            w.windows(2)
                .all(|p| p[1].wrapping_sub(p[0]) == w[1].wrapping_sub(w[0]))
        })
    {
        return Err(HalError::EntropyUnavailable);
    }
    let mut last = None;
    let mut delta = None;
    let mut run = 0;
    for word in bytes.as_chunks::<8>().0 {
        let n = u64::from_le_bytes(*word);
        if let Some(prev) = last {
            let step = n.wrapping_sub(prev);
            run = if delta == Some(step) { run + 1 } else { 1 };
            if step == 0 || run >= 3 {
                return Err(HalError::EntropyUnavailable);
            }
            delta = Some(step);
        }
        last = Some(n);
    }
    for window in bytes.as_chunks::<512>().0 {
        let mut counts = Zeroizing::new([0u16; 256]);
        for &b in window {
            counts[b as usize] += 1;
        }
        if counts.iter().any(|&n| n > 16) || counts.iter().filter(|&&n| n != 0).count() < 160 {
            return Err(HalError::EntropyUnavailable);
        }
    }
    Ok(())
}
fn sample(
    source: &mut dyn RawEntropySource,
    bytes: &mut Sample,
) -> Result<EntropySourceKind, HalError> {
    let kind = source.fill_raw(&mut bytes[..])?;
    screen(bytes)?;
    Ok(kind)
}
#[cfg(any(test, target_os = "none"))]
pub(crate) fn combine(
    cpu: &mut dyn RawEntropySource,
    device: &mut dyn RawEntropySource,
    out: &mut [u8],
) -> Result<EntropySourceKind, HalError> {
    use EntropySourceKind::*;
    for chunk in out.chunks_mut(SAMPLE_BYTES) {
        let mut a = Zeroizing::new([0; SAMPLE_BYTES]);
        let mut b = Zeroizing::new([0; SAMPLE_BYTES]);
        let kind = sample(cpu, &mut a)?;
        let other = sample(device, &mut b)?;
        if !matches!(kind, RdSeed | RdRand) || other != VirtioRng {
            return Err(HalError::EntropyUnavailable);
        }
        for (i, v) in chunk.iter_mut().enumerate() {
            *v = a[i] ^ b[i];
        }
    }
    Ok(CombinedHardwareAndVirtio)
}
#[derive(ZeroizeOnDrop, Default)]
struct State {
    key: [u8; 32],
    counter: u64,
}
impl State {
    // Feed one complete block so the digest never buffers a partial key.
    fn hash(&self, label: u8, counter: u64, input: &[u8], out: &mut [u8; 32]) {
        let mut header = Zeroizing::new([0u8; 64]);
        header[..23].copy_from_slice(DOMAIN);
        header[23] = label;
        header[24..32].copy_from_slice(&counter.to_be_bytes());
        header[32..].copy_from_slice(&self.key);
        let mut hash = Sha256::new();
        hash.update(&header[..]);
        hash.update(input);
        hash.finalize_into_reset(out.into());
    }
    fn step(&mut self, label: u8, input: &[u8]) -> Result<(), HalError> {
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(HalError::EntropyUnavailable)?;
        let mut next = Zeroizing::new([0; 32]);
        self.hash(label, self.counter, input, &mut next);
        self.key.copy_from_slice(&next[..]);
        Ok(())
    }
}
/// Seeded generator. Failed reseeding invalidates the generator.
pub struct VerifiedEntropy {
    state: Mutex<(Option<Box<State>>, EntropySourceKind)>,
}
impl VerifiedEntropy {
    /// Test and condition a fresh sample.
    pub(crate) fn initialize(source: &mut dyn RawEntropySource) -> Result<Self, HalError> {
        // Only the pointer moves after the first key is written.
        let mut state = Box::<State>::default();
        let mut bytes = Zeroizing::new([0; SAMPLE_BYTES]);
        let kind = sample(source, &mut bytes)?;
        state.step(0, &bytes[..])?;
        Ok(Self {
            state: Mutex::new((Some(state), kind)),
        })
    }
    /// Mix another tested sample and advance the same counter.
    pub fn reseed(&self, source: &mut dyn RawEntropySource) -> Result<(), HalError> {
        let mut guard = self.state.lock();
        let (slot, last_kind) = &mut *guard;
        let state = slot.as_mut().ok_or(HalError::EntropyUnavailable)?;
        let mut bytes = Zeroizing::new([0; SAMPLE_BYTES]);
        let result = sample(source, &mut bytes).and_then(|kind| {
            state.step(0, &bytes[..])?;
            Ok(kind)
        });
        match result {
            Ok(kind) => *last_kind = kind,
            Err(error) => {
                // Drop and scrub the state in place, including on sampling failure.
                *slot = None;
                return Err(error);
            }
        }
        Ok(())
    }
    /// Last successful input source.
    pub fn source_kind(&self) -> EntropySourceKind {
        self.state.lock().1
    }
}
impl Csprng for VerifiedEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), CryptoError> {
        let mut guard = self.state.lock();
        let state = guard.0.as_mut().ok_or(CryptoError::RandomFailed)?;
        if (dest.len().div_ceil(32) as u64) > u64::MAX - state.counter {
            return Err(CryptoError::RandomFailed);
        }
        for chunk in dest.chunks_mut(32) {
            // Output and the next private key use separate labels on the
            // same secret. The generator never exports a chaining key.
            let mut block = Zeroizing::new([0; 32]);
            state.hash(1, state.counter + 1, &[], &mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
            state.step(2, &[]).map_err(|_| CryptoError::RandomFailed)?;
        }
        Ok(())
    }
}
/// A snapshot contains no generator until the restore path provisions it.
#[derive(Default)]
pub struct SnapshotEntropyGate {
    state: GateState,
    generation: u64,
    rollback: bool,
}
#[derive(Default)]
enum GateState {
    /// Template state.
    #[default]
    PreSnapshotUnseeded,
    /// Provisioned after restore.
    Seeded(VerifiedEntropy),
}
impl SnapshotEntropyGate {
    /// Restore generation and source for appliance provisioning.
    pub fn binding(&self) -> Option<(u64, EntropySourceKind)> {
        match &self.state {
            GateState::Seeded(e) => {
                let state = e.state.lock();
                state.0.as_ref().map(|_| (self.generation, state.1))
            }
            GateState::PreSnapshotUnseeded => None,
        }
    }
    /// Revoke output on change. A rollback requires a generation above the high-water mark.
    pub fn on_restore_generation(&mut self, new_generation: u64) {
        if new_generation != self.generation {
            self.state = GateState::PreSnapshotUnseeded;
            self.rollback = new_generation < self.generation;
            self.generation = self.generation.max(new_generation);
        }
    }
    /// Sample only after restore. A newer generation also revokes the old state.
    pub fn seed_post_restore(
        &mut self,
        source: &mut dyn RawEntropySource,
        restore_generation: u64,
    ) -> Result<(), HalError> {
        self.on_restore_generation(restore_generation);
        if self.rollback || !matches!(self.state, GateState::PreSnapshotUnseeded) {
            return Err(HalError::EntropyUnavailable);
        }
        self.state = GateState::Seeded(VerifiedEntropy::initialize(source)?);
        Ok(())
    }
    /// Mix another screened sample. Failure revokes output.
    pub fn reseed(&self, source: &mut dyn RawEntropySource) -> Result<(), HalError> {
        match &self.state {
            GateState::Seeded(e) => e.reseed(source),
            GateState::PreSnapshotUnseeded => Err(HalError::EntropyUnavailable),
        }
    }
}
impl Csprng for SnapshotEntropyGate {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), CryptoError> {
        match &self.state {
            GateState::PreSnapshotUnseeded => Err(CryptoError::RandomFailed),
            GateState::Seeded(e) => e.fill_bytes(dest),
        }
    }
}
