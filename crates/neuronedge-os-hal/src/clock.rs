//! Calibrated monotonic time with a latched failure state.
use crate::HalError;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
/// Time calibration origin.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ClockSourceKind {
    /// Paravirtual time.
    KvmClock,
    /// CPUID-calibrated timestamp counter.
    CalibratedTsc,
    /// Timer-calibrated timestamp counter.
    PitCalibratedTsc,
}
/// Nanoseconds since the source origin.
pub trait RawClockSource {
    /// Read a calibrated sample.
    fn read_nanos(&self) -> Result<u64, HalError>;
    /// Calibration method.
    fn source_kind(&self) -> ClockSourceKind;
    /// Rate of the underlying counter. Nanosecond sources default to 1 GHz.
    fn frequency_hz(&self) -> u64 {
        1_000_000_000
    }
}
/// Maximum consecutive equal reads.
pub const MAX_STALL: u32 = 1024;
/// Minimum accepted TSC frequency in hertz.
pub const MIN_TSC_HZ: u64 = 100_000_000;
/// Maximum accepted TSC frequency in hertz.
pub const MAX_TSC_HZ: u64 = 10_000_000_000;
pub(crate) fn check_rate(hz: u64) -> Result<(), HalError> {
    if !(MIN_TSC_HZ..=MAX_TSC_HZ).contains(&hz) {
        return Err(HalError::ClockUnavailable);
    }
    Ok(())
}
#[cfg(any(test, target_os = "none"))]
pub(crate) fn pit_median(mut rates: [u64; 5]) -> Result<u64, HalError> {
    rates.sort_unstable();
    check_rate(rates[0])?;
    check_rate(rates[4])?;
    if (rates[4] - rates[0]) * 100 > rates[2] * 20 {
        return Err(HalError::ClockUnavailable);
    }
    Ok(rates[2])
}
/// Serialized sampling prevents false regressions across CPUs.
pub struct VerifiedClock<S> {
    source: S,
    last_nanos: AtomicU64,
    stalls: Mutex<Option<u32>>,
    epoch: Option<u64>,
    restore_generation: u64,
    stale: bool,
}
impl<S: RawClockSource> VerifiedClock<S> {
    /// Restore generation and source for appliance provisioning.
    pub fn binding(&self) -> (u64, ClockSourceKind) {
        (self.restore_generation, self.source.source_kind())
    }
    /// Verify progress. The trusted epoch is Unix seconds at source time zero.
    pub fn initialize(source: S, unix_epoch_base_secs: Option<u64>) -> Result<Self, HalError> {
        check_rate(source.frequency_hz())?;
        let mut last = source.read_nanos()?;
        for _ in 0..3 {
            let mut advanced = false;
            for _ in 0..MAX_STALL {
                let n = source.read_nanos()?;
                if n < last {
                    return Err(HalError::ClockRegression);
                }
                if n > last {
                    last = n;
                    advanced = true;
                    break;
                }
            }
            if !advanced {
                return Err(HalError::ClockUnavailable);
            }
        }
        Ok(Self {
            source,
            last_nanos: AtomicU64::new(last),
            stalls: Mutex::new(Some(0)),
            epoch: unix_epoch_base_secs,
            restore_generation: 0,
            stale: false,
        })
    }
    /// Reject regressions and persistent stalls permanently.
    pub fn now_nanos(&self) -> Result<u64, HalError> {
        let mut state = self.stalls.lock();
        let stalls = state.take().ok_or(HalError::ClockRegression)?;
        let now = self.source.read_nanos()?;
        let last = self.last_nanos.load(Ordering::Relaxed);
        if now < last || (now == last && stalls >= MAX_STALL) {
            return Err(HalError::ClockRegression);
        }
        *state = Some(if now == last { stalls + 1 } else { 0 });
        self.last_nanos.store(now, Ordering::Release);
        Ok(now)
    }
    /// Invalidate the trusted base whenever the restore generation changes.
    pub fn invalidate_on_restore(&mut self, new_generation: u64) {
        if self.restore_generation != new_generation {
            self.epoch = None;
            self.stale = true;
            self.restore_generation = new_generation;
        }
    }
    /// Bind trusted Unix seconds at source time zero for this generation.
    pub fn rebind_unix_epoch(
        &mut self,
        generation: u64,
        new_unix_epoch_secs: u64,
    ) -> Result<(), HalError> {
        if generation != self.restore_generation {
            return Err(HalError::ClockStaleAfterRestore);
        }
        self.epoch = Some(new_unix_epoch_secs);
        self.stale = false;
        Ok(())
    }
    /// Return time only when a trusted base was supplied.
    pub fn unix_time_secs(&self) -> Result<u64, HalError> {
        if self.stale {
            return Err(HalError::ClockStaleAfterRestore);
        }
        self.epoch
            .ok_or(HalError::ClockUnavailable)?
            .checked_add(self.now_nanos()? / 1_000_000_000)
            .ok_or(HalError::ClockUnavailable)
    }
}
