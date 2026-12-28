//! Volatile identity-mapped transport for a dedicated DMA pool.
use crate::{virtio::MmioBus, HalError};
use core::{
    ops::Range,
    ptr::{read_volatile, write_volatile},
    sync::atomic::{fence, Ordering},
};
/// An exclusive transport capability. Keep the pool reserved until device reset.
pub struct PhysMmioBus {
    mmio: Range<u64>,
    ram: Range<u64>,
}
fn address(region: &Range<u64>, addr: u64, len: usize) -> Result<usize, HalError> {
    if addr < region.start
        || len == 0
        || addr
            .checked_add(len as u64)
            .is_none_or(|end| end > region.end)
    {
        return Err(HalError::Bounds);
    }
    Ok(addr as usize)
}
impl PhysMmioBus {
    /// Bind an exclusive device and pool.
    /// # Safety
    /// Verify device identity and RAM ownership against the trusted machine map.
    /// Both ranges must be permanently identity mapped, outside Rust allocations,
    /// kernel sections, tables and stacks. No second driver may access them.
    #[allow(unsafe_code)]
    // SAFETY: The caller grants exclusive access to live, mapped device and DMA windows.
    pub unsafe fn new(mmio: Range<u64>, ram: Range<u64>) -> Result<Self, HalError> {
        unsafe extern "C" {
            static __text_start: u8;
            static __heap_end: u8;
        }
        // The linker places both stacks, guards, private page and tables in this span.
        let image =
            core::ptr::addr_of!(__text_start) as u64..core::ptr::addr_of!(__heap_end) as u64;
        crate::pvh_info::validate_pool(&mmio, &ram, image)?;
        Ok(Self { mmio, ram })
    }
    fn register(&self, offset: u64) -> Result<usize, HalError> {
        if offset & 3 != 0 {
            return Err(HalError::Bounds);
        }
        address(
            &self.mmio,
            self.mmio
                .start
                .checked_add(offset)
                .ok_or(HalError::Bounds)?,
            4,
        )
    }
}
impl MmioBus for PhysMmioBus {
    fn dma_range(&self) -> Range<u64> {
        self.ram.clone()
    }
    fn read32(&mut self, offset: u64) -> Result<u32, HalError> {
        let p = self.register(offset)?;
        fence(Ordering::SeqCst);
        #[allow(unsafe_code)]
        // SAFETY: register verified four aligned bytes in the live MMIO window.
        let value = unsafe { read_volatile(p as *const u32) };
        fence(Ordering::SeqCst);
        Ok(value)
    }
    fn write32(&mut self, offset: u64, val: u32) -> Result<(), HalError> {
        let p = self.register(offset)?;
        fence(Ordering::SeqCst);
        #[allow(unsafe_code)]
        // SAFETY: register verified four aligned bytes in the exclusive device window.
        unsafe {
            write_volatile(p as *mut u32, val)
        }
        fence(Ordering::SeqCst);
        Ok(())
    }
    fn dma_read(&mut self, addr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        let p = address(&self.ram, addr, dst.len())?;
        fence(Ordering::SeqCst);
        if let [lo, hi] = dst {
            if p & 1 == 0 {
                #[allow(unsafe_code)]
                // SAFETY: Two aligned DMA bytes are mapped. Sample a producer
                // index in one operation so wraparound cannot tear the read.
                let word = unsafe { read_volatile(p as *const u16) };
                [*lo, *hi] = word.to_le_bytes();
                fence(Ordering::SeqCst);
                return Ok(());
            }
        }
        for (i, b) in dst.iter_mut().enumerate() {
            #[allow(unsafe_code)]
            // SAFETY: The validated pool is disjoint from dst. Read each mapped byte once.
            unsafe {
                *b = read_volatile((p + i) as *const u8)
            }
        }
        fence(Ordering::SeqCst);
        Ok(())
    }
    fn dma_write(&mut self, addr: u64, src: &[u8]) -> Result<(), HalError> {
        let p = address(&self.ram, addr, src.len())?;
        fence(Ordering::SeqCst);
        if let [lo, hi] = src {
            if p & 1 == 0 {
                #[allow(unsafe_code)]
                // SAFETY: Two aligned bytes in exclusive DMA RAM. Publish a
                // complete ring index to the device with one store.
                unsafe {
                    write_volatile(p as *mut u16, u16::from_le_bytes([*lo, *hi]))
                }
                fence(Ordering::SeqCst);
                return Ok(());
            }
        }
        for (i, &b) in src.iter().enumerate() {
            #[allow(unsafe_code)]
            // SAFETY: The complete destination lies in exclusive DMA RAM outside src.
            unsafe {
                write_volatile((p + i) as *mut u8, b)
            }
        }
        fence(Ordering::SeqCst);
        Ok(())
    }
}
