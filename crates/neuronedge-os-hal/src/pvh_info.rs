//! Little-endian Xen HVM boot records and bounded kernel arguments.
use crate::HalError::{self, InvalidBootInfo as Invalid};
use alloc::vec::Vec;
use core::net::Ipv4Addr;
/// Limit on the boot argument string, in bytes.
pub const MAX_CMDLINE_LEN: usize = 4096;
/// Maximum device count per guest.
pub const MAX_MMIO_DEVICES: usize = 8;
fn field<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], HalError> {
    bytes
        .get(at..at + N)
        .ok_or(Invalid)?
        .try_into()
        .map_err(|_| Invalid)
}
/// Xen version 1 fixed prefix.
#[derive(Debug)]
pub struct HvmStartInfo {
    /// Protocol version.
    pub version: u32,
    /// Xen flags.
    pub flags: u32,
    /// Module count.
    pub nr_modules: u32,
    /// Module array address.
    pub modlist_paddr: u64,
    /// Command-line address.
    pub cmdline_paddr: u64,
    /// ACPI root pointer.
    pub rsdp_paddr: u64,
    /// Map address.
    pub memmap_paddr: u64,
    /// Number of 24-byte entries.
    pub memmap_entries: u32,
}
impl HvmStartInfo {
    /// Decode a private copy. Validate pointed-to memory against guest RAM before use.
    pub fn parse(b: &[u8]) -> Result<Self, HalError> {
        if b.len() < 56 || u32::from_le_bytes(field(b, 0)?) != 0x336ec578 {
            return Err(Invalid);
        }
        let s = Self {
            version: u32::from_le_bytes(field(b, 4)?),
            flags: u32::from_le_bytes(field(b, 8)?),
            nr_modules: u32::from_le_bytes(field(b, 12)?),
            modlist_paddr: u64::from_le_bytes(field(b, 16)?),
            cmdline_paddr: u64::from_le_bytes(field(b, 24)?),
            rsdp_paddr: u64::from_le_bytes(field(b, 32)?),
            memmap_paddr: u64::from_le_bytes(field(b, 40)?),
            memmap_entries: u32::from_le_bytes(field(b, 48)?),
        };
        if s.version == 0 {
            return Err(Invalid);
        }
        for (p, n, size) in [
            (s.memmap_paddr, s.memmap_entries, 24),
            (s.modlist_paddr, s.nr_modules, 32),
        ] {
            if n != 0 && (p == 0 || p.checked_add(u64::from(n) * size).is_none()) {
                return Err(Invalid);
            }
        }
        Ok(s)
    }
}
/// One Xen physical memory extent.
#[derive(Debug)]
pub struct HvmMemmapTableEntry {
    /// Physical start.
    pub addr: u64,
    /// Length in bytes.
    pub size: u64,
    /// E820 memory type.
    pub kind: u32,
}
impl HvmMemmapTableEntry {
    /// Reject truncated, empty or wrapping entries.
    pub fn parse(b: &[u8]) -> Result<Self, HalError> {
        let addr = u64::from_le_bytes(field(b, 0)?);
        let size = u64::from_le_bytes(field(b, 8)?);
        if b.len() < 24 || size == 0 || addr.checked_add(size).is_none() {
            return Err(Invalid);
        }
        Ok(Self {
            addr,
            size,
            kind: u32::from_le_bytes(field(b, 16)?),
        })
    }
}
/// Boot harness action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    /// Run startup checks.
    #[default]
    Selftest,
    /// Start service.
    Serve,
    /// Wait for post-restore input on COM1.
    Preprovision,
    /// Simulate missing randomness.
    FailNoEntropy,
    /// Simulate missing time.
    FailNoClock,
}
/// Identity-mapped transport.
#[derive(Debug)]
pub struct MmioDevice {
    /// Physical address.
    pub base: u64,
    /// Region length.
    pub size: u64,
    /// Interrupt line.
    pub irq: u8,
}
/// Validated kernel options.
#[derive(Default, Debug)]
pub struct Cmdline {
    /// Device windows.
    pub devices: Vec<MmioDevice>,
    /// Action.
    pub mode: Mode,
    /// Guest address.
    pub ip: Option<Ipv4Addr>,
    /// Gateway.
    pub gw: Option<Ipv4Addr>,
    /// Listening port.
    pub port: Option<u16>,
    /// Trusted Unix base only if the boot channel is trusted.
    pub epoch: Option<u64>,
    /// Trusted client verification key.
    pub client_pk: Option<[u8; 32]>,
    /// Trusted grant issuer verification key.
    pub issuer_pk: Option<[u8; 32]>,
    /// Optional test harness idle limit.
    pub idle_timeout_secs: Option<u64>,
}
fn number(s: &str) -> Result<u64, HalError> {
    let (v, radix) = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .map_or((s, 10), |v| (v, 16));
    if v.starts_with('+') {
        return Err(Invalid);
    }
    u64::from_str_radix(v, radix).map_err(|_| Invalid)
}
/// First uncached address in the 32-bit Firecracker MMIO aperture.
pub const MMIO_REGION_START: u64 = 0xc000_0000;

#[cfg(any(test, target_os = "none"))]
pub(crate) fn validate_pool(
    mmio: &core::ops::Range<u64>,
    ram: &core::ops::Range<u64>,
    image: core::ops::Range<u64>,
) -> Result<(), crate::HalError> {
    if mmio.start >= mmio.end
        || mmio.end > 1 << 32
        || !aligned_window(mmio.start, mmio.end - mmio.start)
        || ram.start < 4096
        || ram.start >= ram.end
        || ram.end > MMIO_REGION_START
        || (ram.start | ram.end) & 4095 != 0
        || (ram.start < image.end && image.start < ram.end)
    {
        return Err(crate::HalError::Bounds);
    }
    Ok(())
}
// QEMU microvm packs naturally aligned 512-byte transports into pages.
// The page mapping is still 4 KiB. Grant the bus only its own device window.
pub(crate) fn aligned_window(base: u64, size: u64) -> bool {
    if base < MMIO_REGION_START {
        return false;
    }
    (base | size) & 4095 == 0
        || (size == 512 && base & 511 == 0 && (0xfeb0_0000..0xfeb1_0000).contains(&base))
}
/// Parse ASCII options without the terminating NUL. Ignore unrelated kernel options.
pub fn parse_cmdline(s: &str) -> Result<Cmdline, HalError> {
    if s.len() > MAX_CMDLINE_LEN || !s.is_ascii() || s.contains('\0') {
        return Err(Invalid);
    }
    fn key(v: &str) -> Result<[u8; 32], HalError> {
        if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Invalid);
        }
        let mut out = [0; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&v[2 * i..2 * i + 2], 16).map_err(|_| Invalid)?;
        }
        Ok(out)
    }
    let mut c = Cmdline::default();
    let mut mode = None;
    for arg in s.split_ascii_whitespace() {
        let (k, v) = arg.split_once('=').unwrap_or((arg, ""));
        match k {
            "virtio_mmio.device" => {
                if c.devices.len() >= MAX_MMIO_DEVICES {
                    return Err(Invalid);
                }
                let (sz, rest) = v.split_once('@').ok_or(Invalid)?;
                let (base, irq) = rest.split_once(':').ok_or(Invalid)?;
                let size = match sz.strip_suffix(['K', 'k']) {
                    Some(n) => number(n)?.checked_mul(1024).ok_or(Invalid)?,
                    None => number(sz)?,
                };
                let base = number(base)?;
                let irq = u8::try_from(number(irq)?).map_err(|_| Invalid)?;
                let end = base.checked_add(size).ok_or(Invalid)?;
                if base == 0
                    || size == 0
                    || irq == 0
                    || end > 1 << 32
                    || !aligned_window(base, size)
                    || c.devices
                        .iter()
                        .any(|d| base < d.base + d.size && d.base < end)
                {
                    return Err(Invalid);
                }
                c.devices.push(MmioDevice { base, size, irq });
            }
            "neuronedge-os.mode" if mode.is_none() => {
                mode = Some(match v {
                    "selftest" => Mode::Selftest,
                    "serve" => Mode::Serve,
                    "preprovision" => Mode::Preprovision,
                    "fail_no_entropy" => Mode::FailNoEntropy,
                    "fail_no_clock" => Mode::FailNoClock,
                    _ => return Err(Invalid),
                })
            }
            "neuronedge-os.client_pk" if c.client_pk.is_none() => c.client_pk = Some(key(v)?),
            "neuronedge-os.issuer_pk" if c.issuer_pk.is_none() => c.issuer_pk = Some(key(v)?),
            "neuronedge-os.idle_timeout_secs" if c.idle_timeout_secs.is_none() => {
                let n = number(v)?;
                if n == 0 || n.checked_mul(1_000_000_000).is_none() {
                    return Err(Invalid);
                }
                c.idle_timeout_secs = Some(n);
            }
            "neuronedge-os.ip" if c.ip.is_none() => c.ip = Some(v.parse().map_err(|_| Invalid)?),
            "neuronedge-os.gw" if c.gw.is_none() => c.gw = Some(v.parse().map_err(|_| Invalid)?),
            "neuronedge-os.port" if c.port.is_none() => {
                let p = u16::try_from(number(v)?).map_err(|_| Invalid)?;
                if p == 0 {
                    return Err(Invalid);
                }
                c.port = Some(p)
            }
            "neuronedge-os.epoch" if c.epoch.is_none() => c.epoch = Some(number(v)?),
            _ if k.starts_with("neuronedge-os.") => return Err(Invalid),
            _ => {}
        }
    }
    c.mode = mode.unwrap_or_default();
    if (c.mode == Mode::Serve && (c.client_pk.is_none() || c.issuer_pk.is_none()))
        || (c.mode == Mode::Preprovision && c.client_pk.is_some() != c.issuer_pk.is_some())
    {
        return Err(Invalid);
    }
    Ok(c)
}

/// Require one type-1 extent covering the complete pool, with no reserved overlap.
pub fn check_dma_ram(
    map: &[HvmMemmapTableEntry],
    pool: core::ops::Range<u64>,
    image: core::ops::Range<u64>,
) -> Result<(), HalError> {
    const HVM_MEMMAP_TYPE_RAM: u32 = 1;
    if pool.start >= pool.end
        || pool.end > MMIO_REGION_START
        || (pool.start < image.end && image.start < pool.end)
    {
        return Err(Invalid);
    }
    let mut covered = false;
    for m in map {
        let end = m.addr.checked_add(m.size).ok_or(Invalid)?;
        if m.addr < pool.end && pool.start < end {
            if m.kind != HVM_MEMMAP_TYPE_RAM {
                return Err(Invalid);
            }
            covered |= m.addr <= pool.start && end >= pool.end;
        }
    }
    covered.then_some(()).ok_or(Invalid)
}
/// Parse a complete serial provisioning command without its newline.
pub fn provision_command(line: &str) -> Result<(u64, u64), HalError> {
    let (g, e) = line
        .strip_prefix("PROVISION gen=")
        .and_then(|v| v.split_once(" epoch="))
        .ok_or(Invalid)?;
    if !g.bytes().chain(e.bytes()).all(|b| b.is_ascii_digit()) {
        return Err(Invalid);
    }
    let generation = number(g)?;
    if generation == 0 {
        return Err(Invalid);
    }
    Ok((generation, number(e)?))
}
