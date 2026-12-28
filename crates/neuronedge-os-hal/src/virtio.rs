//! Bounded split queues.
use crate::{
    entropy::{EntropySourceKind, RawEntropySource},
    HalError::{self, Bounds, Descriptor, Device},
};
use alloc::{vec, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{fence, Ordering},
};
/// Hard limit including indirect links.
pub const MAX_DESC_CHAIN: usize = 32;
/// Maximum indirect table size.
pub const MAX_INDIRECT_DESCS: usize = 32;
/// Global cap, further limited by each transport.
pub const MAX_FRAME_BYTES: usize = 65536;
/// Descriptor points to a second table.
pub const VRING_DESC_F_INDIRECT: u16 = 4;
/// A bus owns a single device window and an exclusive contiguous DMA pool.
/// Implementations must check every transfer. Keep the pool reserved while
/// the bus lives, including when a failed reset forces the driver to leak it.
/// External pool owners must independently confirm reset before reuse.
pub trait MmioBus {
    /// Accessible DMA bytes, excluding private kernel memory.
    fn dma_range(&self) -> Range<u64>;
    /// Read a device register.
    fn read32(&mut self, offset: u64) -> Result<u32, HalError>;
    /// Write a device register.
    fn write32(&mut self, offset: u64, val: u32) -> Result<(), HalError>;
    /// Snapshot a shared range.
    fn dma_read(&mut self, phys_addr: u64, dst: &mut [u8]) -> Result<(), HalError>;
    /// Publish private bytes.
    fn dma_write(&mut self, phys_addr: u64, src: &[u8]) -> Result<(), HalError>;
}
/// Owned immutable snapshot, with no shared pointers.
#[derive(Eq, PartialEq, zeroize::ZeroizeOnDrop)]
pub struct PrivateFrame(Vec<u8>);
impl core::fmt::Debug for PrivateFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PrivateFrame([REDACTED; {} bytes])", self.0.len())
    }
}
impl PrivateFrame {
    /// Borrow only the private copy.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}
fn checked(pool: &Range<u64>, addr: u64, len: usize, align: u64) -> Result<Range<u64>, HalError> {
    let end = addr.checked_add(len as u64).ok_or(Bounds)?;
    if addr == 0 || addr < pool.start || end > pool.end || len == 0 || !addr.is_multiple_of(align) {
        return Err(Bounds);
    }
    Ok(addr..end)
}
fn reserve(
    pool: &Range<u64>,
    used: &mut Vec<Range<u64>>,
    addr: u64,
    len: usize,
    align: u64,
) -> Result<(), HalError> {
    let r = checked(pool, addr, len, align)?;
    if used.iter().any(|u| u.start < r.end && r.start < u.end) {
        return Err(Descriptor);
    }
    used.push(r);
    Ok(())
}
/// Follow readable split descriptors. Reserve entire tables against payload aliases.
/// Payload starts must be eight-byte aligned in the assigned DMA pool.
pub fn copy_descriptor_chain_once(
    bus: &mut impl MmioBus,
    table: u64,
    queue_size: u16,
    head: u16,
    max: usize,
) -> Result<PrivateFrame, HalError> {
    if !queue_size.is_power_of_two() || queue_size > 32768 || max == 0 || max > MAX_FRAME_BYTES {
        return Err(Bounds);
    }
    let pool = bus.dma_range();
    let mut ranges = Vec::new();
    reserve(&pool, &mut ranges, table, queue_size as usize * 16, 16)?;
    let mut visited = vec![0u64; (queue_size as usize).div_ceil(64)];
    let (mut base, mut count, mut idx) = (table, queue_size, head);
    let mut indirect = false;
    let mut frame = PrivateFrame(Vec::with_capacity(max));
    let bytes = &mut frame.0;
    for _ in 0..MAX_DESC_CHAIN {
        if idx >= count {
            return Err(Descriptor);
        }
        let word = &mut visited[idx as usize / 64];
        let bit = 1u64 << (idx % 64);
        if *word & bit != 0 {
            return Err(Descriptor);
        }
        *word |= bit;
        let mut d = [0; 16];
        bus.dma_read(base + 16 * u64::from(idx), &mut d)?;
        let addr = u64::from_le_bytes(d[..8].try_into().map_err(|_| Descriptor)?);
        let len = u32::from_le_bytes(d[8..12].try_into().map_err(|_| Descriptor)?) as usize;
        let flags = u16::from_le_bytes([d[12], d[13]]);
        if flags == VRING_DESC_F_INDIRECT {
            if indirect || len == 0 || !len.is_multiple_of(16) || len > 16 * MAX_INDIRECT_DESCS {
                return Err(Descriptor);
            }
            reserve(&pool, &mut ranges, addr, len, 16)?;
            indirect = true;
            base = addr;
            count = (len / 16) as u16;
            idx = 0;
            visited.fill(0);
            continue;
        }
        if flags & !1 != 0 || len == 0 || len > max - bytes.len() {
            return Err(Descriptor);
        }
        reserve(&pool, &mut ranges, addr, len, 8)?;
        let start = bytes.len();
        bytes.resize(start + len, 0);
        bus.dma_read(addr, &mut bytes[start..])?;
        if flags == 0 {
            return Ok(frame);
        }
        idx = u16::from_le_bytes([d[14], d[15]]);
    }
    Err(Descriptor)
}
/// Supported MMIO device types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    /// Ethernet.
    Net,
    /// Read-only sectors.
    Blk,
    /// Random source.
    Rng,
    /// Guest socket transport.
    Vsock,
}
/// Read the transport revision and device identity once.
pub fn probe_mmio_device(b: &mut impl MmioBus) -> Result<(u32, DeviceKind), HalError> {
    if b.read32(0)? != 0x74726976 {
        return Err(Device);
    }
    let v = b.read32(4)?;
    if !matches!(v, 1 | 2) {
        return Err(Device);
    }
    Ok((
        v,
        match b.read32(8)? {
            1 => DeviceKind::Net,
            2 => DeviceKind::Blk,
            4 => DeviceKind::Rng,
            19 => DeviceKind::Vsock,
            _ => return Err(Device),
        },
    ))
}
const STATUS: u64 = 0x70;
const STRIDE: u64 = 0x20000;
const DATA: u64 = 0x4000;
const POLLS: usize = 100_000;
// A failed reset does not release ownership of the DMA pool. The platform
// must quarantine it until reset is acknowledged.
fn reset(b: &mut impl MmioBus) -> Result<(), HalError> {
    let write = b.write32(STATUS, 0);
    fence(Ordering::SeqCst);
    write?;
    for _ in 0..POLLS {
        if b.read32(STATUS)? == 0 {
            fence(Ordering::SeqCst);
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(HalError::Timeout)
}
// Dropping an owning bus may return its pool to an allocator. Leak that
// capability on failed acknowledgement instead of allowing DMA into reused RAM.
fn shutdown<B: MmioBus>(slot: &mut Option<B>) {
    if let Some(mut bus) = slot.take() {
        if reset(&mut bus).is_err() {
            core::mem::forget(bus);
        }
    }
}
fn negotiate(b: &mut impl MmioBus, kind: DeviceKind) -> Result<u32, HalError> {
    let (v, id) = probe_mmio_device(b)?;
    if id != kind {
        return Err(Device);
    }
    reset(b)?;
    b.write32(STATUS, 1)?;
    b.write32(STATUS, 3)?;
    b.write32(0x14, 0)?;
    let low = b.read32(0x10)?;
    let features = match kind {
        DeviceKind::Net => 32,
        DeviceKind::Blk => low & 32,
        _ => 0,
    };
    if low & features != features {
        return Err(Device);
    }
    b.write32(0x24, 0)?;
    b.write32(0x20, features)?;
    if v == 2 {
        b.write32(0x14, 1)?;
        if b.read32(0x10)? & 1 == 0 {
            return Err(Device);
        }
        b.write32(0x24, 1)?;
        b.write32(0x20, 1)?;
        b.write32(STATUS, 11)?;
        if b.read32(STATUS)? != 11 {
            return Err(Device);
        }
    } else {
        b.write32(0x28, 4096)?
    }
    Ok(v)
}
fn ready(b: &mut impl MmioBus, v: u32) -> Result<(), HalError> {
    let status = if v == 2 { 15 } else { 7 };
    b.write32(STATUS, status)?;
    if b.read32(STATUS)? != status {
        return Err(Device);
    }
    Ok(())
}
fn desc(addr: u64, len: usize, flags: u16, next: u16) -> [u8; 16] {
    let mut d = [0; 16];
    d[..8].copy_from_slice(&addr.to_le_bytes());
    d[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    d[12..14].copy_from_slice(&flags.to_le_bytes());
    d[14..].copy_from_slice(&next.to_le_bytes());
    d
}
// One outstanding request. Never recover addresses or capacities from shared descriptors.
#[derive(PartialEq)]
enum Request {
    Idle,
    Pending,
    Late(usize),
    Failed,
}
struct Queue {
    base: u64,
    avail: u64,
    used: u64,
    id: u32,
    size: u16,
    index: u16,
    request: Request,
}
impl Queue {
    fn setup(b: &mut impl MmioBus, v: u32, id: u32, start: u64) -> Result<Self, HalError> {
        let base = start.checked_add(STRIDE * id as u64).ok_or(Bounds)?;
        checked(&b.dma_range(), base, STRIDE as usize, 4096)?;
        b.write32(0x30, id)?;
        let max = b.read32(0x34)?;
        if max == 0 || b.read32(if v == 2 { 0x44 } else { 0x40 })? != 0 {
            return Err(Device);
        }
        let size = 1u16 << (max.min(256).ilog2());
        let avail = base + 16 * u64::from(size);
        let used = (avail + 6 + 2 * u64::from(size) + 4095) & !4095;
        b.dma_write(base, &vec![0; DATA as usize])?;
        b.write32(0x38, u32::from(size))?;
        if v == 2 {
            for (reg, a) in [(0x80, base), (0x90, avail), (0xa0, used)] {
                b.write32(reg, a as u32)?;
                b.write32(reg + 4, (a >> 32) as u32)?
            }
            b.write32(0x44, 1)?;
        } else {
            b.write32(0x3c, 4096)?;
            b.write32(0x40, u32::try_from(base >> 12).map_err(|_| Bounds)?)?;
        }
        Ok(Self {
            base,
            avail,
            used,
            id,
            size,
            index: 0,
            request: Request::Idle,
        })
    }
    fn data(&self) -> u64 {
        self.base + DATA
    }
    fn publish(&mut self, b: &mut impl MmioBus, descs: &[[u8; 16]]) -> Result<(), HalError> {
        if self.request != Request::Idle || descs.len() > self.size as usize {
            return Err(Device);
        }
        for (i, d) in descs.iter().enumerate() {
            b.dma_write(self.base + i as u64 * 16, d)?
        }
        b.dma_write(
            self.avail + 4 + 2 * u64::from(self.index % self.size),
            &[0, 0],
        )?;
        self.request = Request::Failed;
        fence(Ordering::SeqCst);
        b.dma_write(self.avail + 2, &self.index.wrapping_add(1).to_le_bytes())?;
        fence(Ordering::SeqCst);
        b.write32(0x50, self.id)?;
        self.request = Request::Pending;
        Ok(())
    }
    fn complete(&mut self, b: &mut impl MmioBus, cap: usize) -> Result<Option<usize>, HalError> {
        if self.request != Request::Pending {
            return Err(Device);
        }
        // A failed read or malformed completion permanently retires this queue.
        // Only the producer index may be polled while the device owns the request.
        self.request = Request::Failed;
        let mut idx = [0; 2];
        b.dma_read(self.used + 2, &mut idx)?;
        match u16::from_le_bytes(idx).wrapping_sub(self.index) {
            0 => {
                self.request = Request::Pending;
                return Ok(None);
            }
            1 => {}
            _ => return Err(Device),
        }
        fence(Ordering::SeqCst);
        let mut e = [0; 8];
        b.dma_read(
            self.used + 4 + 8 * u64::from(self.index % self.size),
            &mut e,
        )?;
        let len = u32::from_le_bytes(e[4..].try_into().map_err(|_| Device)?) as usize;
        if e[..4] != [0; 4] || len > cap {
            return Err(Device);
        }

        self.index = self.index.wrapping_add(1);
        let irq = b.read32(0x60)? & 3;
        if irq != 0 {
            b.write32(0x64, irq)?
        }
        self.request = Request::Idle;
        Ok(Some(len))
    }
    fn wait(&mut self, b: &mut impl MmioBus, cap: usize) -> Result<usize, HalError> {
        for _ in 0..POLLS {
            if let Some(n) = self.complete(b, cap)? {
                return Ok(n);
            }
            core::hint::spin_loop()
        }
        self.request = Request::Late(cap);
        Err(HalError::Timeout)
    }
    // Reap only the timed-out request, using its original bound. Never reuse
    // descriptors or payload space while the device still owns them.
    fn reclaim(&mut self, b: &mut impl MmioBus, wipe: bool) -> Result<(), HalError> {
        if let Request::Late(cap) = self.request {
            self.request = Request::Pending;
            if self.complete(b, cap)?.is_none() {
                self.request = Request::Late(cap);
                return Err(HalError::Timeout);
            }
            if wipe {
                self.erase_rng(b, cap)?;
            }
        }
        if self.request != Request::Idle {
            return Err(Device);
        }
        Ok(())
    }
    fn erase_rng(&mut self, b: &mut impl MmioBus, n: usize) -> Result<(), HalError> {
        self.request = Request::Failed;
        b.dma_write(self.data(), &[0; 256][..n])?;
        self.request = Request::Idle;
        Ok(())
    }
    fn post(&mut self, b: &mut impl MmioBus, cap: usize) -> Result<(), HalError> {
        self.publish(b, &[desc(self.data(), cap, 2, 0)])
    }
    fn snapshot(&self, b: &mut impl MmioBus, len: usize) -> Result<PrivateFrame, HalError> {
        if len == 0 {
            return Err(Device);
        }
        let mut frame = PrivateFrame(vec![0; len]);
        b.dma_read(self.data(), &mut frame.0)?;
        Ok(frame)
    }
}
struct Duplex<B> {
    bus: Option<B>,
    rx: Queue,
    tx: Queue,
    event: Option<Queue>,
    cap: usize,
    header: usize,
}
impl<B: MmioBus> Duplex<B> {
    fn setup(
        bus: &mut B,
        start: u64,
        kind: DeviceKind,
        cap: usize,
    ) -> Result<(Queue, Queue, Option<Queue>, usize), HalError> {
        let v = negotiate(bus, kind)?;
        let header = match (kind, v) {
            (DeviceKind::Net, 1) => 10,
            (DeviceKind::Net, _) => 12,
            _ => 0,
        };
        let mut rx = Queue::setup(bus, v, 0, start)?;
        let tx = Queue::setup(bus, v, 1, start)?;
        let mut event = if kind == DeviceKind::Vsock {
            Some(Queue::setup(bus, v, 2, start)?)
        } else {
            None
        };
        ready(bus, v)?;
        rx.post(bus, cap + header)?;
        if let Some(q) = &mut event {
            q.post(bus, 4)?;
        }
        Ok((rx, tx, event, header))
    }
    fn new(bus: B, start: u64, kind: DeviceKind, cap: usize) -> Result<Self, HalError> {
        let mut bus = Some(bus);
        let (rx, tx, event, header) = Self::setup(bus.as_mut().ok_or(Device)?, start, kind, cap)
            .inspect_err(|_| shutdown(&mut bus))?;
        Ok(Self {
            bus,
            rx,
            tx,
            event,
            cap,
            header,
        })
    }
    fn restart(&mut self, kind: DeviceKind) -> Result<(), HalError> {
        self.rx.request = Request::Failed;
        self.tx.request = Request::Failed;
        self.event = None;
        (self.rx, self.tx, self.event, self.header) = Self::setup(
            self.bus.as_mut().ok_or(Device)?,
            self.rx.base,
            kind,
            self.cap,
        )?;
        Ok(())
    }
    fn receive(&mut self) -> Result<Option<PrivateFrame>, HalError> {
        let bus = self.bus.as_mut().ok_or(Device)?;
        let Some(n) = self.rx.complete(bus, self.cap + self.header)? else {
            return Ok(None);
        };
        let snapshot = self.rx.snapshot(bus, n);
        self.rx.post(bus, self.cap + self.header)?;
        if n <= self.header {
            return Err(Device);
        }
        let mut f = snapshot?;
        f.0.drain(..self.header);
        Ok(Some(f))
    }
    fn send(&mut self, bytes: &[u8]) -> Result<(), HalError> {
        let bus = self.bus.as_mut().ok_or(Device)?;
        if bytes.is_empty() || bytes.len() > self.cap {
            return Err(Bounds);
        }
        self.tx.reclaim(bus, false)?;
        let mut frame = vec![0; self.header];
        frame.extend_from_slice(bytes);
        let a = self.tx.data();
        bus.dma_write(a, &frame)?;
        self.tx.publish(bus, &[desc(a, frame.len(), 0, 0)])?;
        self.tx.wait(bus, 0)?;
        Ok(())
    }
}
/// Ethernet split queues without offloads.
pub struct VirtioNetDevice<B: MmioBus> {
    inner: Duplex<B>,
    mac: [u8; 6],
}
impl<B: MmioBus> VirtioNetDevice<B> {
    /// Reserve two 128 KiB slots at the page-aligned pool start.
    pub fn new(bus: B, start: u64) -> Result<Self, HalError> {
        let inner = Duplex::new(bus, start, DeviceKind::Net, 2048)?;
        let mut device = Self { inner, mac: [0; 6] };
        device.read_mac()?;
        Ok(device)
    }
    fn read_mac(&mut self) -> Result<(), HalError> {
        let bus = self.inner.bus.as_mut().ok_or(Device)?;
        let mut mac = [0; 6];
        mac[..4].copy_from_slice(&bus.read32(0x100)?.to_le_bytes());
        mac[4..].copy_from_slice(&bus.read32(0x104)?.to_le_bytes()[..2]);
        self.mac = mac;
        Ok(())
    }
    /// Reset the device and reconfigure both queues.
    pub fn reset_device(&mut self) -> Result<(), HalError> {
        self.inner.restart(DeviceKind::Net)?;
        self.read_mac()
    }
    /// Negotiated hardware address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }
    /// Poll once and remove the transport header.
    pub fn receive(&mut self) -> Result<Option<PrivateFrame>, HalError> {
        self.inner.receive()
    }
    /// Send a complete Ethernet frame.
    pub fn transmit(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.inner.send(frame)
    }
}
/// Notification from the vsock event queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsockEvent {
    /// Discard all existing connections and refresh the guest CID.
    TransportReset,
}
/// Raw vsock packet queues. The caller handles stream state and credit.
pub struct VirtioVsockDevice<B: MmioBus>(Duplex<B>);
impl<B: MmioBus> VirtioVsockDevice<B> {
    /// Configure RX, TX and event queues in three consecutive 128 KiB slots.
    pub fn new(bus: B, start: u64) -> Result<Self, HalError> {
        Ok(Self(Duplex::new(bus, start, DeviceKind::Vsock, 16384)?))
    }
    /// Reset the transport and repost RX and event buffers.
    pub fn reset_device(&mut self) -> Result<(), HalError> {
        self.0.restart(DeviceKind::Vsock)
    }
    /// Poll one four-byte event and immediately replenish the queue.
    pub fn poll_event(&mut self) -> Result<Option<VsockEvent>, HalError> {
        let q = self.0.event.as_mut().ok_or(Device)?;
        let b = self.0.bus.as_mut().ok_or(Device)?;
        let Some(n) = q.complete(b, 4)? else {
            return Ok(None);
        };
        let mut id = [0; 4];
        let read = if n == 4 {
            b.dma_read(q.data(), &mut id)
        } else {
            Err(Device)
        };
        q.post(b, 4)?;
        read?;
        match u32::from_le_bytes(id) {
            0 => Ok(Some(VsockEvent::TransportReset)),
            _ => Err(Device),
        }
    }
    /// Poll for a private packet including its vsock header.
    pub fn receive(&mut self) -> Result<Option<PrivateFrame>, HalError> {
        self.0.receive()
    }
    /// Send a bounded vsock packet including its header.
    pub fn transmit(&mut self, packet: &[u8]) -> Result<(), HalError> {
        self.0.send(packet)
    }
}
/// One bounded entropy request at a time.
pub struct VirtioRngDevice<B: MmioBus> {
    bus: Option<B>,
    q: Queue,
}
impl<B: MmioBus> VirtioRngDevice<B> {
    /// Initialize queue zero.
    pub fn new(bus: B, start: u64) -> Result<Self, HalError> {
        let mut bus = Some(bus);
        let q =
            Self::setup(bus.as_mut().ok_or(Device)?, start).inspect_err(|_| shutdown(&mut bus))?;
        Ok(Self { bus, q })
    }
    /// Reset and negotiate a new request queue at the reserved address.
    pub fn reset_device(&mut self) -> Result<(), HalError> {
        self.q.request = Request::Failed;
        self.q = Self::setup(self.bus.as_mut().ok_or(Device)?, self.q.base)?;
        Ok(())
    }
    fn setup(bus: &mut B, start: u64) -> Result<Queue, HalError> {
        let v = negotiate(bus, DeviceKind::Rng)?;
        let q = Queue::setup(bus, v, 0, start)?;
        ready(bus, v)?;
        Ok(q)
    }
    /// Reject short responses.
    pub fn read(&mut self, n: usize) -> Result<PrivateFrame, HalError> {
        let bus = self.bus.as_mut().ok_or(Device)?;
        if n == 0 || n > 256 {
            return Err(Bounds);
        }
        self.q.reclaim(bus, true)?;
        self.q.post(bus, n)?;
        let len = self.q.wait(bus, n)?;
        let result = if len == n {
            self.q.snapshot(bus, n)
        } else {
            Err(Device)
        };
        self.q.erase_rng(bus, n)?;
        result
    }
}
impl<B: MmioBus> RawEntropySource for VirtioRngDevice<B> {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<EntropySourceKind, HalError> {
        if out.is_empty() {
            return Err(Bounds);
        }
        for chunk in out.chunks_mut(256) {
            chunk.copy_from_slice(self.read(chunk.len())?.bytes());
        }
        Ok(EntropySourceKind::VirtioRng)
    }
}
/// Read-only block interface. No write requests are exposed.
pub struct VirtioBlkDevice<B: MmioBus> {
    bus: Option<B>,
    q: Queue,
}
impl<B: MmioBus> VirtioBlkDevice<B> {
    /// Initialize the request queue.
    pub fn new(bus: B, start: u64) -> Result<Self, HalError> {
        let mut bus = Some(bus);
        let q =
            Self::setup(bus.as_mut().ok_or(Device)?, start).inspect_err(|_| shutdown(&mut bus))?;
        Ok(Self { bus, q })
    }
    /// Reset and negotiate a new request queue at the reserved address.
    pub fn reset_device(&mut self) -> Result<(), HalError> {
        self.q.request = Request::Failed;
        self.q = Self::setup(self.bus.as_mut().ok_or(Device)?, self.q.base)?;
        Ok(())
    }
    fn setup(bus: &mut B, start: u64) -> Result<Queue, HalError> {
        let v = negotiate(bus, DeviceKind::Blk)?;
        let q = Queue::setup(bus, v, 0, start)?;
        if q.size < 3 {
            return Err(Device);
        }
        ready(bus, v)?;
        Ok(q)
    }
    /// Read up to 128 consecutive 512-byte sectors.
    pub fn read_sectors(&mut self, sector: u64, count: u16) -> Result<PrivateFrame, HalError> {
        let bus = self.bus.as_mut().ok_or(Device)?;
        if count == 0 || count > 128 || sector.checked_add(u64::from(count)).is_none() {
            return Err(Bounds);
        }
        self.q.reclaim(bus, false)?;
        let n = usize::from(count) * 512;
        let data = self.q.data();
        let status = data + n as u64;
        let mut req = [0; 16];
        req[8..].copy_from_slice(&sector.to_le_bytes());
        bus.dma_write(data - 16, &req)?;
        bus.dma_write(status, &[255])?;
        self.q.publish(
            bus,
            &[
                desc(data - 16, 16, 1, 1),
                desc(data, n, 3, 2),
                desc(status, 1, 2, 0),
            ],
        )?;
        if self.q.wait(bus, n + 1)? != n + 1 {
            return Err(Device);
        }
        let mut code = [255];
        bus.dma_read(status, &mut code)?;
        if code != [0] {
            return Err(Device);
        }
        self.q.snapshot(bus, n)
    }
}

impl<B: MmioBus> Drop for VirtioRngDevice<B> {
    fn drop(&mut self) {
        shutdown(&mut self.bus);
    }
}
impl<B: MmioBus> Drop for VirtioNetDevice<B> {
    fn drop(&mut self) {
        shutdown(&mut self.inner.bus);
    }
}
impl<B: MmioBus> Drop for VirtioVsockDevice<B> {
    fn drop(&mut self) {
        shutdown(&mut self.0.bus);
    }
}
impl<B: MmioBus> Drop for VirtioBlkDevice<B> {
    fn drop(&mut self) {
        shutdown(&mut self.bus);
    }
}
#[cfg(test)]
mod tests;
