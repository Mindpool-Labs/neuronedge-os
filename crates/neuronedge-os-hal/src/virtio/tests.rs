use super::*;
const BASE: u64 = 4096;
const PAY: u64 = 0x5000;
struct Mock {
    mem: Vec<u8>,
    reads: Vec<Range<u64>>,
    v: u32,
    id: u32,
    status: u32,
    feature_page: u32,
    features: u32,
    high: u32,
    magic: u32,
    block_ok: bool,
    selected: u32,
    configured: u32,
    resets: alloc::rc::Rc<core::cell::Cell<u32>>,
    polling: bool,
    auto: bool,
    fail_reset: bool,
    released: alloc::rc::Rc<core::cell::Cell<bool>>,
}
impl Mock {
    fn new(v: u32, id: u32) -> Self {
        Self {
            mem: vec![0; 0x70000],
            reads: Vec::new(),
            v,
            id,
            status: 0,
            feature_page: 0,
            features: 32,
            high: 1,
            magic: 0x74726976,
            block_ok: false,
            selected: 0,
            configured: 0,
            resets: Default::default(),
            polling: false,
            auto: false,
            fail_reset: false,
            released: Default::default(),
        }
    }
    fn put(&mut self, addr: u64, data: &[u8]) {
        self.mem[addr as usize..addr as usize + data.len()].copy_from_slice(data)
    }
    fn finish(&mut self, q: u64, n: u32) {
        // Eight descriptors put the used ring in the second page.
        self.put(q + 4098, &1u16.to_le_bytes());
        self.put(q + 4104, &n.to_le_bytes());
    }
}
impl MmioBus for Mock {
    fn dma_range(&self) -> Range<u64> {
        BASE..self.mem.len() as u64
    }
    fn read32(&mut self, o: u64) -> Result<u32, HalError> {
        Ok(match o {
            0 => self.magic,
            4 => self.v,
            8 => self.id,
            0x10 if self.feature_page == 0 => self.features,
            0x10 => self.high,
            0x34 => 8,
            STATUS => self.status,
            0x100 => 0x04030201,
            0x104 => 0x0605,
            _ => 0,
        })
    }
    fn write32(&mut self, o: u64, v: u32) -> Result<(), HalError> {
        match o {
            STATUS if v == 0 && self.fail_reset => return Err(Device),
            STATUS if v == 0 => {
                self.status = 0;
                self.configured = 0;
                self.resets.set(self.resets.get() + 1);
            }
            STATUS if v & 4 != 0 && self.id == 19 && self.configured != 7 => return Err(Device),
            STATUS => self.status = v,
            0x30 => self.selected = v,
            0x44 | 0x40 if v != 0 => self.configured |= 1 << self.selected,
            0x50 if self.auto => {
                let idx = u16::from_le_bytes([
                    self.mem[BASE as usize + 130],
                    self.mem[BASE as usize + 131],
                ]);
                self.put(BASE + 4098, &idx.to_le_bytes());
                self.put(
                    BASE + 4104 + 8 * u64::from((idx - 1) % 8),
                    &256u32.to_le_bytes(),
                );
                self.put(PAY, &[idx as u8; 256]);
            }
            0x50 if self.block_ok => self.put(PAY + 512, &[0]),
            0x14 => self.feature_page = v,
            _ => {}
        }
        Ok(())
    }
    fn dma_write(&mut self, a: u64, src: &[u8]) -> Result<(), HalError> {
        self.put(a, src);
        Ok(())
    }
    fn dma_read(&mut self, a: u64, dst: &mut [u8]) -> Result<(), HalError> {
        let r = checked(&self.dma_range(), a, dst.len(), 1)?;
        let shared = &mut self.mem[a as usize..r.end as usize];
        if self.polling {
            dst.copy_from_slice(shared);
            return Ok(());
        }
        if self
            .reads
            .iter()
            .any(|old| old.start < r.end && r.start < old.end)
        {
            shared.fill(0xee);
            return Err(Descriptor);
        }
        self.reads.push(r);
        dst.copy_from_slice(shared);
        shared.fill(0xaa);
        Ok(())
    }
}
#[test]
fn direct_and_indirect_bytes_are_never_refetched() -> Result<(), HalError> {
    let mut b = Mock::new(2, 1);
    b.put(BASE, &desc(PAY, 3, 1, 1));
    b.put(BASE + 16, &desc(0x3000, 32, 4, 0));
    b.put(0x3000, &desc(PAY + 8, 2, 1, 1));
    b.put(0x3010, &desc(PAY + 16, 1, 0, 0));
    b.put(PAY, b"abc");
    b.put(PAY + 8, b"de");
    b.put(PAY + 16, b"f");
    let f = copy_descriptor_chain_once(&mut b, BASE, 2, 0, 6)?;
    b.mem.fill(0);
    assert_eq!(f.bytes(), b"abcdef");
    assert_eq!(b.reads.len(), 7);
    Ok(())
}
#[test]
fn cycles_aliases_and_invalid_indices_fail() {
    for (next, addr) in [(0, PAY + 8), (2, PAY + 8), (1, PAY), (1, BASE)] {
        let mut b = Mock::new(1, 1);
        b.put(BASE, &desc(PAY, 10, 1, next));
        b.put(BASE + 16, &desc(addr, 2, 0, 0));
        assert!(copy_descriptor_chain_once(&mut b, BASE, 2, 0, 64).is_err());
        assert!(b.reads.len() <= 3)
    }
}
#[test]
fn indirect_limits_and_nesting_fail() {
    for len in [0, 15, 16, 528] {
        let mut b = Mock::new(2, 1);
        b.put(BASE, &desc(0x3000, len, 4, 0));
        b.put(0x3000, &desc(PAY, 16, 4, 0));
        assert!(copy_descriptor_chain_once(&mut b, BASE, 2, 0, 64).is_err());
    }
}
#[test]
fn total_chain_budget_is_global() {
    let mut b = Mock::new(2, 1);
    for i in 0..33 {
        b.put(
            BASE + i * 16,
            &desc(PAY + i * 8, 8, if i == 32 { 0 } else { 1 }, i as u16 + 1),
        )
    }
    assert!(copy_descriptor_chain_once(&mut b, BASE, 64, 0, 512).is_err());
    assert_eq!(b.reads.len(), 64)
}
#[test]
fn reject_bad_lengths_flags_and_addresses_before_read() {
    for (a, n, flags) in [
        (PAY, 0, 0),
        (PAY, 65, 0),
        (PAY + 1, 1, 0),
        (0, 1, 0),
        (0x70000, 1, 0),
        (u64::MAX - 7, 16, 0),
        (PAY, 1, 2),
        (PAY, 1, 5),
    ] {
        let mut b = Mock::new(2, 4);
        b.put(BASE, &desc(a, n, flags, 0));
        assert!(copy_descriptor_chain_once(&mut b, BASE, 8, 0, 64).is_err());
        assert_eq!(b.reads.len(), 1);
    }
}
#[test]
fn network_rx_and_tx_snapshot_both_versions() -> Result<(), HalError> {
    for (v, hdr) in [(1, 10), (2, 12)] {
        let mut net = VirtioNetDevice::new(Mock::new(v, 1), BASE)?;
        assert_eq!(net.mac(), [1, 2, 3, 4, 5, 6]);
        let b = net.inner.bus.as_mut().ok_or(Device)?;
        b.put(PAY + hdr, b"ethernet");
        b.finish(BASE, hdr as u32 + 8);
        let frame = net.receive()?.ok_or(Device)?;
        let b = net.inner.bus.as_mut().ok_or(Device)?;
        assert_eq!(b.reads.len(), 3);
        b.put(PAY + hdr, b"attacker");
        assert_eq!(frame.bytes(), b"ethernet");
        b.finish(BASE + STRIDE, 0);
        net.transmit(b"private")?;
        let a = (PAY + STRIDE) as usize;
        assert_eq!(
            &net.inner.bus.as_mut().ok_or(Device)?.mem[a..a + hdr as usize],
            vec![0; hdr as usize]
        );
        assert!(net.transmit(&[0; 2049]).is_err());
    }
    Ok(())
}
#[test]
fn bad_transport_or_missing_features_fail() {
    for (v, id) in [(0, 1), (3, 1), (2, 0), (1, 3)] {
        assert!(probe_mmio_device(&mut Mock::new(v, id)).is_err())
    }
    let mut b = Mock::new(2, 1);
    b.magic = 0;
    assert!(probe_mmio_device(&mut b).is_err());
    let mut b = Mock::new(2, 1);
    b.high = 0;
    assert!(VirtioNetDevice::new(b, BASE).is_err());
    let mut b = Mock::new(1, 1);
    b.features = 0;
    assert!(VirtioNetDevice::new(b, BASE).is_err());
}
#[test]
fn bounded_rng_and_vsock() -> Result<(), HalError> {
    let mut rng = VirtioRngDevice::new(Mock::new(2, 4), BASE)?;
    assert!(rng.read(257).is_err());
    rng.bus
        .as_mut()
        .ok_or(Device)?
        .put(PAY, &core::array::from_fn::<_, 64, _>(|i| i as u8));
    rng.bus.as_mut().ok_or(Device)?.finish(BASE, 64);
    assert_eq!(rng.read(64)?.bytes()[63], 63);
    let mut socket = VirtioVsockDevice::new(Mock::new(1, 19), BASE)?;
    socket.0.bus.as_mut().ok_or(Device)?.put(PAY, b"message");
    socket.0.bus.as_mut().ok_or(Device)?.finish(BASE, 7);
    assert_eq!(socket.receive()?.ok_or(Device)?.bytes(), b"message");
    assert!(socket.transmit(&[0; 16385]).is_err());
    Ok(())
}
#[test]
fn block_sector_data_and_status_are_separate() -> Result<(), HalError> {
    let mut blk = VirtioBlkDevice::new(Mock::new(2, 2), BASE)?;
    assert!(blk.read_sectors(0, 129).is_err());
    assert!(blk.read_sectors(u64::MAX, 1).is_err());
    blk.bus.as_mut().ok_or(Device)?.finish(BASE, 513);
    blk.bus.as_mut().ok_or(Device)?.put(PAY, &[9; 512]);
    // A missing status write leaves the failure sentinel in place.
    assert!(blk.read_sectors(10, 1).is_err());
    assert_eq!(blk.bus.as_mut().ok_or(Device)?.reads.len(), 3);
    let mut blk = VirtioBlkDevice::new(Mock::new(1, 2), BASE)?;
    blk.bus.as_mut().ok_or(Device)?.finish(BASE, 513);
    blk.bus.as_mut().ok_or(Device)?.put(PAY, &[9; 512]);
    blk.bus.as_mut().ok_or(Device)?.block_ok = true;
    assert_eq!(blk.read_sectors(10, 1)?.bytes(), &[9; 512]);
    assert_eq!(blk.bus.as_mut().ok_or(Device)?.reads.len(), 4);
    Ok(())
}
#[test]
fn oversized_or_wrong_completion_never_reads_payload() -> Result<(), HalError> {
    for (id, n) in [(1, 24), (0, 2061)] {
        let mut net = VirtioNetDevice::new(Mock::new(2, 1), BASE)?;
        net.inner.bus.as_mut().ok_or(Device)?.finish(BASE, n);
        net.inner
            .bus
            .as_mut()
            .ok_or(Device)?
            .put(BASE + 4100, &[id]);
        assert!(net.receive().is_err());
        assert_eq!(net.inner.bus.as_mut().ok_or(Device)?.reads.len(), 2);
    }
    Ok(())
}

#[test]
fn malformed_completion_cannot_be_retried() -> Result<(), HalError> {
    let mut net = VirtioNetDevice::new(Mock::new(2, 1), BASE)?;
    net.inner.bus.as_mut().ok_or(Device)?.finish(BASE, 9999);
    assert!(net.receive().is_err());
    net.inner.bus.as_mut().ok_or(Device)?.finish(BASE, 64);
    net.inner.bus.as_mut().ok_or(Device)?.reads.clear();
    assert!(net.receive().is_err());
    assert!(net.inner.bus.as_mut().ok_or(Device)?.reads.is_empty());
    Ok(())
}

#[test]
fn zero_rx_reposts_same_buffer() -> Result<(), HalError> {
    let mut net = VirtioNetDevice::new(Mock::new(2, 1), BASE)?;
    let old = net.inner.bus.as_mut().ok_or(Device)?.mem[4096..4112].to_vec();
    net.inner.bus.as_mut().ok_or(Device)?.finish(BASE, 0);
    assert_eq!(net.receive(), Err(Device));
    assert_eq!(net.inner.bus.as_mut().ok_or(Device)?.mem[4096..4112], old);
    assert_eq!(net.inner.bus.as_mut().ok_or(Device)?.mem[4096 + 130], 2);
    assert!(net.inner.rx.request == Request::Pending);
    Ok(())
}
#[test]
fn raw_rng_erases_each_dma_chunk() -> Result<(), HalError> {
    let mut rng = VirtioRngDevice::new(Mock::new(2, 4), BASE)?;
    rng.bus.as_mut().ok_or(Device)?.auto = true;
    rng.bus.as_mut().ok_or(Device)?.polling = true;
    let mut out = [0; 1024];
    rng.fill_raw(&mut out)?;
    for (i, c) in out.as_chunks::<256>().0.iter().enumerate() {
        assert_eq!(c, &[1 + i as u8; 256]);
    }
    assert_eq!(
        &rng.bus.as_mut().ok_or(Device)?.mem[PAY as usize..PAY as usize + 256],
        &[0; 256]
    );
    Ok(())
}

#[test]
fn vsock_requires_three_queues_and_reposts_events() -> Result<(), HalError> {
    for version in [1, 2] {
        let mut b = Mock::new(version, 19);
        negotiate(&mut b, DeviceKind::Vsock)?;
        Queue::setup(&mut b, version, 0, BASE)?;
        Queue::setup(&mut b, version, 1, BASE)?;
        assert_eq!(ready(&mut b, version), Err(Device));
        let mut s = VirtioVsockDevice::new(b, BASE)?;
        let q = BASE + 2 * STRIDE;
        s.0.bus.as_mut().ok_or(Device)?.polling = true;
        assert_eq!(s.0.bus.as_mut().ok_or(Device)?.configured, 7);
        assert_eq!(s.poll_event()?, None);
        s.0.bus.as_mut().ok_or(Device)?.finish(q, 4);
        assert_eq!(s.poll_event()?, Some(VsockEvent::TransportReset));
        assert_eq!(s.0.bus.as_mut().ok_or(Device)?.mem[q as usize + 130], 2);
        s.0.bus
            .as_mut()
            .ok_or(Device)?
            .put(q + 4098, &2u16.to_le_bytes());
        s.0.bus
            .as_mut()
            .ok_or(Device)?
            .put(q + 4112, &4u32.to_le_bytes());
        s.0.bus
            .as_mut()
            .ok_or(Device)?
            .put(q + DATA, &1u32.to_le_bytes());
        assert_eq!(s.poll_event(), Err(Device));
        assert_eq!(s.0.bus.as_mut().ok_or(Device)?.mem[q as usize + 130], 3);
        s.reset_device()?;
        assert_eq!(s.poll_event()?, None);
    }
    Ok(())
}
#[test]
fn drop_resets_all_devices_and_frames_are_scrubbed() -> Result<(), HalError> {
    fn scrubbed<T: zeroize::ZeroizeOnDrop>() {}
    scrubbed::<PrivateFrame>();
    for id in [1, 2, 4, 19] {
        let b = Mock::new(2, id);
        let resets = b.resets.clone();
        match id {
            1 => drop(VirtioNetDevice::new(b, BASE)?),
            2 => drop(VirtioBlkDevice::new(b, BASE)?),
            4 => drop(VirtioRngDevice::new(b, BASE)?),
            _ => drop(VirtioVsockDevice::new(b, BASE)?),
        }
        assert_eq!(resets.get(), 2);
    }
    Ok(())
}
#[test]
fn late_rng_reclaims_original_length_before_reuse() -> Result<(), HalError> {
    let mut rng = VirtioRngDevice::new(Mock::new(2, 4), BASE)?;
    rng.bus.as_mut().ok_or(Device)?.polling = true;
    assert_eq!(rng.read(64), Err(HalError::Timeout));
    rng.bus.as_mut().ok_or(Device)?.put(PAY, &[7; 64]);
    assert_eq!(rng.read(32), Err(HalError::Timeout));
    assert_eq!(rng.bus.as_mut().ok_or(Device)?.mem[PAY as usize], 7);
    rng.bus.as_mut().ok_or(Device)?.finish(BASE, 64);
    assert_eq!(rng.read(32), Err(HalError::Timeout));
    assert_eq!(
        &rng.bus.as_mut().ok_or(Device)?.mem[PAY as usize..PAY as usize + 64],
        &[0; 64]
    );
    assert_eq!(rng.bus.as_mut().ok_or(Device)?.mem[BASE as usize + 130], 2);
    rng.reset_device()?;
    rng.bus.as_mut().ok_or(Device)?.finish(BASE, 32);
    rng.bus.as_mut().ok_or(Device)?.put(PAY, &[42; 32]);
    assert_eq!(rng.read(32)?.bytes(), &[42; 32]);
    Ok(())
}
#[test]
fn late_tx_cannot_overwrite_device_owned_bytes() -> Result<(), HalError> {
    let mut net = VirtioNetDevice::new(Mock::new(2, 1), BASE)?;
    net.inner.bus.as_mut().ok_or(Device)?.polling = true;
    assert_eq!(net.transmit(b"old"), Err(HalError::Timeout));
    assert_eq!(net.transmit(b"new"), Err(HalError::Timeout));
    let a = (PAY + STRIDE + 12) as usize;
    assert_eq!(&net.inner.bus.as_mut().ok_or(Device)?.mem[a..a + 3], b"old");
    net.inner
        .bus
        .as_mut()
        .ok_or(Device)?
        .finish(BASE + STRIDE, 0);
    assert_eq!(net.transmit(b"new"), Err(HalError::Timeout));
    assert_eq!(&net.inner.bus.as_mut().ok_or(Device)?.mem[a..a + 3], b"new");
    net.reset_device()?;
    net.inner
        .bus
        .as_mut()
        .ok_or(Device)?
        .finish(BASE + STRIDE, 0);
    net.transmit(b"again")
}
#[test]
fn reset_recovers_retired_block_queue() -> Result<(), HalError> {
    let mut blk = VirtioBlkDevice::new(Mock::new(2, 2), BASE)?;
    blk.bus.as_mut().ok_or(Device)?.polling = true;
    blk.bus.as_mut().ok_or(Device)?.finish(BASE, 514);
    assert_eq!(blk.read_sectors(0, 1), Err(Device));
    blk.reset_device()?;
    blk.bus.as_mut().ok_or(Device)?.block_ok = true;
    blk.bus.as_mut().ok_or(Device)?.finish(BASE, 513);
    assert_eq!(blk.read_sectors(0, 1)?.bytes().len(), 512);
    Ok(())
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.released.set(true);
    }
}
#[test]
fn failed_reset_quarantines_owned_dma_pool() -> Result<(), HalError> {
    let b = Mock::new(2, 1);
    let released = b.released.clone();
    let mut net = VirtioNetDevice::new(b, BASE)?;
    net.inner.bus.as_mut().ok_or(Device)?.fail_reset = true;
    drop(net);
    assert!(!released.get());
    let mut bad = Mock::new(2, 19);
    bad.fail_reset = true;
    let released = bad.released.clone();
    assert!(VirtioVsockDevice::new(bad, BASE).is_err());
    assert!(!released.get());
    let b = Mock::new(2, 4);
    let released = b.released.clone();
    drop(VirtioRngDevice::new(b, BASE)?);
    assert!(released.get());
    Ok(())
}
