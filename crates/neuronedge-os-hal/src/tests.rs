use super::{clock::*, entropy::*, paging::*, pvh_info::*, simd::*, HalError};
use core::cell::Cell;
use neuronedge_os_crypto_traits::{CryptoError, Csprng};

#[test]
fn guards_cannot_be_claimed_in_either_order() -> Result<(), HalError> {
    use AddressSpaceDomain::*;
    let mut b = AddressSpaceBuilder::default();
    assert_eq!(b.stack(Kernel, 0..4096), Err(HalError::MissingGuard));
    b.map(Kernel, 4096..8192, PagePerm::ReadOnly)?;
    assert_eq!(b.stack(Kernel, 8192..12288), Err(HalError::MissingGuard));
    b.stack(Kernel, 12288..16384)?;
    assert_eq!(
        b.map(Vault, 8192..12288, PagePerm::ReadWrite),
        Err(HalError::MissingGuard)
    );
    let m = b.build();
    assert_eq!(m.lookup(Kernel, 12287), None);
    assert_eq!(m.lookup(NetworkParser, 12288), Some(PagePerm::ReadWrite));
    Ok(())
}
#[test]
fn overlap_and_aliases_are_denied() -> Result<(), HalError> {
    use AddressSpaceDomain::*;
    for (first, second) in [(Vault, NetworkParser), (NetworkParser, Vault)] {
        let mut b = AddressSpaceBuilder::default();
        for r in [1..4096, 4096..4097, 4096..4096] {
            assert!(b.map(first, r, PagePerm::ReadOnly).is_err())
        }
        b.map(first, 4096..16384, PagePerm::ReadWrite)?;
        assert_eq!(
            b.map(second, 8192..20480, PagePerm::ReadOnly),
            Err(HalError::AddressSpaceIsolationViolation)
        );
        assert_eq!(b.build().lookup(second, 8192), None)
    }
    assert_eq!(validate_flags(2), Err(HalError::WriteExecute));
    Ok(())
}
#[test]
fn nested_interrupts_block_simd_until_last_exit() -> Result<(), HalError> {
    let cpu = SimdDiscipline::new();
    drop(cpu.begin_simd_section()?);
    let outer = cpu.enter_isr();
    {
        let _inner = cpu.enter_isr();
        assert_eq!(
            cpu.begin_simd_section().err(),
            Some(HalError::SimdForbiddenInIsr)
        );
    }
    assert_eq!(
        cpu.begin_simd_section().err(),
        Some(HalError::SimdForbiddenInIsr)
    );
    drop(outer);
    drop(cpu.begin_simd_section()?);
    assert_eq!(cpu.scrub_count(), 2);
    Ok(())
}
#[test]
fn saved_state_is_single_use() -> Result<(), HalError> {
    assert_eq!(core::mem::align_of::<XsaveArea>(), 64);
    let mut area = XsaveArea::default();
    assert!(area.save(&[0; 513]).is_err());
    for n in [512, 832] {
        let mut out = [0; 832];
        area.save(&[7; 832][..n])?;
        area.restore(&mut out[..n])?;
        assert_eq!(&out[..n], &[7; 832][..n]);
        assert!(area.restore(&mut out[..n]).is_err());
    }
    assert_eq!(
        (area.save_count(), area.restore_count(), area.scrub_count()),
        (2, 2, 2)
    );
    Ok(())
}
struct Sample([u8; 1024]);
impl RawEntropySource for Sample {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<EntropySourceKind, HalError> {
        out.copy_from_slice(&self.0);
        Ok(EntropySourceKind::VirtioRng)
    }
}
fn good(offset: u8) -> Sample {
    use sha2::{Digest, Sha256};
    let mut bytes = [0; 1024];
    for (i, chunk) in bytes.chunks_mut(32).enumerate() {
        chunk.copy_from_slice(&Sha256::digest([offset, i as u8]));
    }
    Sample(bytes)
}
#[test]
fn startup_health_rejects_constant_skew_and_repetitions() {
    let mut run = good(0);
    run.0[50..55].fill(99);
    let mut words = good(1);
    for (i, byte) in words.0.iter_mut().enumerate().take(40) {
        *byte = (i % 8) as u8;
    }
    let mut skew = good(0);
    for i in (0..64).step_by(2) {
        skew.0[i] = 0;
    }
    for mut sample in [
        run,
        words,
        skew,
        Sample([0; 1024]),
        Sample([255; 1024]),
        Sample(core::array::from_fn(|i| (i % 23) as u8)),
    ] {
        assert_eq!(
            VerifiedEntropy::initialize(&mut sample).err(),
            Some(HalError::EntropyUnavailable)
        )
    }
}
#[test]
fn snapshots_have_no_output_until_provisioned() -> Result<(), HalError> {
    let mut outputs = [[0; 65]; 2];
    for (i, out) in outputs.iter_mut().enumerate() {
        let mut gate = SnapshotEntropyGate::default();
        assert_eq!(gate.fill_bytes(out), Err(CryptoError::RandomFailed));
        gate.seed_post_restore(&mut good(i as u8), 1)?;
        assert!(gate.seed_post_restore(&mut good(5), 1).is_err());
        assert!(gate.fill_bytes(out).is_ok());
        assert_ne!(out[..32], out[32..64]);
    }
    assert_ne!(outputs[0], outputs[1]);
    Ok(())
}
#[test]
fn failed_reseed_revokes_generator() -> Result<(), HalError> {
    let rng = VerifiedEntropy::initialize(&mut good(1))?;
    rng.reseed(&mut good(2))?;
    assert!(rng.fill_bytes(&mut [0; 4]).is_ok());
    assert!(rng.reseed(&mut Sample([0; 1024])).is_err());
    assert_eq!(rng.fill_bytes(&mut [0; 4]), Err(CryptoError::RandomFailed));
    Ok(())
}
struct Timer<'a>(&'a Cell<u64>, &'a Cell<i64>, u64);
impl RawClockSource for Timer<'_> {
    fn frequency_hz(&self) -> u64 {
        self.2
    }
    fn source_kind(&self) -> ClockSourceKind {
        ClockSourceKind::CalibratedTsc
    }
    fn read_nanos(&self) -> Result<u64, HalError> {
        let v = self.0.get();
        self.0.set(v.wrapping_add_signed(self.1.get()));
        Ok(v)
    }
}
#[test]
fn calibration_requires_rate_and_progress() {
    for (rate, delta) in [(0, 1), (MIN_TSC_HZ, 0), (MIN_TSC_HZ, -1)] {
        assert!(
            VerifiedClock::initialize(Timer(&Cell::new(10), &Cell::new(delta), rate), None)
                .is_err()
        )
    }
}
#[test]
fn clock_regression_latches_and_epoch_is_checked() -> Result<(), HalError> {
    let raw = Cell::new(1_000_000_000);
    let step = Cell::new(1);
    let clock = VerifiedClock::initialize(Timer(&raw, &step, MIN_TSC_HZ), Some(42))?;
    assert_eq!(clock.unix_time_secs()?, 43);
    raw.set(0);
    assert_eq!(clock.now_nanos(), Err(HalError::ClockRegression));
    raw.set(u64::MAX);
    assert!(clock.now_nanos().is_err());
    Ok(())
}
#[test]
fn frozen_clock_fails_after_budget() -> Result<(), HalError> {
    let raw = Cell::new(0);
    let step = Cell::new(1);
    let clock = VerifiedClock::initialize(Timer(&raw, &step, MIN_TSC_HZ), None)?;
    assert_eq!(clock.unix_time_secs(), Err(HalError::ClockUnavailable));
    step.set(0);
    for _ in 0..=MAX_STALL {
        clock.now_nanos()?;
    }
    assert_eq!(clock.now_nanos(), Err(HalError::ClockRegression));
    Ok(())
}
#[test]
fn xen_prefix_and_memory_map() -> Result<(), HalError> {
    let mut b = [0; 56];
    b[..4].copy_from_slice(&0x336ec578u32.to_le_bytes());
    assert!(HvmStartInfo::parse(&b).is_err());
    b[4] = 1;
    b[41] = 16;
    b[48] = 1;
    assert_eq!(HvmStartInfo::parse(&b)?.memmap_paddr, 4096);
    assert!(HvmStartInfo::parse(&b[..55]).is_err());
    b[0] = 0;
    assert!(HvmStartInfo::parse(&b).is_err());
    let mut e = [0; 24];
    e[9] = 16;
    e[16] = 1;
    assert_eq!(HvmMemmapTableEntry::parse(&e)?.size, 4096);
    e[..8].fill(255);
    assert!(HvmMemmapTableEntry::parse(&e).is_err());
    Ok(())
}
#[test]
fn microvm_and_firecracker_options() -> Result<(), HalError> {
    let c=parse_cmdline("console=ttyS0 virtio_mmio.device=4K@0xd0000000:5 virtio_mmio.device=4096@0xfeb00000:16 neuronedge-os.mode=serve neuronedge-os.client_pk=1111111111111111111111111111111111111111111111111111111111111111 neuronedge-os.issuer_pk=2222222222222222222222222222222222222222222222222222222222222222 neuronedge-os.ip=10.0.0.2 neuronedge-os.gw=10.0.0.1 neuronedge-os.port=443")?;
    assert_eq!(c.devices.len(), 2);
    assert_eq!(c.devices[1].base, 0xfeb00000);
    assert_eq!(c.mode, Mode::Serve);
    assert_eq!(c.port, Some(443));
    assert_eq!(c.ip.map(|a| a.octets()), Some([10, 0, 0, 2]));
    assert_eq!(
        parse_cmdline("neuronedge-os.mode=fail_no_entropy")?.mode,
        Mode::FailNoEntropy
    );
    assert_eq!(
        parse_cmdline("neuronedge-os.mode=fail_no_clock")?.mode,
        Mode::FailNoClock
    );
    Ok(())
}
#[test]
fn invalid_options_are_rejected() {
    for arg in [
        "virtio_mmio.device=4K@0x1001:1",
        "virtio_mmio.device=8K@0xc0000000:1 virtio_mmio.device=4K@0xc0001000:2",
        "virtio_mmio.device=4K@0xfffffffffffff000:2",
        "virtio_mmio.device=4K@4096:256",
        "virtio_mmio.device=+4K@4096:2",
        "neuronedge-os.ip=1.2.3.256",
        "neuronedge-os.port=65536",
        "neuronedge-os.mode=serve neuronedge-os.mode=selftest",
        "neuronedge-os.mode=other",
    ] {
        assert!(parse_cmdline(arg).is_err(), "{arg}")
    }
    assert!(parse_cmdline(&"a".repeat(4097)).is_err());
    let mut options = alloc::string::String::new();
    for i in 1..=9 {
        options.push_str(&alloc::format!(
            " virtio_mmio.device=4K@{}:5",
            MMIO_REGION_START + 4096 * i
        ));
    }
    assert!(parse_cmdline(&options).is_err());
}

#[test]
fn conditioned_output_matches_two_domain_separated_blocks() -> Result<(), HalError> {
    let rng = VerifiedEntropy::initialize(&mut good(0))?;
    let mut out = [0; 64];
    assert!(rng.fill_bytes(&mut out).is_ok());
    assert_eq!(
        out,
        [
            170, 103, 76, 34, 208, 187, 243, 82, 32, 28, 171, 124, 82, 244, 219, 67, 250, 157, 20,
            121, 128, 214, 156, 62, 243, 39, 245, 53, 32, 165, 214, 44, 85, 5, 93, 184, 50, 64, 35,
            150, 219, 169, 216, 154, 248, 184, 20, 161, 34, 145, 124, 164, 46, 51, 157, 255, 67,
            227, 51, 135, 133, 133, 224, 131
        ]
    );
    Ok(())
}

#[test]
fn qemu_microvm_subpage_windows_are_naturally_aligned() -> Result<(), HalError> {
    let c =
        parse_cmdline("virtio_mmio.device=512@0xfeb02e00:28 virtio_mmio.device=512@0xfeb02c00:27")?;
    assert_eq!(c.devices[0].size, 512);
    assert!(parse_cmdline("virtio_mmio.device=512@0xfeb02e04:28").is_err());
    assert!(parse_cmdline("virtio_mmio.device=512@0xd0000200:5").is_err());
    Ok(())
}

#[test]
fn firecracker_boundary_and_null_page() {
    assert!(parse_cmdline("virtio_mmio.device=4K@0xc0001000:5").is_ok());
    assert!(parse_cmdline("virtio_mmio.device=4K@0xbffff000:5").is_err());
    assert!(AddressSpaceBuilder::default()
        .map(AddressSpaceDomain::Kernel, 0..4096, PagePerm::ReadOnly)
        .is_err());
}
#[test]
fn implausible_clock_is_rejected() {
    for rate in [99_999_999, 10_000_000_001] {
        assert!(
            VerifiedClock::initialize(Timer(&Cell::new(0), &Cell::new(1), rate), None).is_err()
        );
    }
}
#[test]
fn plain_counter_is_rejected() {
    assert!(VerifiedEntropy::initialize(&mut Sample(core::array::from_fn(|i| i as u8))).is_err());
}

#[test]
fn dma_excludes_image_guards_zero_and_mmio() {
    let image = 0x100000..0x1000000;
    let check = |ram| validate_pool(&(0xc0001000..0xc0002000), &ram, image.clone());
    for pool in [
        0..4096,
        0xff000..0x101000,
        0x900000..0x901000,
        0xfff000..0x1100000,
        0xc0000000..0xc0001000,
        0xbffff000..0xc0001000,
    ] {
        assert_eq!(check(pool), Err(HalError::Bounds));
    }
    assert!(check(0x1000000..MMIO_REGION_START).is_ok());
}

#[test]
fn vault_stack_and_guard_are_private() -> Result<(), HalError> {
    use AddressSpaceDomain::*;
    let mut b = AddressSpaceBuilder::default();
    b.stack(Vault, 0x4000..0x8000)?;
    let layout = b.build();
    for addr in (0x4000..0x8000).step_by(4096) {
        assert_eq!(layout.lookup(Vault, addr), Some(PagePerm::ReadWrite));
        assert_eq!(layout.lookup(NetworkParser, addr), None);
    }
    for domain in [Vault, NetworkParser] {
        assert_eq!(layout.lookup(domain, 0x3000), None);
    }
    Ok(())
}

#[test]
fn generation_change_revokes_and_rollback_cannot_replay() -> Result<(), HalError> {
    let mut gate = SnapshotEntropyGate::default();
    let mut out = [0; 32];
    gate.seed_post_restore(&mut good(1), 7)?;
    gate.on_restore_generation(7);
    assert!(gate.fill_bytes(&mut out).is_ok());
    gate.on_restore_generation(8);
    assert!(gate.fill_bytes(&mut out).is_err());
    assert!(gate.seed_post_restore(&mut Sample([0; 1024]), 8).is_err());
    assert!(gate.fill_bytes(&mut out).is_err());
    gate.seed_post_restore(&mut good(2), 8)?;
    assert!(gate.fill_bytes(&mut out).is_ok());
    assert!(gate.seed_post_restore(&mut good(1), 7).is_err());
    assert!(gate.fill_bytes(&mut out).is_err());
    assert!(gate.seed_post_restore(&mut good(1), 8).is_err());
    gate.seed_post_restore(&mut good(3), 9)
}
#[test]
fn independent_health_before_xor() -> Result<(), HalError> {
    struct Cpu(Sample);
    impl RawEntropySource for Cpu {
        fn fill_raw(&mut self, out: &mut [u8]) -> Result<EntropySourceKind, HalError> {
            self.0.fill_raw(out)?;
            Ok(EntropySourceKind::RdSeed)
        }
    }
    let mut out = [0; 1024];
    assert!(combine(&mut Cpu(Sample([0; 1024])), &mut good(1), &mut out).is_err());
    assert!(combine(&mut Cpu(good(1)), &mut Sample([0; 1024]), &mut out).is_err());
    assert_eq!(
        combine(&mut Cpu(good(1)), &mut good(2), &mut out)?,
        EntropySourceKind::CombinedHardwareAndVirtio
    );
    Ok(())
}
#[test]
fn second_window_and_word_progressions_are_screened() {
    let mut repeated = good(1);
    repeated.0.copy_within(504..512, 512);
    let mut counter = good(2);
    for (i, w) in counter.0[768..800].chunks_mut(8).enumerate() {
        w.copy_from_slice(&(i as u64 * 59).to_le_bytes());
    }
    let mut biased = good(3);
    for b in &mut biased.0[512..] {
        *b %= 128;
    }
    let mut frequent = good(4);
    for i in (512..1024).step_by(29) {
        frequent.0[i] = 11;
    }
    for mut bad in [repeated, counter, biased, frequent] {
        assert!(VerifiedEntropy::initialize(&mut bad).is_err());
    }
}
#[test]
fn pit_median_checks_jitter_and_bounds() {
    let m = 1_000_000_000;
    assert_eq!(pit_median([m, m + m / 10, m - m / 10, m, m]), Ok(m));
    assert!(pit_median([m, m, m, m, m + m / 5 + 1]).is_err());
    for hz in [MIN_TSC_HZ, MAX_TSC_HZ] {
        assert_eq!(pit_median([hz; 5]), Ok(hz));
    }
    assert!(pit_median([u64::MAX; 5]).is_err());
}
#[test]
fn wall_time_requires_matching_restore_epoch() -> Result<(), HalError> {
    let raw = Cell::new(1_000_000_000);
    let step = Cell::new(1);
    let mut c = VerifiedClock::initialize(Timer(&raw, &step, MAX_TSC_HZ), Some(42))?;
    c.invalidate_on_restore(1);
    assert_eq!(c.unix_time_secs(), Err(HalError::ClockStaleAfterRestore));
    assert!(c.rebind_unix_epoch(0, 55).is_err());
    assert_eq!(c.unix_time_secs(), Err(HalError::ClockStaleAfterRestore));
    c.rebind_unix_epoch(1, 99)?;
    c.invalidate_on_restore(1);
    assert_eq!(c.unix_time_secs()?, 100);
    Ok(())
}

#[test]
fn kernel_stack_reserves_heap_guard_in_both_orders() -> Result<(), HalError> {
    use AddressSpaceDomain::*;
    let mut b = AddressSpaceBuilder::default();
    b.stack(Kernel, 0x2000..0x6000)?;
    assert_eq!(
        b.map(Kernel, 0x6000..0x7000, PagePerm::ReadWrite),
        Err(HalError::MissingGuard)
    );
    b.map(Kernel, 0x7000..0x8000, PagePerm::ReadWrite)?;
    let m = b.build();
    for domain in [Vault, NetworkParser] {
        assert_eq!(m.lookup(domain, 0x6000), None);
    }
    let mut b = AddressSpaceBuilder::default();
    b.map(Kernel, 0x6000..0x7000, PagePerm::ReadWrite)?;
    assert_eq!(b.stack(Kernel, 0x2000..0x6000), Err(HalError::MissingGuard));
    assert_eq!(b.build().regions().len(), 1);
    Ok(())
}

#[test]
fn pinned_boot_and_restore_inputs() -> Result<(), HalError> {
    use crate::pvh_info::*;
    let keys = alloc::format!(
        "neuronedge-os.mode=serve neuronedge-os.client_pk={} neuronedge-os.issuer_pk={}",
        "11".repeat(32),
        "22".repeat(32)
    );
    assert_eq!(parse_cmdline(&keys)?.idle_timeout_secs, None);
    assert_eq!(
        parse_cmdline(&alloc::format!("{keys} neuronedge-os.idle_timeout_secs=3"))?
            .idle_timeout_secs,
        Some(3)
    );
    for bad in [
        "neuronedge-os.mode=serve",
        &keys[..keys.len() - 1],
        &keys.replace("11", "zz"),
        &alloc::format!("{keys} neuronedge-os.client_pk={}", "11".repeat(32)),
    ] {
        assert!(parse_cmdline(bad).is_err());
    }
    assert_eq!(
        parse_cmdline("neuronedge-os.mode=preprovision")?.mode,
        Mode::Preprovision
    );
    assert_eq!(provision_command("PROVISION gen=2 epoch=123")?, (2, 123));
    for bad in [
        "PROVISION gen=0 epoch=1",
        "PROVISION gen=1 epoch=2 extra",
        "PROVISION gen=-1 epoch=2",
    ] {
        assert!(provision_command(bad).is_err())
    }
    Ok(())
}
#[test]
fn dma_must_be_usable_ram() -> Result<(), HalError> {
    use crate::pvh_info::*;
    let mut map = alloc::vec![HvmMemmapTableEntry {
        addr: 0,
        size: 0x10000,
        kind: 1
    }];
    check_dma_ram(&map, 8192..12288, 0..8192)?;
    assert!(check_dma_ram(&map, 8192..12288, 0..8193).is_err());
    assert!(check_dma_ram(&map, 8192..0x10001, 0..8192).is_err());
    map.push(HvmMemmapTableEntry {
        addr: 9000,
        size: 1,
        kind: 2,
    });
    assert!(check_dma_ram(&map, 8192..12288, 0..8192).is_err());
    Ok(())
}

#[test]
fn preprovision_rejects_either_missing_pin() {
    for pin in ["client_pk", "issuer_pk"] {
        assert!(parse_cmdline(&alloc::format!(
            "neuronedge-os.mode=preprovision neuronedge-os.{pin}={}",
            "11".repeat(32)
        ))
        .is_err());
    }
}
