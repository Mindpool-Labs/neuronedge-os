//! No WASI context, descriptors, inherited arguments, or environment.
use super::*;
use neuronedge_os_crypto_fips::FipsCsprng;
use neuronedge_os_crypto_traits::Csprng;
use neuronedge_os_lane_wasm::ExecutionLimits;
use std::time::Instant;
use wasmtime::{Caller, Error, Linker, Memory, Result, StoreLimits, StoreLimitsBuilder};

pub(super) struct State {
    limits: StoreLimits,
    pub exit: Option<i32>,
    pub used: usize,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
    input: Zeroizing<Vec<u8>>,
    cap: usize,
    call_cap: usize,
    start: Instant,
}
impl State {
    pub fn new(input: Vec<u8>, limits: ExecutionLimits, call_cap: usize) -> Self {
        Self {
            limits: StoreLimitsBuilder::new()
                .memory_size(limits.memory_bytes)
                .table_elements(1024)
                .instances(1)
                .tables(4)
                .memories(1)
                .trap_on_grow_failure(true)
                .build(),
            input: input.into(),
            cap: limits.output_bytes,
            call_cap: call_cap.min(MAX_PAYLOAD_BYTES),
            exit: None,
            used: 0,
            stdout: vec![].into(),
            stderr: vec![].into(),
            start: Instant::now(),
        }
    }
    fn reserve(&self, n: usize) -> Result<()> {
        if n > self.cap - self.used || self.used + n > (MAX_WORKER_FRAME_BYTES - 512) * 3 / 4 {
            return Err(Error::new(OutputExceeded));
        }
        Ok(())
    }
}
type Guest<'a> = Caller<'a, State>;
// One unit per call, per iovec and per started 64-byte block.
fn charge(c: &mut Guest<'_>, units: u64) -> Result<()> {
    let remaining = c
        .get_fuel()?
        .checked_sub(units)
        .ok_or_else(|| Error::new(FuelExhausted))?;
    c.set_fuel(remaining)
}
fn blocks(n: usize) -> u64 {
    n.div_ceil(64) as u64
}
fn memory(c: &mut Guest<'_>) -> Result<Memory> {
    c.get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| Error::new(GuestFailed))
}
fn read(c: &mut Guest<'_>, p: i32, n: usize) -> Result<Vec<u8>> {
    let m = memory(c)?;
    let start = p as u32 as usize;
    let slice = m
        .data(c)
        .get(start..)
        .and_then(|s| s.get(..n))
        .ok_or_else(|| Error::new(GuestFailed))?;
    Ok(slice.to_vec())
}
fn write(c: &mut Guest<'_>, p: i32, data: &[u8]) -> Result<()> {
    memory(c)?
        .write(c, p as u32 as usize, data)
        .map_err(|_| Error::new(GuestFailed))
}
fn output(c: &mut Guest<'_>, fd: i32, p: i32, n: usize) -> Result<()> {
    c.data().reserve(n)?;
    let keep = if fd == 2 {
        n.min(MAX_STDERR - c.data().stderr.len())
    } else {
        n
    };
    let m = memory(c)?;
    let (bytes, state) = m.data_and_store_mut(c);
    let src = bytes
        .get(p as u32 as usize..)
        .and_then(|s| s.get(..n))
        .ok_or_else(|| Error::new(GuestFailed))?;
    let dst = if fd == 2 {
        &mut state.stderr
    } else {
        &mut state.stdout
    };
    dst.extend_from_slice(&src[..keep]);
    state.used += n;
    Ok(())
}
fn fd_write(mut c: Guest<'_>, fd: i32, iov: i32, count: i32, out: i32) -> Result<i32> {
    charge(&mut c, 1)?;
    if !matches!(fd, 1 | 2) {
        return Ok(8);
    }
    if !(0..=1024).contains(&count) {
        return Ok(28);
    }
    charge(&mut c, count as u64)?;
    let bytes = read(&mut c, iov, count as usize * 8)?;
    let before = c.data().used;
    for v in bytes.as_chunks::<8>().0 {
        let [a, b, d, e, f, g, h, i] = *v;
        let len = u32::from_le_bytes([f, g, h, i]) as usize;
        charge(&mut c, blocks(len))?;
        output(&mut c, fd, i32::from_le_bytes([a, b, d, e]), len)?;
    }
    let n = (c.data().used - before) as u32;
    write(&mut c, out, &n.to_le_bytes())?;
    Ok(0)
}
fn sizes(mut c: Guest<'_>, count: i32, n: i32) -> Result<i32> {
    write(&mut c, count, &[0; 4])?;
    write(&mut c, n, &[0; 4])?;
    Ok(0)
}
fn host_call(
    mut c: Guest<'_>,
    op: i32,
    len: i32,
    req: i32,
    n: i32,
    resp: i32,
    cap: i32,
) -> Result<i32> {
    charge(&mut c, 1)?;
    if !(1..=128).contains(&len) || n as usize > c.data().call_cap || cap < 0 {
        return Err(Error::new(HostDenied));
    }
    if (resp as u32 as usize).saturating_add(cap as usize) > memory(&mut c)?.data_size(&c) {
        return Err(Error::new(HostDenied));
    }
    charge(&mut c, blocks(len as usize) + blocks(n as usize))?;
    let op =
        String::from_utf8(read(&mut c, op, len as usize)?).map_err(|_| Error::new(HostDenied))?;
    let payload = B64
        .encode(&*Zeroizing::new(read(&mut c, req, n as usize)?))
        .into();
    write_frame(
        io::stdout().lock(),
        &WorkerToBroker::HostCall { op, payload },
    )
    .map_err(Error::new)?;
    let BrokerToWorker::HostCallResult { payload } =
        read_frame(io::stdin().lock()).map_err(Error::new)?
    else {
        return Err(Error::new(Protocol));
    };
    let data = Zeroizing::new(
        B64.decode(payload.as_bytes())
            .map_err(|_| Error::new(Protocol))?,
    );
    charge(&mut c, blocks(data.len()))?;
    if data.len() > c.data().call_cap || data.len() > cap as usize {
        return Err(Error::new(HostDenied));
    }
    write(&mut c, resp, &data)?;
    Ok(data.len() as i32)
}
pub(super) fn linker(engine: &Engine) -> Result<Linker<State>> {
    let mut l = Linker::new(engine);
    let wasi = "wasi_snapshot_preview1";
    l.func_wrap(wasi, "fd_write", fd_write)?;
    l.func_wrap(
        wasi,
        "proc_exit",
        |mut c: Guest<'_>, code: i32| -> Result<()> {
            c.data_mut().exit = Some(code);
            Err(Error::msg("guest exit"))
        },
    )?;
    l.func_wrap(
        wasi,
        "clock_time_get",
        |mut c: Guest<'_>, id: i32, _precision: i64, p: i32| -> Result<i32> {
            if id != 1 {
                return Ok(28);
            }
            let t = c.data().start.elapsed().as_nanos() as u64;
            write(&mut c, p, &t.to_le_bytes())?;
            Ok(0)
        },
    )?;
    l.func_wrap(
        wasi,
        "random_get",
        |mut c: Guest<'_>, p: i32, n: i32| -> Result<i32> {
            charge(&mut c, 1)?;
            if !(0..=4096).contains(&n) {
                return Ok(28);
            }
            charge(&mut c, blocks(n as usize))?;
            let mut data = Zeroizing::new(vec![0; n as usize]);
            FipsCsprng
                .fill_bytes(&mut data)
                .map_err(|_| Error::new(WorkerFailed))?;
            write(&mut c, p, &data)?;
            Ok(0)
        },
    )?;
    for name in ["args_sizes_get", "environ_sizes_get"] {
        l.func_wrap(wasi, name, sizes)?;
    }
    for name in ["args_get", "environ_get"] {
        l.func_wrap(wasi, name, |_: i32, _: i32| 0i32)?;
    }
    for name in ["fd_fdstat_get", "fd_prestat_get"] {
        l.func_wrap(wasi, name, |_: i32, _: i32| 8i32)?;
    }
    l.func_wrap(wasi, "fd_close", |_: i32| 8i32)?;
    let host = "neuronedge_os_host";
    l.func_wrap(
        host,
        "read_input",
        |mut c: Guest<'_>, p: i32, cap: i32| -> Result<i32> {
            charge(&mut c, 1)?;
            let input = &c.data().input;
            if cap < 0 || input.len() > cap as usize {
                return Ok(-1);
            }
            let cost = blocks(input.len());
            charge(&mut c, cost)?;
            let m = memory(&mut c)?;
            let (mem, state) = m.data_and_store_mut(&mut c);
            let Some(dst) = mem
                .get_mut(p as u32 as usize..)
                .and_then(|s| s.get_mut(..state.input.len()))
            else {
                return Ok(-1);
            };
            dst.copy_from_slice(&state.input);
            Ok(dst.len() as i32)
        },
    )?;
    l.func_wrap(
        host,
        "write_output",
        |mut c: Guest<'_>, p: i32, n: i32| -> Result<i32> {
            charge(&mut c, 1 + blocks(n as u32 as usize))?;
            output(&mut c, 1, p, n as usize)?;
            Ok(n)
        },
    )?;
    l.func_wrap(host, "host_call", host_call)?;
    Ok(l)
}

// Preserve a typed denial across Wasmtime context wrapping.
impl wasmtime::ResourceLimiter for State {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool> {
        self.limits
            .memory_growing(current, desired, maximum)
            .map_err(|_| Error::new(MemoryExceeded))
    }
    fn memory_grow_failed(&mut self, _: Error) -> Result<()> {
        Err(Error::new(MemoryExceeded))
    }
    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool> {
        self.limits.table_growing(current, desired, maximum)
    }
    fn table_grow_failed(&mut self, error: Error) -> Result<()> {
        self.limits.table_grow_failed(error)
    }
    fn instances(&self) -> usize {
        self.limits.instances()
    }
    fn tables(&self) -> usize {
        self.limits.tables()
    }
    fn memories(&self) -> usize {
        self.limits.memories()
    }
}
