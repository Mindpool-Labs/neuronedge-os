//! The daemon cannot execute programs after installing its syscall filter.
//! Start one broker before that point. Its control socket accepts only pipe
//! ends and a cancellation socket. The executable and hash are fixed at boot.
use rustix::{
    fs::{fcntl_add_seals, memfd_create, MemfdFlags, SealFlags},
    net::*,
};
use std::{
    io::{self, IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

/// Private connection to a fixed executable launcher.
#[derive(Debug)]
pub struct Launcher {
    control: UnixStream,
    child: Child,
}
impl Drop for Launcher {
    fn drop(&mut self) {
        let _ = self.control.shutdown(std::net::Shutdown::Both);
        reap(&mut self.child);
    }
}
fn reap(child: &mut Child) {
    let until = std::time::Instant::now() + Duration::from_millis(250);
    while matches!(child.try_wait(), Ok(None)) {
        if std::time::Instant::now() >= until {
            let _ = child.kill();
            let _ = child.try_wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
impl Launcher {
    /// Re-execute the trusted daemon in launcher mode before applying confinement.
    pub fn start(
        daemon: &Path,
        path: &Path,
        pin: &str,
        groups: &std::collections::BTreeSet<u32>,
    ) -> io::Result<Self> {
        Self::start_mode(daemon, path, pin, groups, "--template-launcher")
    }
    /// Start the sensor broker with its own identity and status protocol.
    pub fn start_sensor(
        daemon: &Path,
        path: &Path,
        pin: &str,
        groups: &std::collections::BTreeSet<u32>,
    ) -> io::Result<Self> {
        Self::start_mode(daemon, path, pin, groups, "--sensor-launcher")
    }
    fn start_mode(
        daemon: &Path,
        path: &Path,
        pin: &str,
        groups: &std::collections::BTreeSet<u32>,
        mode: &str,
    ) -> io::Result<Self> {
        let (control, peer) = UnixStream::pair()?;
        let child = Command::new(daemon)
            .arg(mode)
            .arg(path)
            .arg(pin)
            .args(
                groups
                    .iter()
                    .flat_map(|g| ["--allow-gid".to_owned(), g.to_string()]),
            )
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self { control, child })
    }
    /// Descriptor to declare to the daemon startup audit.
    pub fn fd(&self) -> u32 {
        self.control.as_raw_fd() as u32
    }
    /// Closing the third handle cancels the process. EOF confirms reaping.
    pub fn spawn(&self) -> io::Result<(io::PipeWriter, io::PipeReader, UnixStream)> {
        let (i, input) = io::pipe()?;
        let (output, o) = io::pipe()?;
        let (status, peer) = UnixStream::pair()?;
        let fds = [i.as_fd(), o.as_fd(), peer.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
        let mut c = SendAncillaryBuffer::new(&mut space);
        if !c.push(SendAncillaryMessage::ScmRights(&fds))
            || sendmsg(
                &self.control,
                &[IoSlice::new(&[1])],
                &mut c,
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
            )? != 1
        {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok((input, output, status))
    }
}
struct Job(Child, UnixStream, bool);
impl Drop for Job {
    fn drop(&mut self) {
        let _ = self.0.kill();
        if self.0.wait().is_ok() && self.2 {
            let _ = self.1.write_all(b"R");
        }
    }
}
fn launch(
    path: &Path,
    verify: &impl Fn(&[u8]) -> bool,
    sensor: bool,
    [input, output, status]: [OwnedFd; 3],
) -> io::Result<Job> {
    let mut status = UnixStream::from(status);
    let _ = status.set_nonblocking(true);
    let fail = |status: &mut UnixStream, err: io::Error| -> io::Error {
        if sensor {
            let _ = status.write_all(&0u32.to_be_bytes());
        }
        err
    };
    let mut bytes = vec![];
    let pack = match super::open_pack(path) {
        Ok(p) => p,
        Err(e) => return Err(fail(&mut status, e)),
    };
    if sensor {
        use std::os::unix::fs::MetadataExt;
        let m = match pack.metadata() {
            Ok(m) => m,
            Err(e) => return Err(fail(&mut status, e)),
        };
        if m.uid() != rustix::process::geteuid().as_raw() || m.nlink() != 1 || m.mode() & 0o077 != 0
        {
            return Err(fail(&mut status, io::ErrorKind::PermissionDenied.into()));
        }
    }
    if let Err(e) = pack.take(256 * 1024 * 1024 + 1).read_to_end(&mut bytes) {
        return Err(fail(&mut status, e));
    }
    if bytes.len() > 256 * 1024 * 1024 || !bytes.starts_with(b"\x7fELF") {
        return Err(fail(&mut status, io::ErrorKind::InvalidData.into()));
    }
    if !verify(&bytes) {
        return Err(fail(&mut status, io::ErrorKind::PermissionDenied.into()));
    }
    let mut image = match memfd_create(
        "template-selector",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    ) {
        Ok(fd) => std::fs::File::from(fd),
        Err(e) => return Err(fail(&mut status, e.into())),
    };
    if let Err(e) = image.write_all(&bytes) {
        return Err(fail(&mut status, e));
    }
    if let Err(e) = fcntl_add_seals(
        &image,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    ) {
        return Err(fail(&mut status, e.into()));
    }
    if !matches!(status.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock) {
        return Err(fail(&mut status, io::ErrorKind::BrokenPipe.into()));
    }
    let mut command = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()));
    if sensor {
        command
            .arg("--expected-uid")
            .arg(rustix::process::getuid().as_raw().to_string())
            .arg("--expected-gid")
            .arg(rustix::process::getgid().as_raw().to_string());
    }
    let child = match command
        .env_clear()
        .args(std::env::args_os().skip(4))
        .current_dir("/")
        .stdin(input)
        .stdout(output)
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Err(fail(&mut status, e)),
    };
    let mut job = Job(child, status, sensor);
    if sensor {
        job.1.write_all(&job.0.id().to_be_bytes())?;
    }
    Ok(job)
}
/// Run the fixed-function launcher on its inherited private socket.
pub fn serve(path: &Path, verify: impl Fn(&[u8]) -> bool) -> io::Result<()> {
    serve_mode(path, verify, false)
}
/// Serve sensor requests. A four-byte PID acknowledges a successful spawn.
/// Zero means hash refusal. A successful wait sends R followed by EOF.
pub fn serve_sensor(path: &Path, verify: impl Fn(&[u8]) -> bool) -> io::Result<()> {
    serve_mode(path, verify, true)
}
fn serve_mode(path: &Path, verify: impl Fn(&[u8]) -> bool, sensor: bool) -> io::Result<()> {
    rustix::thread::set_no_new_privs(true)?;
    let control = UnixStream::from(rustix::io::fcntl_dupfd_cloexec(io::stdin(), 3)?);
    let mut jobs = Vec::<Job>::new();
    loop {
        jobs.retain_mut(|job| {
            matches!(job.1.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
                && matches!(job.0.try_wait(), Ok(None))
        });
        control.set_read_timeout((!jobs.is_empty()).then_some(Duration::from_millis(5)))?;
        let mut data = [0];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
        let mut c = RecvAncillaryBuffer::new(&mut space);
        let msg = match recvmsg(
            &control,
            &mut [IoSliceMut::new(&mut data)],
            &mut c,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
            r => r?,
        };
        if msg.bytes == 0 {
            return Ok(());
        }
        let mut rights = c.drain();
        let Some(RecvAncillaryMessage::ScmRights(fds)) = rights.next() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let fds = fds
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if data != [1] || msg.flags.contains(ReturnFlags::CTRUNC) || rights.next().is_some() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if jobs.len() < 4 {
            if let Ok(job) = launch(path, &verify, sensor, fds) {
                jobs.push(job)
            }
        }
    }
}
