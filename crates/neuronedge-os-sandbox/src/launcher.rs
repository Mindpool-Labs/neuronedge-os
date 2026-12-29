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
        let (control, peer) = UnixStream::pair()?;
        let child = Command::new(daemon)
            .arg("--template-launcher")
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
struct Job(Child, UnixStream);
impl Drop for Job {
    fn drop(&mut self) {
        let _ = self.0.kill();
        reap(&mut self.0);
    }
}
fn launch(
    path: &Path,
    verify: &impl Fn(&[u8]) -> bool,
    [input, output, status]: [OwnedFd; 3],
) -> io::Result<Job> {
    let mut bytes = vec![];
    super::open_pack(path)?
        .take(256 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if !bytes.starts_with(b"\x7fELF") || !verify(&bytes) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut image = std::fs::File::from(memfd_create(
        "template-selector",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    image.write_all(&bytes)?;
    fcntl_add_seals(
        &image,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    let status = UnixStream::from(status);
    status.set_nonblocking(true)?;
    let child = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()))
        .env_clear()
        .args(std::env::args_os().skip(4))
        .current_dir("/")
        .stdin(input)
        .stdout(output)
        .stderr(Stdio::null())
        .spawn()?;
    Ok(Job(child, status))
}
/// Run the fixed-function launcher on its inherited private socket.
pub fn serve(path: &Path, verify: impl Fn(&[u8]) -> bool) -> io::Result<()> {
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
            if let Ok(job) = launch(path, &verify, fds) {
                jobs.push(job)
            }
        }
    }
}
