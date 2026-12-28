//! Linux launcher. Only the sealed, verified image can run. The single command
//! carries three pipe ends and a private cancellation/exit-status socket.
use crate::{sha256, Sha256Digest};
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
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
const SPAWN: u8 = 1;
const HELLO: &[u8; 8] = b"NLAUNCH1";
pub(crate) struct Launcher {
    socket: UnixStream,
    process: parking_lot::Mutex<Child>,
}
impl Drop for Launcher {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        let _ = self.process.get_mut().wait();
    }
}
impl Launcher {
    pub(crate) fn start(
        path: &Path,
        pin: Sha256Digest,
        dev: bool,
        limit: usize,
    ) -> io::Result<Self> {
        // Hash and execute the same bytes even if an operator replaces the file.
        let bytes = std::fs::read(path)?;
        if sha256(&bytes) != pin || !bytes.starts_with(b"\x7fELF") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut image = std::fs::File::from(memfd_create(
            "neuronedge-os-wasm-worker",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?);
        image.write_all(&bytes)?;
        fcntl_add_seals(
            &image,
            SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
        )?;
        let (socket, peer) = UnixStream::pair()?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let process = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()))
            .arg("--launcher")
            .arg(limit.to_string())
            .args(dev.then_some("--allow-dev-confinement"))
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(peer)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut this = Self {
            socket,
            process: parking_lot::Mutex::new(process),
        };
        let mut hello = [0; 8];
        if this.socket.read_exact(&mut hello).is_err() || &hello != HELLO {
            let _ = this.process.get_mut().kill();
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(this)
    }
    pub(crate) fn fd(&self) -> u32 {
        self.socket.as_raw_fd() as u32
    }
    pub(crate) fn live(&self) -> bool {
        matches!(self.process.lock().try_wait(), Ok(None))
    }
    pub(crate) fn spawn(
        &self,
    ) -> io::Result<(tokio::net::UnixStream, ChildStdin, ChildStdout, ChildStderr)> {
        let (i, stdin) = io::pipe()?;
        let (stdout, o) = io::pipe()?;
        let (stderr, e) = io::pipe()?;
        let (status, remote) = UnixStream::pair()?;
        status.set_nonblocking(true)?;
        let result = (
            tokio::net::UnixStream::from_std(status)?,
            ChildStdin::from_std(OwnedFd::from(stdin).into())?,
            ChildStdout::from_std(OwnedFd::from(stdout).into())?,
            ChildStderr::from_std(OwnedFd::from(stderr).into())?,
        );
        let fds = [i.as_fd(), o.as_fd(), e.as_fd(), remote.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(&fds))
            || sendmsg(
                &self.socket,
                &[IoSlice::new(&[SPAWN])],
                &mut control,
                SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
            )? != 1
        {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(result)
    }
}
struct Job {
    child: Child,
    status: UnixStream,
    _dir: tempfile::TempDir,
}
impl Drop for Job {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Job {
    fn running(&mut self) -> bool {
        match self.status.read(&mut [0]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            _ => {
                let _ = self.child.kill();
            }
        }
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(s)) => {
                let _ = self.status.write_all(&[u8::from(s.success())]);
                false
            }
            Err(_) => false,
        }
    }
}
/// Entry point for the pinned worker's launcher mode. No pathname, arguments,
/// or environment can be supplied by the confined daemon.
pub fn serve(limit: usize, dev: bool) -> io::Result<()> {
    rustix::thread::set_no_new_privs(true)?;
    let mut socket = UnixStream::from(rustix::io::fcntl_dupfd_cloexec(io::stdin(), 3)?);
    let mut jobs = Vec::<Job>::new();
    socket.write_all(HELLO)?;
    loop {
        jobs.retain_mut(Job::running);
        socket.set_read_timeout((!jobs.is_empty()).then_some(Duration::from_millis(5)))?;
        let mut byte = [0];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let msg = match recvmsg(
            &socket,
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
            other => other?,
        };
        if msg.bytes == 0 {
            return Ok(());
        }
        let mut rights = control.drain();
        let Some(RecvAncillaryMessage::ScmRights(fds)) = rights.next() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let Ok([i, o, e, status]): Result<[OwnedFd; 4], _> = fds.collect::<Vec<_>>().try_into()
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if byte != [SPAWN] || msg.flags.contains(ReturnFlags::CTRUNC) || rights.next().is_some() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if jobs.len() >= limit {
            continue;
        }
        let status = UnixStream::from(status);
        if status.set_nonblocking(true).is_err() {
            continue;
        }
        let Ok(dir) = tempfile::tempdir() else {
            continue;
        };
        let Ok(child) = Command::new("/proc/self/exe")
            .arg("--worker")
            .args(dev.then_some("--allow-dev-confinement"))
            .env_clear()
            .current_dir(dir.path())
            .stdin(i)
            .stdout(o)
            .stderr(e)
            .spawn()
        else {
            continue;
        };
        jobs.push(Job {
            child,
            status,
            _dir: dir,
        });
    }
}
