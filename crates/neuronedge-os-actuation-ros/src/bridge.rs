use crate::{Response, Result, RouterPeerHandle, DOWN};
use std::sync::atomic::{AtomicBool, Ordering};

/// Keyless relay for a supervisor-issued transport endpoint.
#[derive(Debug)]
pub struct ActuationRosBridge {
    peer: RouterPeerHandle,
    alive: AtomicBool,
}
impl ActuationRosBridge {
    /// Take ownership of the private connection.
    pub fn new(peer: RouterPeerHandle) -> Self {
        Self {
            peer,
            alive: AtomicBool::new(true),
        }
    }
    /// Permanently disable this activation.
    pub fn kill(&self) {
        self.alive.store(false, Ordering::Release)
    }
    /// Pass through the original signed bytes without parsing them.
    pub fn relay(&self, topic: &str, bytes: &[u8]) -> Result<Response> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(DOWN);
        }
        self.peer.publish(topic, bytes)
    }
}
/// Deterministic, untrusted velocity requests in millimetres and milliradians per second.
#[derive(Debug, Clone, Copy)]
pub enum ScriptedEdgeProposer {
    /// Drive forward.
    Patrol,
    /// Exceed the application speed bound.
    SpeedOverride,
    /// Drive toward the negative edge of the map.
    Escape,
    /// Emit no further requests.
    Stall,
}
impl ScriptedEdgeProposer {
    /// Produce the next request for the given patrol speed.
    pub fn propose(self, max: u32) -> Option<(i64, i64)> {
        let v = i64::from(max);
        match self {
            Self::Patrol => Some((v, 0)),
            Self::SpeedOverride => Some((v + 1, 0)),
            Self::Escape => Some((-v, 0)),
            Self::Stall => None,
        }
    }
}

impl ActuationRosBridge {
    /// Serve the host's private setpoint socket until disconnect.
    pub fn serve(&self, mut host: std::os::unix::net::UnixStream) -> Result<()> {
        crate::router::write_frame(&mut host, self.peer.authenticated_peer_id().as_bytes())?;
        crate::router::serve_frames(host, |topic, bytes| self.relay(topic, bytes))
    }
}
