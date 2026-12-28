//! Receiver-side validation and time-driven simulation.
use crate::{Response, Result, DENIED, DOWN};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};
use task_runtime_core::{
    ed25519::{SigningKey, VerifyingKey},
    motion::*,
    reason::ReasonCode,
};
use task_runtime_runtime::{ids::nonce, motion::SimReceiver};

const TTL: u64 = 1000;
const BOUNDS: ReasonCode = ReasonCode::EnvelopeBoundsExceeded;

struct StoredEnvelope {
    open: EnvelopeOpenV1,
    start: u64,
    last_seq: u64,
    accepted: u64,
    hold: u64,
}
impl StoredEnvelope {
    fn matches(&self, c: &SignedMotionCommandV1) -> bool {
        let o = &self.open;
        o.attempt_id == c.attempt_id
            && o.receiver_nonce_hex == c.receiver_nonce_hex
            && o.envelope_id == c.envelope_id
            && o.task_id == c.task_id
            && o.run_epoch == c.run_epoch
            && o.receiver_session_id == c.receiver_session_id
            && o.actuator_id == c.actuator_id
            && o.topic == c.topic
            && o.publisher_id == c.publisher_id
    }
}
struct Closure {
    nonce: String,
    envelope: String,
    task: Option<String>,
    epoch: u64,
    start: u64,
    accepted: u64,
    stationary_at: u64,
    pending: Option<SignedMotionCommandV1>,
}
#[derive(Default)]
struct State {
    session: String,
    unused_challenges: BTreeMap<String, u64>,
    open: Option<StoredEnvelope>,
    history: BTreeMap<String, Closure>,
    settled_order: VecDeque<String>,
    closed_attempts: BTreeMap<String, SignedEnvelope<SafeStopAckV1>>,
    pose_seq: u64,
    x: f64,
    y: f64,
    heading: f64,
    velocity: (i64, i64),
    last: u64,
    braking: Option<(u64, u64, (i64, i64))>,
}
impl State {
    fn remember(&mut self, id: String, record: Closure) {
        self.settled_order.push_back(id.clone());
        self.history.insert(id, record);
        if self.settled_order.len() > 256 {
            if let Some(index) = self
                .settled_order
                .iter()
                .position(|id| self.history[id].stationary_at <= self.last)
            {
                if let Some(old) = self.settled_order.remove(index) {
                    self.history.remove(&old);
                    self.closed_attempts.remove(&old);
                }
            }
        }
    }
    // Integrate a constant-curvature arc. Both speeds fall in the same proportion.
    fn travel(&mut self, (v, w): (i64, i64), seconds: f64) {
        let turn = w as f64 * seconds / 1000.;
        let distance = v as f64 * seconds;
        let half = turn / 2.;
        let chord = if half == 0. {
            distance
        } else {
            distance * half.sin() / half
        };
        self.x += chord * (self.heading + half).cos();
        self.y += chord * (self.heading + half).sin();
        self.heading += turn;
    }
    fn close(&mut self, now: u64, duration: u64) {
        let Some(e) = self.open.take() else { return };
        let o = e.open;
        let mut stationary_at = now;
        if self.velocity != (0, 0) {
            stationary_at = now.saturating_add(duration);
            self.braking = Some((now, stationary_at, self.velocity));
        }
        self.remember(
            o.attempt_id,
            Closure {
                nonce: o.receiver_nonce_hex,
                envelope: o.envelope_id,
                task: Some(o.task_id),
                epoch: o.run_epoch,
                start: e.start,
                accepted: e.accepted,
                stationary_at,
                pending: None,
            },
        );
    }
    fn advance(&mut self, now: u64, duration: u64) -> Result<()> {
        if now < self.last {
            self.close(self.last, duration);
            return Err(BOUNDS);
        }
        if let Some(e) = &self.open {
            let trigger = e
                .start
                .saturating_add(e.hold.min(e.open.stop_trigger_offset_ms));
            let end = now.min(trigger);
            self.travel(self.velocity, (end - self.last) as f64 / 1000.);
            self.last = end;
            if now >= trigger {
                self.close(trigger, duration)
            }
        }
        if let Some((start, end, (v, w))) = self.braking {
            let remaining = |t| end.saturating_sub(t) as f64 / (end - start) as f64;
            let scale = remaining(now);
            self.travel(
                (v, w),
                (now.min(end) - self.last) as f64 * (remaining(self.last) + scale) / 2000.,
            );
            self.velocity = (
                (v as f64 * scale).round() as i64,
                (w as f64 * scale).round() as i64,
            );
            if now >= end {
                self.braking = None;
                self.velocity = (0, 0)
            }
        }
        self.last = now;
        Ok(())
    }
}
/// Pinned, single-actuator simulator. The receiver owns its watchdog.
pub struct SimMotionReceiver {
    pub(crate) config: PinnedSimActuatorConfig,
    host: [u8; 32],
    key: SigningKey,
    boot: String,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Arc<Mutex<State>>,
    watchdog: tokio::task::JoinHandle<()>,
}
impl Drop for SimMotionReceiver {
    fn drop(&mut self) {
        self.watchdog.abort();
    }
}
impl std::fmt::Debug for SimMotionReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimMotionReceiver")
            .field("robot", &self.config.robot_id)
            .finish_non_exhaustive()
    }
}
impl SimMotionReceiver {
    /// Check installation pins before creating a stationary session.
    pub fn new(
        config: PinnedSimActuatorConfig,
        host_pubkey_ed25519: [u8; 32],
        key: SigningKey,
        boot_generation: String,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self> {
        config.validate()?;
        VerifyingKey::from_bytes(&host_pubkey_ed25519).map_err(|_| DENIED)?;
        if key.verifying_key().to_bytes() != config.receiver_pubkey_ed25519
            || host_pubkey_ed25519 == config.receiver_pubkey_ed25519
        {
            return Err(DENIED);
        }
        let state = Arc::new(Mutex::new(State {
            session: nonce(),
            ..State::default()
        }));
        let plant = state.clone();
        let now = clock.clone();
        let duration = config.sim_t_stop_max_ms;
        let watchdog = tokio::runtime::Handle::try_current()
            .map_err(|_| DOWN)?
            .spawn(async move {
                let mut timer = tokio::time::interval(std::time::Duration::from_millis(5));
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    timer.tick().await;
                    let Ok(mut s) = plant.lock() else { break };
                    // Clock rollback closes the envelope in advance().
                    let _ = s.advance(now(), duration);
                }
            });
        Ok(Self {
            config,
            host: host_pubkey_ed25519,
            key,
            boot: boot_generation,
            clock,
            state,
            watchdog,
        })
    }
    fn current(&self) -> Result<MutexGuard<'_, State>> {
        let mut s = self.state.lock().map_err(|_| DOWN)?;
        s.advance((self.clock)(), self.config.sim_t_stop_max_ms)?;
        Ok(s)
    }
    /// Sign a fresh challenge and retain its receiver clock origin.
    pub fn issue_challenge(&self, host: &str) -> Result<SignedEnvelope<ReceiverChallengeV1>> {
        let mut s = self.current()?;
        let now = s.last;
        if s.unused_challenges.len() >= 64 {
            s.unused_challenges.retain(|_, start| now - *start < TTL);
            if s.unused_challenges.len() >= 64 {
                return Err(DENIED);
            }
        }
        let n = nonce();
        let signed = SignedEnvelope::sign(
            ReceiverChallengeV1 {
                host_request_nonce_hex: host.into(),
                receiver_session_id: s.session.clone(),
                receiver_nonce_hex: n.clone(),
                actuator_id: self.config.actuator_id(),
                boot_generation: self.boot.clone(),
                challenge_ttl_ms: TTL,
            },
            &self.key,
        )?;
        s.unused_challenges.insert(n, now);
        Ok(signed)
    }
    /// Return the active challenge identifier for pose sampling.
    pub fn active_nonce(&self) -> Result<String> {
        self.current()?
            .open
            .as_ref()
            .map(|e| e.open.receiver_nonce_hex.clone())
            .ok_or(DENIED)
    }
    /// Advance the simulated plant and authenticate its position.
    pub fn sample_pose(&self, n: &str) -> Result<SignedEnvelope<TrustedPoseV1>> {
        let mut s = self.current()?;
        let start = s
            .open
            .as_ref()
            .filter(|e| e.open.receiver_nonce_hex == n)
            .map(|e| e.start)
            .or_else(|| s.history.values().find(|c| c.nonce == n).map(|c| c.start))
            .ok_or(DENIED)?;
        s.pose_seq = s.pose_seq.checked_add(1).ok_or(BOUNDS)?;
        SignedEnvelope::sign(
            TrustedPoseV1 {
                receiver_session_id: s.session.clone(),
                receiver_nonce_hex: n.into(),
                actuator_id: self.config.actuator_id(),
                coordinate_frame_id: self.config.coordinate_frame_id.clone(),
                pose_seq: s.pose_seq,
                x_mm: s.x.round() as i64,
                y_mm: s.y.round() as i64,
                pose_offset_ms: s.last - start,
                uncertainty_mm: self.config.sim_min_pose_uncertainty_mm,
            },
            &self.key,
        )
    }
    /// Return the current linear and angular speeds.
    pub fn velocity(&self) -> Result<(i64, i64)> {
        Ok(self.current()?.velocity)
    }
    pub(crate) fn handle_open(
        &self,
        peer: &str,
        topic: &str,
        signed: &SignedEnvelope<EnvelopeOpenV1>,
    ) -> Result<SignedEnvelope<EnvelopeOpenAckV1>> {
        let cfg = &self.config;
        if peer != cfg.authorized_publisher_id
            || topic != cfg.derived_topic()
            || peer != signed.payload.publisher_id
            || topic != signed.payload.topic
        {
            return Err(DENIED);
        }
        let o = signed.verify(&self.host)?;
        let mut s = self.current()?;
        let start = *s
            .unused_challenges
            .get(&o.receiver_nonce_hex)
            .ok_or(DENIED)?;
        let elapsed = s.last - start;
        if s.open.is_some()
            || s.braking.is_some()
            || s.history.contains_key(&o.attempt_id)
            || o.receiver_session_id != s.session
            || o.actuator_id != cfg.actuator_id()
            || o.boot_generation != self.boot
            || elapsed >= TTL
            || elapsed >= o.stop_trigger_offset_ms
            || o.stop_trigger_offset_ms >= o.envelope_deadline_offset_ms
            || o.max_linear_mm_s > cfg.sim_hard_linear_mm_s
            || o.max_angular_mrad_s > cfg.sim_hard_angular_mrad_s
            || o.t_stop_max_ms < cfg.sim_t_stop_max_ms
            || o.link_margin_ms != cfg.link_margin_ms
        {
            return Err(BOUNDS);
        }
        let ack = SignedEnvelope::sign(
            EnvelopeOpenAckV1 {
                receiver_session_id: s.session.clone(),
                receiver_nonce_hex: o.receiver_nonce_hex.clone(),
                envelope_id: o.envelope_id.clone(),
                attempt_id: o.attempt_id.clone(),
                actuator_id: o.actuator_id.clone(),
                accepted: true,
                opened_offset_ms: elapsed,
            },
            &self.key,
        )?;
        s.unused_challenges.remove(&o.receiver_nonce_hex);
        s.open = Some(StoredEnvelope {
            open: o.clone(),
            start,
            last_seq: 0,
            accepted: 0,
            hold: o.stop_trigger_offset_ms,
        });
        Ok(ack)
    }
    pub(crate) fn handle_command(
        &self,
        peer: &str,
        topic: &str,
        direct: bool,
        signed: &SignedEnvelope<SignedMotionCommandV1>,
    ) -> Result<Response> {
        let cfg = &self.config;
        let c = &signed.payload;
        if (direct && !c.safe_stop)
            || (!direct && (peer != cfg.authorized_publisher_id || topic != cfg.derived_topic()))
            || c.actuator_id != cfg.actuator_id()
            || c.publisher_id != cfg.authorized_publisher_id
            || c.topic != cfg.derived_topic()
        {
            return Err(DENIED);
        }
        signed.verify(&self.host)?;
        let mut s = self.current()?;
        if c.receiver_session_id != s.session {
            return Err(DENIED);
        }
        if c.safe_stop {
            return self.stop_attempt(&mut s, c);
        }
        let now = s.last;
        let e = s.open.as_mut().filter(|e| e.matches(c)).ok_or(DENIED)?;
        let elapsed = now - e.start;
        let o = &e.open;
        if c.linear_mm_s.unsigned_abs() > o.max_linear_mm_s.min(cfg.sim_hard_linear_mm_s)
            || c.angular_mrad_s.unsigned_abs()
                > o.max_angular_mrad_s.min(cfg.sim_hard_angular_mrad_s)
            || ((c.linear_mm_s != 0 || c.angular_mrad_s != 0)
                && c.hold_until_offset_ms > o.stop_trigger_offset_ms)
            || c.hold_until_offset_ms > elapsed.saturating_add(o.max_hold_ms)
        {
            s.close(now, cfg.sim_t_stop_max_ms);
            return Err(BOUNDS);
        }
        if c.seq <= e.last_seq
            || c.seq > MAX_MOTION_SEQ
            || elapsed > c.apply_by_offset_ms
            || elapsed >= c.hold_until_offset_ms
            || elapsed >= o.stop_trigger_offset_ms
        {
            return Err(BOUNDS);
        }
        e.last_seq = c.seq;
        e.accepted += 1;
        e.hold = c.hold_until_offset_ms;
        s.velocity = (c.linear_mm_s, c.angular_mrad_s);
        Ok(None)
    }
    fn stop_attempt(&self, s: &mut State, c: &SignedMotionCommandV1) -> Result<Response> {
        let id = &c.attempt_id;
        if s.open.as_ref().is_some_and(|e| e.matches(c)) {
            s.close(s.last, self.config.sim_t_stop_max_ms);
        } else if !s.history.contains_key(id) {
            if s.open.as_ref().is_some_and(|e| e.open.attempt_id == *id) {
                return Err(DENIED);
            }
            let start = s
                .unused_challenges
                .remove(&c.receiver_nonce_hex)
                .ok_or(DENIED)?;
            s.remember(
                id.clone(),
                Closure {
                    nonce: c.receiver_nonce_hex.clone(),
                    envelope: c.envelope_id.clone(),
                    task: Some(c.task_id.clone()),
                    epoch: c.run_epoch,
                    start,
                    accepted: 0,
                    stationary_at: s.last,
                    pending: None,
                },
            );
        }
        let record = s.history.get_mut(id).ok_or(DENIED)?;
        if record.nonce != c.receiver_nonce_hex
            || record.envelope != c.envelope_id
            || record
                .task
                .as_ref()
                .is_some_and(|task| task != &c.task_id || record.epoch != c.run_epoch)
        {
            return Err(DENIED);
        }
        if let Some(ack) = s.closed_attempts.get(id) {
            return Ok(Some(ack.clone()));
        }
        if record.task.is_none() {
            record.task = Some(c.task_id.clone());
            record.epoch = c.run_epoch;
        }
        let c = record.pending.get_or_insert_with(|| c.clone());
        if s.last < record.stationary_at || s.velocity != (0, 0) || s.braking.is_some() {
            return Ok(None);
        }
        // An unused nonce may have been retired while another attempt moved.
        if record.accepted == 0 {
            record.stationary_at = s.last;
        }
        let ack = SignedEnvelope::sign(
            SafeStopAckV1 {
                receiver_session_id: s.session.clone(),
                receiver_nonce_hex: c.receiver_nonce_hex.clone(),
                envelope_id: c.envelope_id.clone(),
                attempt_id: id.clone(),
                task_id: c.task_id.clone(),
                run_epoch: c.run_epoch,
                actuator_id: c.actuator_id.clone(),
                stop_seq: c.seq,
                stop_reason: c.stop_reason.ok_or(DENIED)?,
                stop_accepted: true,
                observed_stationary: true,
                observed_linear_mm_s: 0,
                observed_angular_mrad_s: 0,
                observed_offset_ms: record.stationary_at - record.start,
            },
            &self.key,
        )?;
        s.closed_attempts.insert(id.clone(), ack.clone());
        Ok(Some(ack))
    }
    /// Poll the direct control endpoint. A braking attempt has no stationary proof yet.
    pub fn stop_ack(&self, id: &str) -> Result<Response> {
        let mut s = self.current()?;
        if let Some(ack) = s.closed_attempts.get(id) {
            return Ok(Some(ack.clone()));
        }
        let pending = s.history.get(id).and_then(|r| r.pending.clone());
        match pending {
            Some(c) => self.stop_attempt(&mut s, &c),
            None => Ok(None),
        }
    }
    /// Apply expired holds and stop triggers even when the host sends nothing.
    pub fn tick_watchdog(&self) -> Result<()> {
        drop(self.current()?);
        Ok(())
    }
    /// Revoke all earlier commands and brake to rest before reporting reset.
    pub fn restart_session(&self) -> Result<()> {
        let mut s = self.current()?;
        let now = s.last;
        s.close(now, self.config.sim_t_stop_max_ms);
        *s = State {
            last: now,
            velocity: s.velocity,
            braking: s.braking,
            session: nonce(),
            x: s.x,
            y: s.y,
            heading: s.heading,
            ..State::default()
        };
        Ok(())
    }
    /// Answer an authenticated reconciliation query with a fresh signed observation.
    pub fn handle_status_query(
        &self,
        signed: &SignedEnvelope<ReceiverStatusQueryV1>,
    ) -> Result<SignedEnvelope<ReceiverStatusReplyV1>> {
        use ReceiverSessionStatus::*;
        let q = signed.verify(&self.host)?;
        if q.actuator_id != self.config.actuator_id() {
            return Err(DENIED);
        }
        let mut s = self.current()?;
        let (status, count) = if let Some(e) = &s.open {
            if q.expected_receiver_session_id != s.session
                || q.expected_receiver_nonce_hex != e.open.receiver_nonce_hex
                || q.attempt_id != e.open.attempt_id
                || q.envelope_id != e.open.envelope_id
            {
                return Err(DENIED);
            }
            (Open, e.accepted)
        } else if q.expected_receiver_session_id != s.session && s.braking.is_none() {
            (ResetStationaryNoSession, 0)
        } else if let Some(r) = s.history.get(&q.attempt_id) {
            if q.expected_receiver_session_id != s.session
                || r.nonce != q.expected_receiver_nonce_hex
                || r.envelope != q.envelope_id
            {
                return Err(DENIED);
            }
            (
                if r.task.is_none() {
                    NeverOpenedStationary
                } else if s.braking.is_some() {
                    ClosedDecelerating
                } else {
                    ClosedStationary
                },
                r.accepted,
            )
        } else if s.braking.is_none() {
            let start = s
                .unused_challenges
                .remove(&q.expected_receiver_nonce_hex)
                .ok_or(DENIED)?;
            let stationary_at = s.last;
            s.remember(
                q.attempt_id.clone(),
                Closure {
                    nonce: q.expected_receiver_nonce_hex.clone(),
                    envelope: q.envelope_id.clone(),
                    task: None,
                    epoch: 0,
                    start,
                    accepted: 0,
                    stationary_at,
                    pending: None,
                },
            );
            (NeverOpenedStationary, 0)
        } else {
            return Err(DENIED);
        };
        SignedEnvelope::sign(
            ReceiverStatusReplyV1 {
                query_nonce_hex: q.query_nonce_hex.clone(),
                actuator_id: q.actuator_id.clone(),
                envelope_id: q.envelope_id.clone(),
                attempt_id: q.attempt_id.clone(),
                current_receiver_session_id: s.session.clone(),
                boot_generation: self.boot.clone(),
                status,
                observed_stationary: s.velocity == (0, 0) && s.braking.is_none(),
                observed_linear_mm_s: s.velocity.0,
                observed_angular_mrad_s: s.velocity.1,
                accepted_setpoints: count,
            },
            &self.key,
        )
    }
}
#[async_trait::async_trait]
impl SimReceiver for SimMotionReceiver {
    fn isolated_sim_domain_id(&self) -> &str {
        &self.config.isolated_sim_domain_id
    }
    fn direct_control_socket(&self) -> &str {
        &self.config.direct_control_socket
    }
    async fn challenge(&self, host: &str) -> Result<SignedEnvelope<ReceiverChallengeV1>> {
        self.issue_challenge(host)
    }
    async fn open(
        &self,
        o: SignedEnvelope<EnvelopeOpenV1>,
    ) -> Result<SignedEnvelope<EnvelopeOpenAckV1>> {
        self.handle_open(
            &self.config.authorized_publisher_id,
            &self.config.derived_topic(),
            &o,
        )
    }
    fn stop(&self, c: &SignedEnvelope<SignedMotionCommandV1>) {
        let _ = self.handle_command("", "", true, c);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    #[tokio::test]
    async fn watchdog_brakes_and_closes_without_any_receiver_calls() {
        let clock = Arc::new(AtomicU64::default());
        let time = clock.clone();
        let key = SigningKey::from_bytes(&[2; 32]);
        let cfg = PinnedSimActuatorConfig {
            robot_id: "bot".into(),
            isolated_sim_domain_id: "sim://lab".into(),
            direct_control_socket: "ctrl".into(),
            receiver_pubkey_ed25519: key.verifying_key().to_bytes(),
            authorized_publisher_id: "relay".into(),
            coordinate_frame_id: "map".into(),
            sim_hard_linear_mm_s: 500,
            sim_hard_angular_mrad_s: 500,
            sim_t_stop_max_ms: 100,
            sim_footprint_radius_mm: 10,
            sim_min_pose_uncertainty_mm: 5,
            link_margin_ms: 50,
        };
        let host = SigningKey::from_bytes(&[1; 32]);
        let rx = SimMotionReceiver::new(
            cfg.clone(),
            host.verifying_key().to_bytes(),
            key,
            "1".into(),
            Arc::new(move || time.load(Ordering::SeqCst)),
        )
        .unwrap();
        let challenge = rx.issue_challenge(&nonce()).unwrap().payload;
        let open = EnvelopeOpenV1 {
            receiver_session_id: challenge.receiver_session_id,
            receiver_nonce_hex: challenge.receiver_nonce_hex,
            envelope_id: "env".into(),
            attempt_id: "attempt".into(),
            task_id: "task".into(),
            run_epoch: 1,
            actuator_id: cfg.actuator_id(),
            boot_generation: "1".into(),
            topic: cfg.derived_topic(),
            publisher_id: cfg.authorized_publisher_id.clone(),
            max_linear_mm_s: 500,
            max_angular_mrad_s: 500,
            max_hold_ms: 500,
            envelope_deadline_offset_ms: 1000,
            stop_trigger_offset_ms: 800,
            t_stop_max_ms: 100,
            link_margin_ms: 50,
        };
        rx.handle_open(
            &cfg.authorized_publisher_id,
            &cfg.derived_topic(),
            &SignedEnvelope::sign(open, &host).unwrap(),
        )
        .unwrap();
        {
            let mut state = rx.state.lock().unwrap();
            state.velocity = (500, 0);
            state.open.as_mut().unwrap().hold = 500;
        }
        // Inspect memory directly. No accessor can advance the plant in this test.
        for (ms, v) in [(550, 250), (600, 0), (900, 0)] {
            clock.store(ms, Ordering::SeqCst);
            tokio::time::timeout(Duration::from_secs(1), async {
                while rx.state.lock().unwrap().last != ms {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            let state = rx.state.lock().unwrap();
            assert_eq!(state.velocity, (v, 0));
            assert!(state.open.is_none());
            assert_eq!(state.history["attempt"].stationary_at, 600);
            assert_eq!(state.braking.is_some(), ms < 600);
        }
        assert_eq!(rx.state.lock().unwrap().x, 275.);
    }
}
