use super::*;
use neuronedge_os_types::{
    DatabaseEpoch, LedgerId, SinkholeCaptureBundleV1 as Bundle,
    SinkholeCaptureManifestV1 as Manifest,
};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::{
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
pub(super) struct Storage {
    dir: File,
    limit: u64,
    reserved: Mutex<BTreeMap<SessionId, u64>>,
}
// Includes the manifest, array separators and up to 64 NDJSON newlines.
const SEALED_MANIFEST_OVERHEAD: u64 = 4096;
pub(super) struct Reservation(Arc<Storage>, SessionId);
impl Drop for Reservation {
    fn drop(&mut self) {
        self.0
            .reserved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.1);
    }
}
fn name(s: &SessionId) -> String {
    format!("{}.ndjson", s.as_str())
}
fn sealed(s: &SessionId) -> String {
    format!("{}.json", s.as_str())
}
impl Storage {
    pub(super) fn new(p: &Path, state: &Path, limit: u64) -> Result<Self, DaemonError> {
        let path = config::protected_directory(p)?;
        if path != p || path.starts_with(state) || state.starts_with(&path) {
            return Err(Denied);
        }
        let dir = File::from(
            fs::open(
                p,
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?,
        );
        let m = dir.metadata()?;
        if m.mode() & 0o7777 != 0o700 || m.uid() != rustix::process::geteuid().as_raw() {
            return Err(Denied);
        }
        Ok(Self {
            dir,
            limit,
            reserved: Default::default(),
        })
    }
    fn used(&self, reserved: &BTreeMap<SessionId, u64>) -> io::Result<u64> {
        let mut total = reserved.values().sum::<u64>();
        for entry in fs::Dir::read_from(&self.dir)? {
            let entry = entry?;
            let n = entry.file_name();
            if matches!(n.to_bytes(), b"." | b"..") {
                continue;
            }
            let m = fs::statat(&self.dir, n, AtFlags::SYMLINK_NOFOLLOW)?;
            if !fs::FileType::from_raw_mode(m.st_mode).is_file() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if !reserved.keys().any(|id| {
                n.to_bytes() == name(id).as_bytes() || n.to_bytes() == sealed(id).as_bytes()
            }) {
                total = total.saturating_add(m.st_size as u64);
            }
        }
        Ok(total)
    }
    pub(super) fn admit(
        self: &Arc<Self>,
        s: &SessionId,
        n: u32,
    ) -> Result<Reservation, DaemonError> {
        let mut reserved = self.reserved.lock().map_err(|_| Denied)?;
        let budget = 2 * u64::from(n) + SEALED_MANIFEST_OVERHEAD;
        if reserved.contains_key(s) || self.used(&reserved)?.saturating_add(budget) > self.limit {
            return Err(Denied);
        }
        reserved.insert(s.clone(), budget);
        Ok(Reservation(self.clone(), s.clone()))
    }
    fn open(&self, path: &str, create: bool) -> io::Result<File> {
        let access = if create {
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL
        } else {
            OFlags::RDONLY
        };
        let f = File::from(fs::openat(
            &self.dir,
            path,
            access | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )?);
        let m = f.metadata()?;
        if !m.is_file()
            || m.nlink() != 1
            || m.mode() & 0o777 != 0o600
            || m.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(f)
    }
    pub(super) fn create(&self, s: &SessionId) -> io::Result<File> {
        let f = self.open(&name(s), true)?;
        self.dir.sync_all()?;
        Ok(f)
    }
    pub(super) fn discard(&self, s: &SessionId) {
        let _ = fs::unlinkat(&self.dir, name(s), AtFlags::empty());
    }
    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        self.open(path, false)?
            .take(1_100_001)
            .read_to_end(&mut data)?;
        if data.len() > 1_100_000 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(data)
    }
    fn bundle(&self, s: &SessionId) -> Result<Bundle, DaemonError> {
        serde_json::from_slice(&self.read(&sealed(s))?).map_err(|_| Denied)
    }
    fn seal(
        self: &Arc<Self>,
        r: &SessionSinkholeRecord,
        identity: (String, String),
    ) -> Result<Option<Sha256Digest>, DaemonError> {
        let s = &r.session_id;
        let raw = match self.read(&name(s)) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut frames = Vec::new();
        let mut chain = sinkhole_frames_chain_start(hash);
        let mut total = 0;
        let start = r.engaged_at_ms as u64;
        let end = r.escalated_at_ms.ok_or(Denied)? as u64;
        for line in raw.split_inclusive(|b| *b == b'\n') {
            let Some(bytes) = line.strip_suffix(b"\n") else {
                break;
            };
            let Ok(f) = serde_json::from_slice::<SinkholeCaptureFrameV1>(bytes) else {
                break;
            };
            if f.capture_seq != frames.len() as u32 + 1
                || f.capture_seq > r.max_requests
                || total + bytes.len() as u32 > r.max_capture_bytes
                || f.observed_at_ms < start
                || f.observed_at_ms > r.expires_at_ms as u64
                || f.canonical_bytes().as_deref() != Ok(bytes)
            {
                break;
            }
            chain = sinkhole_frames_chain_step(chain, bytes, hash);
            total += bytes.len() as u32;
            frames.push(f);
        }
        let bundle = Bundle {
            manifest: Manifest {
                schema_version: 1,
                ledger_id: LedgerId::parse(&identity.0).map_err(|_| Denied)?,
                database_epoch: DatabaseEpoch::parse(&identity.1).map_err(|_| Denied)?,
                tenant_id: r.tenant_id.clone(),
                task_id: r.task_id.clone(),
                session_id: s.clone(),
                engaged_at_ms: start,
                closed_at_ms: end.max(frames.last().map_or(start, |f| f.observed_at_ms)),
                close_reason: r.close_reason.ok_or(Denied)?,
                frame_count: frames.len() as u32,
                total_capture_bytes: total,
                frames_chain_hash: chain,
            },
            frames,
        };
        let digest = bundle.verify(hash).map_err(|_| Denied)?;
        let bytes = serde_json::to_vec(&bundle).map_err(|_| Denied)?;
        // A full volume must not prevent the terminal receipt. Retain the
        // raw file and commit an incomplete digest if publication cannot fit.
        // Live routes already hold the full publication budget. Check for
        // external changes and for raw files recovered after a restart.
        let reserved = self.reserved.lock().map_err(|_| Denied)?;
        // Publication and the SQLite digest commit are separate. A retry
        // must not allocate a third copy or trust an unrelated bundle.
        match self.read(&sealed(s)) {
            Ok(existing) if existing == bytes => {
                self.dir.sync_all()?;
                return Ok(Some(digest));
            }
            Ok(_) => return Err(Denied),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let fits = if reserved.contains_key(s) {
            self.used(&BTreeMap::new())?
                .saturating_add(bytes.len() as u64)
                <= self.limit
        } else {
            self.used(&reserved)?.saturating_add(bytes.len() as u64) <= self.limit
        };
        if !fits {
            return Ok(None);
        }
        let temp = format!(
            "{}.{}.tmp",
            s.as_str(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Denied)?
                .as_nanos()
        );
        let file = self.open(&temp, true)?;
        let publish = || -> io::Result<()> {
            (&file).write_all(&bytes)?;
            file.sync_all()?;
            fs::renameat(&self.dir, &temp, &self.dir, sealed(s))?;
            self.dir.sync_all()
        };
        if let Err(e) = publish() {
            let _ = fs::unlinkat(&self.dir, &temp, AtFlags::empty());
            return Err(e.into());
        }
        Ok(Some(digest))
    }
}
impl NeuronEdgeOsDaemon {
    pub(in crate::daemon) async fn export_capture(
        &self,
        t: TenantId,
        s: SessionId,
    ) -> Result<ResponsePayload, DaemonError> {
        let row = self
            .runtime
            .get_session_sinkhole(&s)
            .await?
            .filter(|r| r.tenant_id == t && r.escalated_at_ms.is_some())
            .ok_or(Denied)?;
        let bundle = self.sinkholes.storage.as_ref().ok_or(Denied)?.bundle(&s)?;
        if bundle.manifest.session_id != s
            || bundle.manifest.tenant_id != t
            || bundle.manifest.task_id != row.task_id
            || Some(bundle.verify(hash).map_err(|_| Denied)?) != row.capture_manifest_digest
        {
            return Err(Denied);
        }
        Ok(ResponsePayload::SinkholeCaptureExport(bundle))
    }
    pub(in crate::daemon) async fn close_capture(
        &self,
        r: SessionSinkholeRecord,
    ) -> Result<(), DaemonError> {
        if self
            .existing_event(&r.session_id, DefenseEventKind::SinkholeClosed)
            .await?
        {
            return Ok(());
        }
        let close = r.close_reason.ok_or(Denied)?;
        let mut digest = r.capture_manifest_digest;
        if digest.is_none() && close != Close::StorageUnavailable {
            if let Some(storage) = self.sinkholes.storage.clone() {
                let row = r.clone();
                let identity = self.runtime.hardware_identity()?;
                digest = tokio::task::spawn_blocking(move || storage.seal(&row, identity))
                    .await
                    .map_err(|_| Denied)??;
                if let Some(value) = digest {
                    self.runtime
                        .record_sinkhole_capture_digest(&r.tenant_id, &r.session_id, Some(&value))
                        .await?;
                    if let Some(storage) = &self.sinkholes.storage {
                        storage.discard(&r.session_id)
                    }
                }
            }
        }
        let metadata = digest
            .unwrap_or_else(|| neuronedge_os_types::incomplete_digest(&r.session_id, close, hash));
        self.record_event(
            &r.task_id,
            &r.session_id,
            DefenseEventKind::SinkholeClosed,
            metadata,
        )
        .await
    }
}
impl NeuronEdgeOsDaemon {
    fn frame(
        &self,
        route: &Route,
        req: &DaemonRequest,
        seq: u32,
    ) -> Result<SinkholeCaptureFrameV1, DaemonError> {
        use serde_json::json;
        let (channel, value, tool, method, side_effecting) = match req {
            DaemonRequest::Infer {
                data_class,
                prompt,
                max_new_tokens,
                ..
            } => (
                SinkholeChannel::InferencePrompt,
                json!({"channel":"inference_prompt","data_class":data_class,"prompt":prompt,"max_new_tokens":max_new_tokens}),
                "model",
                "infer",
                Some(false),
            ),
            DaemonRequest::RunWasmTool {
                manifest,
                cwasm_path,
                input_b64,
                allowed_host_imports,
                max_fuel,
                max_memory_bytes,
                max_output_bytes,
                max_wall_ms,
                ..
            } => (
                SinkholeChannel::WasmToolCall,
                json!({"channel":"wasm_tool_call","manifest":manifest,"cwasm_path":cwasm_path,"input_b64":input_b64,"allowed_host_imports":allowed_host_imports,"max_fuel":max_fuel,"max_memory_bytes":max_memory_bytes,"max_output_bytes":max_output_bytes,"max_wall_ms":max_wall_ms}),
                manifest
                    .get("tool_or_model")
                    .or_else(|| manifest.get("module_id"))
                    .or_else(|| manifest.get("name"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("wasm"),
                manifest
                    .get("method")
                    .and_then(|x| x.as_str())
                    .unwrap_or("run"),
                manifest
                    .get("side_effecting")
                    .and_then(serde_json::Value::as_bool),
            ),
            _ => return Err(Denied),
        };
        let raw = String::from_utf8(
            task_runtime_core::canonical::bytes(&value)
                .unwrap_or_else(|_| value.to_string().into_bytes()),
        )
        .map_err(|_| Denied)?;
        let inspection_report = neuronedge_os_policy::inspect_action(
            raw.as_bytes(),
            neuronedge_os_types::INSPECTOR_VERSION_V1,
            hash,
        )
        .map_err(|_| Denied)?;
        let mut hits = [false; 3];
        let r = &route.row;
        for workspace in std::iter::once(None).chain(route.workspaces.iter().map(Some)) {
            for (index, part) in [raw.as_bytes(), tool.as_bytes(), method.as_bytes()]
                .into_iter()
                .enumerate()
            {
                let scan = self.tripwire.scan_outbound(
                    &r.tenant_id,
                    &r.session_id,
                    workspace,
                    "sinkhole",
                    &[part],
                );
                #[cfg(any(test, feature = "test-sinkhole-harness"))]
                let scan = if self.sinkholes.hooks.lock().map_err(|_| Denied)?.scan_error {
                    Err(neuronedge_os_egress::EgressError::CredentialDenied)
                } else {
                    scan
                };
                match scan {
                    Ok(neuronedge_os_egress::TripwireOutcome::Clean) => {}
                    Ok(_) => hits[index] = true,
                    Err(_) => hits.fill(true),
                }
            }
        }
        let identifier = |s: &str, max: usize, hit: bool, invalid: &str| {
            if hit {
                "[redacted]"
            } else if s.is_empty()
                || s.len() > max
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
            {
                invalid
            } else {
                s
            }
            .to_owned()
        };
        let tool_or_model = identifier(tool, 128, hits[1], "invalid_tool_name");
        let method = identifier(method, 32, hits[2], "invalid_method");
        let scrubbed = hits.into_iter().any(|b| b);
        let truncated = raw.len() > 8192;
        let id = Id::parse(r.task_id.as_str()).map_err(|_| Denied)?;
        let (classes, score) = self
            .reader
            .read(|tx| Ok((tx.task_taint_classes(&id)?.0, tx.task_friction_score(&id)?)))?;
        let mut taint_classes: Vec<_> = classes.into_iter().collect();
        taint_classes.sort_by_key(|c| c.wire());
        Ok(SinkholeCaptureFrameV1 {
            capture_seq: seq,
            observed_at_ms: r.engaged_at_ms as u64 + route.started.elapsed().as_millis() as u64,
            channel,
            tool_or_model,
            method,
            side_effecting,
            canonical_action_bytes_utf8: (!scrubbed && !truncated).then_some(raw),
            scrubbed,
            truncated,
            inspection_report,
            taint_classes,
            friction_score: u32::try_from(score).unwrap_or(u32::MAX),
            synthetic_template_id: String::new(),
        })
    }
    pub(in crate::daemon) async fn intercept(
        &self,
        route: Arc<Route>,
        req: DaemonRequest,
    ) -> Result<ResponsePayload, DaemonError> {
        let session = route.session.upgrade().ok_or(Denied)?;
        let result = self.capture(&session, &route, &req).await;
        match result {
            Ok(reply) => Ok(reply),
            Err(close) => {
                if matches!(*session.lock(), Phase::SinkholeObserve { .. }) {
                    self.terminate(session, close).await
                }
                Err(Denied)
            }
        }
    }
    async fn capture(
        &self,
        v: &Session,
        route: &Route,
        req: &DaemonRequest,
    ) -> Result<ResponsePayload, Close> {
        let mut io = route.io.lock().await;
        let check = |phase: &Phase| {
            if Tick::now() >= route.deadline {
                return Err(Close::TtlExpired);
            }
            if !matches!(phase, Phase::SinkholeObserve { .. }) || self.host.honeypot().is_none() {
                return Err(Close::PackUnavailable);
            }
            Ok(())
        };
        {
            let phase = v.lock();
            check(&phase)?;
            if io.count >= route.row.max_requests {
                return Err(Close::RequestCapReached);
            }
            if io.bytes + MAX_SINKHOLE_FRAME_BYTES as u32 > route.row.max_capture_bytes {
                return Err(Close::ByteCapReached);
            }
            io.count += 1;
            io.bytes += MAX_SINKHOLE_FRAME_BYTES as u32;
        };
        let mut frame = self
            .frame(route, req, io.count)
            .map_err(|_| Close::OperatorEscalated)?;
        #[cfg(any(test, feature = "test-sinkhole-harness"))]
        let hooks = *self
            .sinkholes
            .hooks
            .lock()
            .map_err(|_| Close::OperatorEscalated)?;
        #[cfg(any(test, feature = "test-sinkhole-harness"))]
        if hooks.fail_pack {
            return Err(Close::PackUnavailable);
        }
        frame.synthetic_template_id = tokio::time::timeout(Duration::from_millis(500), async {
            #[cfg(any(test, feature = "test-sinkhole-harness"))]
            if hooks.responder_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(hooks.responder_delay_ms)).await;
            }
            route
                .pack
                .lock()
                .await
                .query(frame.channel, frame.capture_seq)
                .await
        })
        .await
        .map_err(|_| Close::PackUnavailable)?
        .map_err(|_| Close::PackUnavailable)?;
        let reply = pipe::render(frame.channel, &frame.synthetic_template_id)
            .map_err(|_| Close::PackUnavailable)?;
        let bytes = frame
            .canonical_bytes()
            .or_else(|_| {
                frame.truncated = true;
                frame.canonical_action_bytes_utf8 = None;
                frame.canonical_bytes()
            })
            .map_err(|_| Close::OperatorEscalated)?;
        let chain = sinkhole_frames_chain_step(io.chain, &bytes, hash);
        let len = bytes.len();
        let mut file = io.file.try_clone().map_err(|_| Close::StorageUnavailable)?;
        #[cfg(any(test, feature = "test-sinkhole-harness"))]
        if hooks.fail_write {
            return Err(Close::StorageUnavailable);
        }
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()
        })
        .await
        .map_err(|_| Close::OperatorEscalated)?
        .map_err(|_| Close::StorageUnavailable)?;
        io.chain = chain;
        io.bytes -= (MAX_SINKHOLE_FRAME_BYTES - len) as u32;
        #[cfg(test)]
        self.pause_gate(false).await;
        drop(io);
        #[cfg(any(test, feature = "test-sinkhole-harness"))]
        tokio::time::sleep(Duration::from_millis(hooks.delay_ms)).await;
        let phase = v.lock();
        check(&phase)?;
        Ok(reply)
    }
}
