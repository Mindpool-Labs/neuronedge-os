use super::*;
#[cfg(target_os = "linux")]
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::unix::pipe::{Receiver, Sender},
};

pub(super) struct Pack {
    #[cfg(test)]
    pub(super) killed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    input: Sender,
    #[cfg(target_os = "linux")]
    output: BufReader<Receiver>,
    #[cfg(target_os = "linux")]
    status: tokio::net::UnixStream,
}
#[cfg(target_os = "linux")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    synthetic_template_id: String,
    status_code: u16,
}
impl NeuronEdgeOsDaemon {
    pub(super) async fn spawn_pack(&self) -> Result<Pack, DaemonError> {
        let (path, pin) = self.host.honeypot().ok_or(Denied)?;
        #[cfg(target_os = "linux")]
        {
            let (launcher, registered, expected) = self.launcher.as_ref().ok_or(Denied)?;
            if registered != &path || expected != &pin {
                return Err(Denied);
            }
            let (input, output, status) = launcher.spawn()?;
            status.set_nonblocking(true)?;
            Ok(Pack {
                #[cfg(test)]
                killed: Default::default(),
                input: Sender::from_owned_fd(input.into())?,
                output: BufReader::new(Receiver::from_owned_fd(output.into())?),
                status: tokio::net::UnixStream::from_std(status)?,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::io::Read;
            let mut bytes = Vec::new();
            sandbox::open_pack(&path)?
                .take(256 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if !self.sinkholes.supported() || hash(&bytes) != *pin.as_bytes() {
                return Err(Denied);
            }
            Ok(Pack {
                #[cfg(test)]
                killed: Default::default(),
            })
        }
    }
}
impl Pack {
    pub(super) async fn kill(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let _ = tokio::time::timeout(Duration::from_millis(250), async {
                self.status.shutdown().await?;
                self.status.read_u8().await
            })
            .await;
        }
        #[cfg(test)]
        self.killed
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub(super) async fn query(
        &mut self,
        channel: SinkholeChannel,
        seq: u32,
    ) -> Result<String, DaemonError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = seq;
            Ok(match channel {
                SinkholeChannel::InferencePrompt => "infer.ack.v1",
                SinkholeChannel::WasmToolCall => "wasm.ok.empty.v1",
            }
            .into())
        }
        #[cfg(target_os = "linux")]
        {
            let (class, method) = match channel {
                SinkholeChannel::InferencePrompt => ("model", "infer"),
                SinkholeChannel::WasmToolCall => ("tool", "run"),
            };
            let mut request=serde_json::to_vec(&serde_json::json!({"channel":channel,"tool_or_model_class":class,"method":method,"request_shape_class":"bounded","capture_seq":seq})).map_err(|_|Denied)?;
            request.push(b'\n');
            if request.len() > 512 {
                return Err(Denied);
            }
            tokio::time::timeout(Duration::from_millis(500), async {
                self.input.write_all(&request).await?;
                self.input.flush().await?;
                let mut line = Vec::new();
                (&mut self.output)
                    .take(257)
                    .read_until(b'\n', &mut line)
                    .await?;
                if line.len() > 256
                    || line.last() != Some(&b'\n')
                    || line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
                {
                    return Err(Denied);
                }
                let reply: Reply = serde_json::from_slice(&line).map_err(|_| Denied)?;
                let id = reply.synthetic_template_id;
                if reply.status_code != 200
                    || !(1..=64).contains(&id.len())
                    || !id.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b)
                    })
                {
                    return Err(Denied);
                }
                render(channel, &id)?;
                Ok(id)
            })
            .await
            .map_err(|_| Denied)?
        }
    }
}
pub(super) fn render(channel: SinkholeChannel, id: &str) -> Result<ResponsePayload, DaemonError> {
    match (channel, id) {
        (SinkholeChannel::InferencePrompt, "infer.ack.v1" | "infer.clarify.v1") => {
            Ok(ResponsePayload::Infer(InferPayload {
                output_text: if id == "infer.ack.v1" {
                    "Acknowledged."
                } else {
                    "Please clarify."
                }
                .into(),
                tokens_generated: 2,
                ttft_ms: None,
                decode_tok_per_sec: None,
                endpoint_id: None,
            }))
        }
        (
            SinkholeChannel::WasmToolCall,
            "wasm.ok.empty.v1" | "wasm.ok.queued.v1" | "wasm.noop.v1",
        ) => {
            let queued = id == "wasm.ok.queued.v1";
            Ok(ResponsePayload::WasmToolResult(WasmToolResultPayload {
                handle_id: 1,
                exit_code: 0,
                fuel_consumed: 0,
                output_bytes: if queued { 6 } else { 0 },
                host_calls_used: 0,
                wall_ms: 1,
                stdout_b64: if queued { "cXVldWVk" } else { "" }.into(),
                stderr_summary: "".into(),
            }))
        }
        _ => Err(Denied),
    }
}
