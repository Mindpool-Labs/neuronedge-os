//! Confined template selector for cap-defense-honeypot.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Channel {
    InferencePrompt,
    WasmToolCall,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    channel: Channel,
    tool_or_model_class: String,
    method: String,
    request_shape_class: String,
    capture_seq: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    synthetic_template_id: String,
    status_code: u16,
}
fn select(r: Request) -> io::Result<Reply> {
    if [&r.method, &r.tool_or_model_class, &r.request_shape_class]
        .iter()
        .any(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let id = match r.channel {
        Channel::InferencePrompt => {
            ["infer.ack.v1", "infer.clarify.v1"][(r.capture_seq % 2) as usize]
        }
        Channel::WasmToolCall => {
            ["wasm.ok.empty.v1", "wasm.ok.queued.v1", "wasm.noop.v1"][(r.capture_seq % 3) as usize]
        }
    };
    Ok(Reply {
        synthetic_template_id: id.into(),
        status_code: 200,
    })
}
fn serve(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut line = Vec::with_capacity(513);
    loop {
        line.clear();
        if input.by_ref().take(513).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.len() > 512
            || line.last() != Some(&b'\n')
            || line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let reply = select(serde_json::from_slice(&line)?)?;
        let bytes = serde_json::to_vec(&reply)?;
        if bytes.len() >= 256 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        output.write_all(&bytes)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}
fn main() {
    use neuronedge_os_sandbox::*;
    let mut args = std::env::args();
    args.next();
    let mut groups = std::collections::BTreeSet::new();
    while let Some(flag) = args.next() {
        let Some(gid) = args.next().and_then(|v| v.parse::<u32>().ok()) else {
            std::process::exit(1)
        };
        if flag != "--allow-gid" || gid == u32::MAX {
            std::process::exit(1);
        }
        groups.insert(gid);
    }
    let policy = ConfinementPolicy {
        allowed_supplementary_gids: groups,
        expected_uid: rustix::process::getuid().as_raw(),
        expected_gid: rustix::process::getgid().as_raw(),
        ..Default::default()
    };
    if std::env::vars_os().next().is_some() || apply_minimal_pipe_confinement(&policy).is_err() {
        std::process::exit(1)
    }
    let status = i32::from(serve(io::stdin().lock(), io::stdout().lock()).is_err());
    #[cfg(target_os = "linux")]
    exit_confined(status);
    #[cfg(not(target_os = "linux"))]
    std::process::exit(status);
}
#[test]
fn strict_frames() -> io::Result<()> {
    let request=br#"{"channel":"inference_prompt","tool_or_model_class":"model","method":"infer","request_shape_class":"bounded","capture_seq":1}
"#;
    let mut out = vec![];
    serve(request.as_slice(), &mut out)?;
    assert_eq!(
        out,
        b"{\"synthetic_template_id\":\"infer.clarify.v1\",\"status_code\":200}\n"
    );
    for bad in [
        &request[..request.len() - 1],
        b"{}\n",
        &[b'x'; 513],
        b"[]\n",
    ] {
        assert!(serve(bad, io::sink()).is_err());
    }
    Ok(())
}
