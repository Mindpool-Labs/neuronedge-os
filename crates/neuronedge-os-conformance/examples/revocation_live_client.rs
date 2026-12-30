//! Poll one signed revocation page over HTTPS or a loopback test connection.
//! Supply only a disposable test seed on the command line.
#![forbid(unsafe_code)]
use async_trait::async_trait;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc};
use task_runtime_adapters::reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient};
use task_runtime_adapters::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, Origin, TransportError,
};
use task_runtime_adapters::{
    reference::http_transport::RustlsHttpTransport, traits::CoordinatorClient,
};
use task_runtime_core::coordinator::RevocationPollError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

struct LoopbackHttpTransport {
    addr: String,
}

#[async_trait]
impl HttpTransport for LoopbackHttpTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut stream = TcpStream::connect(&self.addr)
            .await
            .map_err(|_| TransportError::Transport)?;
        let method = match request.method() {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        };
        let body = request.body().unwrap_or(&[]);
        let mut head = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            request.path(),
            request.origin().host(),
            body.len()
        );
        for (name, value) in request.headers() {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|_| TransportError::Transport)?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .await
                .map_err(|_| TransportError::Transport)?;
        }
        stream
            .flush()
            .await
            .map_err(|_| TransportError::Transport)?;
        let mut raw = Vec::new();
        stream
            .take(request.max_response_bytes() + 16384)
            .read_to_end(&mut raw)
            .await
            .map_err(|_| TransportError::Transport)?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(TransportError::Transport)?;
        let header_text =
            std::str::from_utf8(&raw[..split]).map_err(|_| TransportError::Transport)?;
        let status: u16 = header_text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .ok_or(TransportError::Transport)?;
        let body_bytes = raw[split + 4..].to_vec();
        Ok(HttpResponse {
            reconnect_sync: false,
            status,
            body: body_bytes,
        })
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut origin = None;
    let mut keyid = None;
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut supplied = false;
    let mut after = 0;
    let mut limit = 20;
    let mut addr = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.as_str() {
            "--origin" => origin = Some(value),
            "--key-id" => keyid = Some(value),
            "--seed-hex" => {
                hex::decode_to_slice(Zeroizing::new(value).as_bytes(), &mut *seed)?;
                supplied = true;
            }
            "--after-epoch" => after = value.parse()?,
            "--limit" => limit = value.parse()?,
            "--addr" => addr = Some(value.parse::<SocketAddr>()?),
            _ => return Err("unknown option".into()),
        }
    }
    if !supplied {
        return Err("missing seed".into());
    }
    let origin = origin.ok_or("missing origin")?;
    let origin = if let Some(local) = origin.strip_prefix("http://") {
        addr = Some(local.replace("localhost:", "127.0.0.1:").parse()?);
        Origin::parse("https://localhost")?
    } else {
        Origin::parse(&origin)?
    };
    let transport: Arc<dyn HttpTransport> = match addr {
        Some(a) if a.ip().is_loopback() => Arc::new(LoopbackHttpTransport {
            addr: a.to_string(),
        }),
        Some(_) => return Err("test address must be loopback".into()),
        None => Arc::new(RustlsHttpTransport::new()?),
    };
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            origin,
            coordinator_id: "coord".into(),
            keyid: keyid.ok_or("missing key id")?,
            timeout_ms: 5000,
        },
        &seed,
        Some(transport),
    )?;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(6),
        client.poll_revocation_directives(after, limit),
    )
    .await?;
    let output = match result {
        Ok(page) => {
            json!({"status":"ok","directives":page.directives,"has_more":page.has_more,"poll_after_seconds":page.poll_after_seconds,"rejected_count":page.rejected_count})
        }
        Err(e) => {
            let status = match e {
                RevocationPollError::UnsupportedByCoordinator => "unsupported",
                RevocationPollError::RateLimited => "rate_limited",
                RevocationPollError::Forbidden => "forbidden",
                RevocationPollError::Transport(_) => "transport_error",
            };
            json!({"status":status,"directives":[],"has_more":false,"poll_after_seconds":null,"rejected_count":0})
        }
    };
    println!("{output}");
    Ok(())
}
