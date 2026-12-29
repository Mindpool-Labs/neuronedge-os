//! A single HTTP/1.1 exchange per connection.
use crate::{
    connector::safe_header,
    ConnectorSpec,
    EgressError::{self, *},
    OperationSpec, TypedCallRequest,
};
use std::collections::BTreeSet;
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;
const MAX_HEAD: usize = 16384;
type Buffer = Zeroizing<Vec<u8>>;

pub(crate) fn validate(req: &TypedCallRequest, op: &OperationSpec) -> Result<(), EgressError> {
    if req.method != op.method
        || req.route != op.route_pattern
        || req.body.len() > op.max_request_bytes
        || req.headers.len() > 59
    {
        return Err(RequestDenied);
    }
    let mut seen = BTreeSet::new();
    let mut size = 0;
    for (k, v) in &req.headers {
        if k.len() > 128 || !op.allowed_request_headers.contains(&k.to_ascii_lowercase()) {
            return Err(ForbiddenHeader);
        }
        let key = k.to_ascii_lowercase().replace('_', "-");
        if !safe_header(k)
            || !seen.insert(key.clone())
            || op
                .credential_slot
                .as_ref()
                .is_some_and(|s| s.name().to_ascii_lowercase().replace('_', "-") == key)
            || v.len() > 4096
            || !v.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        {
            return Err(RequestDenied);
        }
        size += k.len() + v.len() + 4;
    }
    // Reserve space for the request line, generated headers and maximum credential.
    if size > MAX_HEAD - 7168 {
        return Err(RequestDenied);
    }
    Ok(())
}
pub(crate) fn build(
    req: &TypedCallRequest,
    c: &ConnectorSpec,
    op: &OperationSpec,
    secret: Option<&[u8]>,
) -> Result<Buffer, EgressError> {
    use std::io::Write;
    let mut wire = Zeroizing::new(Vec::with_capacity(MAX_HEAD + req.body.len()));
    let port = if c.port == 443 {
        String::new()
    } else {
        format!(":{}", c.port)
    };
    write!(
        &mut *wire,
        "{} {} HTTP/1.1\r\nHost: {}{}\r\nContent-Length: {}\r\nConnection: close\r\n",
        req.method.wire(),
        req.route,
        c.canonical_host,
        port,
        req.body.len()
    )
    .map_err(|_| RequestDenied)?;
    if let Some(slot) = &op.credential_slot {
        let bytes = secret.filter(|s| !s.is_empty()).ok_or(CredentialDenied)?;
        wire.extend_from_slice(slot.name().as_bytes());
        wire.extend_from_slice(b": ");
        if matches!(slot, crate::CredentialSlot::AuthorizationBearer) {
            wire.extend_from_slice(b"Bearer ")
        }
        wire.extend_from_slice(bytes);
        wire.extend_from_slice(b"\r\n");
    }
    for (k, v) in &req.headers {
        write!(&mut *wire, "{k}: {v}\r\n").map_err(|_| RequestDenied)?;
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&req.body);
    Ok(wire)
}

async fn line<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut Buffer,
    limit: usize,
) -> Result<(), EgressError> {
    let start = buf.len();
    loop {
        if buf.len() >= limit {
            return Err(InvalidResponse);
        }
        let b = r.read_u8().await.map_err(|_| InvalidResponse)?;
        buf.push(b);
        if b == b'\n' {
            return if buf[start..].ends_with(b"\r\n") {
                Ok(())
            } else {
                Err(InvalidResponse)
            };
        }
        if buf.len() - start > 4096 {
            return Err(InvalidResponse);
        }
    }
}
pub(crate) struct Response {
    pub no_content: bool,
    pub head: Buffer,
    pub body: Buffer,
}
#[cfg(test)]
#[allow(
    dead_code,
    reason = "The loopback test library shares the parser without its unit tests."
)]
pub(crate) async fn read<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Response, EgressError> {
    read_framed(r, max, true).await
}
pub(crate) async fn read_framed<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
    allow_chunked: bool,
) -> Result<Response, EgressError> {
    read_with_redirect(r, max, allow_chunked, |_| {}).await
}
pub(crate) async fn read_with_redirect<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
    allow_chunked: bool,
    redirect: impl FnOnce(&str),
) -> Result<Response, EgressError> {
    let mut head = Zeroizing::new(Vec::with_capacity(MAX_HEAD));
    for i in 0..=65 {
        line(r, &mut head, MAX_HEAD).await?;
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if i == 65 {
            return Err(InvalidResponse);
        }
    }
    let mut lines = std::str::from_utf8(&head)
        .map_err(|_| InvalidResponse)?
        .split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1.1 "))
        .ok_or(InvalidResponse)?;
    if !status.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        || status.as_bytes().get(3) != Some(&b' ')
        || !status.as_bytes()[..3].iter().all(u8::is_ascii_digit)
    {
        return Err(InvalidResponse);
    }
    let code = status[..3].parse::<u16>().map_err(|_| InvalidResponse)?;
    if (300..400).contains(&code) {
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) =
                lines
                    .filter_map(|line| line.split_once(':'))
                    .find_map(|(name, value)| {
                        name.eq_ignore_ascii_case("location")
                            .then(|| value.trim())
                            .filter(|s| !s.is_empty())
                    })
            {
                redirect(location);
            }
        }
        return Err(RedirectNotPermitted);
    }
    if !(200..300).contains(&code) {
        return Err(InvalidResponse);
    }
    let mut length = None;
    let mut chunked = false;
    for l in lines.take_while(|l| !l.is_empty()) {
        let (name, v) = l.split_once(':').ok_or(InvalidResponse)?;
        if !v.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) || name.contains('_') {
            return Err(InvalidResponse);
        }
        let value = v.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length"
                if length.is_none()
                    && !chunked
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && (!value.starts_with('0') || value == "0") =>
            {
                length = Some(value.parse::<usize>().map_err(|_| InvalidResponse)?)
            }
            "transfer-encoding"
                if allow_chunked && length.is_none() && !chunked && value == "chunked" =>
            {
                chunked = true
            }
            "connection" if value.eq_ignore_ascii_case("close") => {}
            "content-encoding" | "content-length" | "transfer-encoding" | "connection"
            | "upgrade" | "trailer" => return Err(InvalidResponse),
            _ if !safe_header(name) && !name.eq_ignore_ascii_case("set-cookie") => {
                return Err(InvalidResponse)
            }
            _ => {}
        }
    }
    let mut body = Zeroizing::new(Vec::new());
    if code == 204 {
        if chunked || length.is_some_and(|n| n != 0) {
            return Err(InvalidResponse);
        }
        return Ok(Response {
            head,
            body,
            no_content: true,
        });
    }
    if let Some(n) = length {
        if n > max {
            return Err(ResponseTooLarge);
        }
        append(r, &mut body, n).await?;
    } else if chunked {
        let mut chunk = Zeroizing::new(Vec::with_capacity(18));
        for _ in 0..=4096 {
            chunk.clear();
            line(r, &mut chunk, 18).await?;
            let size = &chunk[..chunk.len() - 2];
            if size.is_empty()
                || !size.iter().all(u8::is_ascii_hexdigit)
                || (size.starts_with(b"0") && size.len() > 1)
            {
                return Err(InvalidResponse);
            }
            let n =
                usize::from_str_radix(std::str::from_utf8(size).map_err(|_| InvalidResponse)?, 16)
                    .map_err(|_| InvalidResponse)?;
            let start = body.len();
            if n > max - start {
                return Err(ResponseTooLarge);
            }
            append(r, &mut body, n).await?;
            if r.read_u16().await.map_err(|_| InvalidResponse)? != 0x0d0a {
                return Err(InvalidResponse);
            }
            if n == 0 {
                return Ok(Response {
                    head,
                    body,
                    no_content: false,
                });
            }
        }
        return Err(InvalidResponse);
    } else {
        return Err(InvalidResponse);
    }
    Ok(Response {
        head,
        body,
        no_content: false,
    })
}

async fn append<R: AsyncRead + Unpin>(
    r: &mut R,
    body: &mut Buffer,
    mut n: usize,
) -> Result<(), EgressError> {
    while n > 0 {
        let count = n.min(64 * 1024);
        let start = body.len();
        body.resize(start + count, 0);
        r.read_exact(&mut body[start..])
            .await
            .map_err(|_| InvalidResponse)?;
        n -= count;
    }
    Ok(())
}
