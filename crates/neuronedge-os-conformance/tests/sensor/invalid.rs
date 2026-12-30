//! Deliberately return the local test vector as an invalid classification.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use std::io::{self, Read, Write};
fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut header = [0; 13];
    input.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    if len > 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len as usize];
    input.read_exact(&mut bytes)?;
    if bytes == b"eof" {
        return Ok(());
    }
    if bytes == b"delayed" {
        let line=b"{\"nonce\":1,\"alert_class\":\"nominal\",\"severity\":\"info\",\"confidence_bps\":0}\n";
        io::stdout().write_all(line)?;
        io::stdout().flush()?;
        input.read_exact(&mut header)?;
        io::stdout().write_all(line)?;
        return Ok(());
    }
    io::stdout().write_all(&bytes)?;
    io::stdout().flush()?;
    input.read_exact(&mut header)
}
