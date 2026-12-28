use neuronedge_os_infer::*;
use sha2::{Digest, Sha256};
pub struct Hash;
impl neuronedge_os_crypto_traits::Hasher for Hash {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}
pub fn owner() -> Result<(TenantId, SessionId), InferError> {
    Ok((
        TenantId::parse("ten_00000000000000000000000000000001")
            .map_err(|_| InferError::SessionMismatch)?,
        SessionId::parse("sess_00000000000000000000000000000001")
            .map_err(|_| InferError::SessionMismatch)?,
    ))
}
