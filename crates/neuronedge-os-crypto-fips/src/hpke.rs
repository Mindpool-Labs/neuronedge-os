//! RFC 9180 Base mode with X25519, HKDF-SHA256 and AES-256-GCM.
//! Authenticate the recipient's public key separately. Base mode does not
//! authenticate the sender, and single-use contexts do not prevent re-opening a
//! replayed `(enc, ciphertext)` pair unless callers bind and deduplicate a fresh
//! nonce or request identifier in AAD. Never accept a stream before its final
//! chunk.
//!
//! **FIPS service notice:** DHKEM(X25519) and empty-salt HKDF-Extract are not
//! FIPS-approved key-establishment services under NIST SP 800-56A even when
//! `FipsStatus::fips_active` is `true`; this suite is provided strictly for
//! wire compatibility with `ballast` encrypted inference relays over FIPS TLS 1.3.
use aws_lc_rs::{aead, agreement, digest, hkdf, hmac, rand};
use hex_literal::hex;
use neuronedge_os_crypto_traits::*;
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type Key = [u8; 32];
type Result<T> = std::result::Result<T, CryptoError>;
const KEM: &[u8] = b"KEM\x00\x20";
const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x02";
const VERSION: &[u8] = b"HPKE-v1";
const LOW_ORDER: [Key; 7] = [
    [0; 32],
    hex!("0100000000000000000000000000000000000000000000000000000000000000"),
    hex!("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    hex!("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
];

fn validate(bytes: &[u8]) -> Result<&Key> {
    let key: &Key = bytes.try_into().map_err(|_| CryptoError::InvalidKey)?;
    // RFC 7748 ignores bit 255. Compare aliases too, but retain the exact
    // wire encoding for kem_context.
    let mut u = *key;
    u[31] &= 0x7f;
    if LOW_ORDER.contains(&u) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(key)
}

/// X25519 secret scalar with no public import or export operation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecipientSecretKey(Key);
impl fmt::Debug for RecipientSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecipientSecretKey([REDACTED])")
    }
}
impl RecipientSecretKey {
    fn generate() -> Result<Self> {
        let mut secret = Self([0; 32]);
        rand::fill(&mut secret.0).map_err(|_| CryptoError::RandomFailed)?;
        Ok(secret)
    }
    fn private(&self) -> Result<agreement::PrivateKey> {
        agreement::PrivateKey::from_private_key(&agreement::X25519, &self.0)
            .map_err(|_| CryptoError::InvalidKey)
    }
    fn public(&self) -> Result<Key> {
        self.private()?
            .compute_public_key()
            .map_err(|_| CryptoError::InvalidKey)?
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)
    }
}

/// Public key derived from a local secret. This proves no remote identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedHpkeKey(HpkePublicKey);
impl VerifiedHpkeKey {
    /// Borrow the encoded recipient key.
    pub fn as_bytes(&self) -> &Key {
        self.0.as_bytes()
    }
    /// Get the public wire key.
    pub fn public_key(&self) -> HpkePublicKey {
        self.0
    }
}
/// Local recipient key material.
#[derive(Debug)]
pub struct RecipientKeypair {
    secret: RecipientSecretKey,
    public: VerifiedHpkeKey,
}
impl RecipientKeypair {
    /// Generate a fresh recipient and derive its public key.
    pub fn generate() -> Result<Self> {
        Self::derive(RecipientSecretKey::generate()?)
    }
    fn derive(secret: RecipientSecretKey) -> Result<Self> {
        let public = VerifiedHpkeKey(HpkePublicKey::from_bytes(secret.public()?));
        Ok(Self { secret, public })
    }
    #[cfg(test)]
    fn from_secret_for_test(secret: Key) -> Result<Self> {
        Self::derive(RecipientSecretKey(secret))
    }
    /// Return the public key associated with this recipient.
    pub fn public_key(&self) -> VerifiedHpkeKey {
        self.public
    }
}

// AWS-LC stores extracted key material in a zeroizing Prk. Construct the
// labeled IKM at its final capacity so growth cannot leave a secret copy.
fn extract(salt: &[u8], suite: &[u8], label: &[u8], ikm: &[u8]) -> hkdf::Prk {
    let mut input = Zeroizing::new(Vec::with_capacity(
        VERSION.len() + suite.len() + label.len() + ikm.len(),
    ));
    for part in [VERSION, suite, label, ikm] {
        input.extend_from_slice(part)
    }
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&input)
}
struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}
fn expand<const N: usize>(
    prk: &hkdf::Prk,
    suite: &[u8],
    label: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    let len = u16::try_from(N)
        .map_err(|_| CryptoError::InvalidInput)?
        .to_be_bytes();
    prk.expand(&[&len, VERSION, suite, label, info], Length(N))
        .and_then(|okm| okm.fill(&mut *out))
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(out)
}
fn shared(
    secret: &RecipientSecretKey,
    peer: &[u8],
    enc: &Key,
    recipient: &Key,
) -> Result<Zeroizing<Key>> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, validate(peer)?);
    agreement::agree(&secret.private()?, peer, CryptoError::InvalidKey, |dh| {
        if bool::from(dh.ct_eq(&[0; 32])) {
            return Err(CryptoError::InvalidKey);
        }
        let prk = extract(&[], KEM, b"eae_prk", dh);
        expand(
            &prk,
            KEM,
            b"shared_secret",
            &[enc.as_slice(), recipient].concat(),
        )
    })
}

// HKDF-Extract with empty salt is HMAC with a zero key. These two
// intermediate hashes contain only public information (RFC 9180 §5.1).
fn public_hash(label: &[u8], value: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[0; 32]);
    let mut ctx = hmac::Context::with_key(&key);
    for part in [VERSION, SUITE, label, value] {
        ctx.update(part)
    }
    ctx.sign()
}
struct Traffic {
    key: Zeroizing<Key>,
    nonce: Zeroizing<[u8; 12]>,
}
impl fmt::Debug for Traffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Traffic([REDACTED])")
    }
}
fn schedule(shared: &Key, info: &[u8]) -> Result<Traffic> {
    let context = [
        &[0u8][..],
        public_hash(b"psk_id_hash", &[]).as_ref(),
        public_hash(b"info_hash", info).as_ref(),
    ]
    .concat();
    let prk = extract(shared, SUITE, b"secret", &[]);
    Ok(Traffic {
        key: expand(&prk, SUITE, b"key", &context)?,
        nonce: expand(&prk, SUITE, b"base_nonce", &context)?,
    })
}
fn sender(pk: &[u8], info: &[u8]) -> Result<(Key, Traffic)> {
    let pk = validate(pk)?;
    let sk = RecipientSecretKey::generate()?;
    let enc = sk.public()?;
    let ss = shared(&sk, pk, &enc, pk)?;
    Ok((enc, schedule(&ss, info)?))
}
fn recipient(pair: &RecipientKeypair, enc: &[u8], info: &[u8]) -> Result<Traffic> {
    let enc = validate(enc)?;
    let ss = shared(&pair.secret, enc, enc, pair.public.as_bytes())?;
    schedule(&ss, info)
}
impl Traffic {
    fn aead(&self) -> Result<aead::LessSafeKey> {
        aead::UnboundKey::new(&aead::AES_256_GCM, &*self.key)
            .map(aead::LessSafeKey::new)
            .map_err(|_| CryptoError::InvalidKey)
    }
    fn nonce(&self, seq: u64) -> aead::Nonce {
        let mut bytes = self.nonce.clone();
        for (byte, mask) in bytes[4..].iter_mut().zip(seq.to_be_bytes()) {
            *byte ^= mask;
        }
        aead::Nonce::assume_unique_for_key(*bytes)
    }
    fn seal(&self, seq: u64, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut buf = Zeroizing::new(Vec::with_capacity(pt.len() + aead::AES_256_GCM.tag_len()));
        buf.extend_from_slice(pt);
        self.aead()?
            .seal_in_place_append_tag(self.nonce(seq), aead::Aad::from(aad), &mut *buf)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        Ok(std::mem::take(&mut *buf))
    }
    fn open(&self, seq: u64, aad: &[u8], ct: &[u8]) -> Result<SecretBytes> {
        let mut buf = Zeroizing::new(ct.to_vec());
        let len = self
            .aead()?
            .open_in_place(self.nonce(seq), aead::Aad::from(aad), &mut buf)
            .map_err(|_| CryptoError::HpkeOpenFailed)?
            .len();
        buf.truncate(len);
        Ok(SecretBytes::new(std::mem::take(&mut *buf)))
    }
}

/// Single-use sender. Taking the traffic keys permanently spends the context.
#[derive(Debug)]
pub struct SenderContext(Option<Box<Traffic>>);
impl Zeroize for SenderContext {
    fn zeroize(&mut self) {
        self.0 = None;
    }
}
impl SenderContext {
    /// Encrypt once, even if the attempt fails.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.0
            .take()
            .ok_or(CryptoError::HpkeContextReused)?
            .seal(0, aad, plaintext)
    }
}
/// Single-use receiver.
#[derive(Debug)]
pub struct RecipientContext(Option<Box<Traffic>>);
impl Zeroize for RecipientContext {
    fn zeroize(&mut self) {
        self.0 = None;
    }
}
impl RecipientContext {
    /// Authenticate and decrypt once. A failed attempt also consumes the keys.
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<SecretBytes> {
        self.0
            .take()
            .ok_or(CryptoError::HpkeContextReused)?
            .open(0, aad, ciphertext)
    }
}
/// Encapsulate a fresh secret for one message. Rejects stream-domain `info`.
/// Callers must bind a fresh nonce or request identifier in AAD to prevent replay.
pub fn setup_base_sender(pk: &[u8], info: &[u8]) -> Result<(Key, SenderContext)> {
    if info == HPKE_STREAM_INFO_V1 {
        return Err(CryptoError::InvalidInput);
    }
    let (enc, keys) = sender(pk, info)?;
    Ok((enc, SenderContext(Some(Box::new(keys)))))
}
/// Derive the receiver keys for one encapsulation. Rejects stream-domain `info`.
/// Callers must bind and deduplicate a fresh nonce or request identifier in AAD.
pub fn setup_base_recipient(
    pair: &RecipientKeypair,
    enc: &[u8],
    info: &[u8],
) -> Result<RecipientContext> {
    if info == HPKE_STREAM_INFO_V1 {
        return Err(CryptoError::InvalidInput);
    }
    Ok(RecipientContext(Some(Box::new(recipient(
        pair, enc, info,
    )?))))
}
/// Encrypt a single message with a fresh encapsulation.
pub fn seal_once(pk: &[u8], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<(Key, Vec<u8>)> {
    let (enc, mut ctx) = setup_base_sender(pk, info)?;
    Ok((enc, ctx.seal(aad, plaintext)?))
}
/// Authenticate and decrypt a single message.
pub fn open_once(
    pair: &RecipientKeypair,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretBytes> {
    setup_base_recipient(pair, enc, info)?.open(aad, ciphertext)
}
/// AWS-LC single-message HPKE provider (X25519 DHKEM is non-FIPS-approved;
/// see module documentation).
#[derive(Default, Debug)]
pub struct FipsHpke;
impl HpkeSingleShot for FipsHpke {
    fn seal_once(
        &self,
        pk: &Key,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Key, Vec<u8>)> {
        seal_once(pk, info, aad, plaintext)
    }
}

fn slot(seq: u64, fin: bool) -> bool {
    seq < MAX_HPKE_STREAM_CHUNKS - 1 || (seq == MAX_HPKE_STREAM_CHUNKS - 1 && fin)
}
#[derive(Debug)]
struct Stream {
    traffic: Option<Traffic>,
    seq: u64,
    status: HpkeStreamStatus,
}
impl Stream {
    fn new(traffic: Traffic) -> Self {
        Self {
            traffic: Some(traffic),
            seq: 0,
            status: HpkeStreamStatus::Active,
        }
    }
    fn chunk<T>(
        &mut self,
        prefix: &[u8],
        fin: bool,
        fail_on_exhausted: bool,
        op: impl FnOnce(&Traffic, u64, &[u8]) -> Result<T>,
    ) -> Result<T> {
        let keys = self
            .traffic
            .as_ref()
            .ok_or(CryptoError::HpkeStreamFinished)?;
        if !slot(self.seq, fin) {
            if fail_on_exhausted {
                self.traffic = None;
                self.status = HpkeStreamStatus::Failed;
            }
            return Err(CryptoError::HpkeStreamExhausted);
        }
        let aad = [prefix, &self.seq.to_be_bytes(), &[fin.into()]].concat();
        let result = op(keys, self.seq, &aad);
        if result.is_err() {
            self.traffic = None;
            self.status = HpkeStreamStatus::Failed;
        } else {
            self.seq += 1;
            if fin {
                self.traffic = None;
                self.status = HpkeStreamStatus::Completed;
            }
        }
        result
    }
}
/// Ordered stream sender.
#[derive(Debug)]
pub struct StreamSenderContext(Stream);
impl StreamSenderContext {
    /// Seal the next chunk. Set fin on the last chunk only.
    pub fn seal_chunk(&mut self, prefix: &[u8], fin: bool, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.0
            .chunk(prefix, fin, false, |k, n, a| k.seal(n, a, plaintext))
    }
    /// Report the current stream state.
    pub fn status(&self) -> HpkeStreamStatus {
        self.0.status
    }
    /// True after the final chunk was sealed.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        self.status() == HpkeStreamStatus::Completed
    }
}
/// Ordered stream receiver. Call [`Self::finish`] at EOF before committing output.
#[derive(Debug)]
pub struct StreamRecipientContext(Stream);
impl StreamRecipientContext {
    /// Authenticate the next chunk and its final flag. Any error is permanent.
    pub fn open_chunk(
        &mut self,
        prefix: &[u8],
        fin: bool,
        ciphertext: &[u8],
    ) -> Result<SecretBytes> {
        self.0
            .chunk(prefix, fin, true, |k, n, a| k.open(n, a, ciphertext))
    }
    /// Report the current stream state.
    pub fn status(&self) -> HpkeStreamStatus {
        self.0.status
    }
    /// True only after authenticating a terminal chunk. Reject EOF otherwise.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        self.status() == HpkeStreamStatus::Completed
    }
    /// Consume the receiver at EOF and fail closed if the stream was truncated.
    pub fn finish(self) -> Result<()> {
        if self.is_completed() {
            Ok(())
        } else {
            Err(CryptoError::HpkeOpenFailed)
        }
    }
}
/// Encapsulate a fresh secret for a stream.
pub fn setup_base_stream_sender(pk: &[u8]) -> Result<(Key, StreamSenderContext)> {
    let (enc, keys) = sender(pk, HPKE_STREAM_INFO_V1)?;
    Ok((enc, StreamSenderContext(Stream::new(keys))))
}
/// Start receiving an ordered stream.
pub fn setup_base_stream_recipient(
    pair: &RecipientKeypair,
    enc: &[u8],
) -> Result<StreamRecipientContext> {
    Ok(StreamRecipientContext(Stream::new(recipient(
        pair,
        enc,
        HPKE_STREAM_INFO_V1,
    )?)))
}

/// Incremental SHA-256 commitment to a complete encrypted response.
pub struct HpkeStreamDigest {
    hash: digest::Context,
    next: u64,
    finished: bool,
}
impl fmt::Debug for HpkeStreamDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeStreamDigest")
            .field("next", &self.next)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}
impl HpkeStreamDigest {
    /// Start the transcript with the response encapsulation.
    pub fn new(response_enc: &Key) -> Self {
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(HPKE_STREAM_DIGEST_DOMAIN);
        hash.update(response_enc);
        Self {
            hash,
            next: 0,
            finished: false,
        }
    }
    /// Commit to one contiguous chunk, including its tag.
    pub fn update(&mut self, seq: u64, fin: bool, ct: &[u8]) -> Result<()> {
        if self.finished || seq != self.next || !slot(seq, fin) {
            return Err(CryptoError::HpkeStreamDigest);
        }
        let len = u32::try_from(ct.len()).map_err(|_| CryptoError::HpkeStreamDigest)?;
        self.hash.update(&seq.to_be_bytes());
        self.hash.update(&[fin.into()]);
        self.hash.update(&len.to_be_bytes());
        self.hash.update(ct);
        self.next += 1;
        self.finished = fin;
        Ok(())
    }
    /// Reject truncated transcripts.
    pub fn finalize(self) -> Result<[u8; 32]> {
        if !self.finished {
            return Err(CryptoError::HpkeStreamDigest);
        }
        self.hash
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::HpkeStreamDigest)
    }
}

// CFRG HPKE `test-vectors.json` (`origrfc-5f503c5`) Base mode vector for suite
// (kem=0x0020 DHKEM(X25519, HKDF-SHA256), kdf=0x0001 HKDF-SHA256, aead=0x0002 AES-256-GCM).
fn known_answer() -> Result<()> {
    let sk = RecipientSecretKey(hex!(
        "179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11"
    ));
    let pair = RecipientKeypair::derive(RecipientSecretKey(hex!(
        "497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d"
    )))?;
    let enc = sk.public()?;
    let pk = pair.public.as_bytes();
    let info = b"Ode on a Grecian Urn";
    let aad = b"Count-0";
    let pt = b"Beauty is truth, truth beauty";
    let ct=hex!("e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a");
    let ss = shared(&sk, pk, &enc, pk)?;
    let keys = schedule(&ss, info)?;
    // Independently check RFC 9180 §5.2 nonce XOR at seq=1 and seq=256 against aws-lc-rs AES-256-GCM.
    let mut nonce_1 = *keys.nonce;
    nonce_1[11] ^= 1;
    let ct_seq1 = keys.seal(1, b"Count-1", pt)?;
    let mut check_seq1 = ct_seq1.clone();
    let opened_seq1 = keys
        .aead()?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce_1),
            aead::Aad::from(b"Count-1".as_slice()),
            &mut check_seq1,
        )
        .map_err(|_| CryptoError::VerificationFailed)?;
    let mut nonce_256 = *keys.nonce;
    nonce_256[10] ^= 1;
    let ct_seq256 = keys.seal(256, b"Count-256", pt)?;
    let mut check_seq256 = ct_seq256.clone();
    let opened_seq256 = keys
        .aead()?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce_256),
            aead::Aad::from(b"Count-256".as_slice()),
            &mut check_seq256,
        )
        .map_err(|_| CryptoError::VerificationFailed)?;
    if enc != hex!("6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256")
        || *pk != hex!("430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c")
        || *ss != hex!("3101c54c3a4f87439eaac080699ed9bbcc726ffe44e860c0424ccb7e3e2ead7b")
        || *keys.key != hex!("f50b0609186798729ed0564b36ef2ef8044f1f9d05636874d1f46c819c7a669f")
        || *keys.nonce != hex!("151d9929e2449747889bc923")
        || keys.seal(0, aad, pt)? != ct
        || open_once(&pair, &enc, info, aad, &ct)?.as_slice() != pt
        || opened_seq1 != pt
        || opened_seq256 != pt
    {
        return Err(CryptoError::VerificationFailed);
    }
    Ok(())
}
pub(crate) fn startup_check() -> Result<()> {
    known_answer()?;
    if !matches!(
        setup_base_sender(&[0; 32], HPKE_INFO_V1),
        Err(CryptoError::InvalidKey)
    ) {
        return Err(CryptoError::VerificationFailed);
    }
    let pair = RecipientKeypair::generate()?;
    let (enc, ct) = FipsHpke.seal_once(pair.public.as_bytes(), HPKE_INFO_V1, b"aad", b"live")?;
    if open_once(&pair, &enc, HPKE_INFO_V1, b"aad", &ct)?.as_slice() != b"live"
        || !matches!(
            open_once(&pair, &enc, HPKE_INFO_V1, b"bad", &ct),
            Err(CryptoError::HpkeOpenFailed)
        )
    {
        return Err(CryptoError::VerificationFailed);
    }
    // Two-chunk stream self-test + flipped-fin rejection.
    let (senc, mut tx) = setup_base_stream_sender(pair.public.as_bytes())?;
    let c0 = tx.seal_chunk(b"st", false, b"p0")?;
    let c1 = tx.seal_chunk(b"st", true, b"p1")?;
    let mut rx = setup_base_stream_recipient(&pair, &senc)?;
    if rx.open_chunk(b"st", false, &c0)?.as_slice() != b"p0"
        || rx.open_chunk(b"st", true, &c1)?.as_slice() != b"p1"
        || rx.finish().is_err()
    {
        return Err(CryptoError::VerificationFailed);
    }
    let mut bad_rx = setup_base_stream_recipient(&pair, &senc)?;
    if !matches!(
        bad_rx.open_chunk(b"st", true, &c0),
        Err(CryptoError::HpkeOpenFailed)
    ) {
        return Err(CryptoError::VerificationFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base_mode_vector_and_live_checks() -> Result<()> {
        startup_check()
    }
    #[test]
    fn reject_invalid_points() -> Result<()> {
        let pair = RecipientKeypair::from_secret_for_test([42; 32])?;
        assert_eq!(
            format!("{:?}", pair.secret),
            "RecipientSecretKey([REDACTED])"
        );
        for key in [&[1; 31][..], &[1; 33][..]] {
            assert!(matches!(
                setup_base_sender(key, b""),
                Err(CryptoError::InvalidKey)
            ));
            assert!(matches!(
                setup_base_recipient(&pair, key, b""),
                Err(CryptoError::InvalidKey)
            ));
        }
        for mut key in LOW_ORDER {
            for high in [0, 128] {
                key[31] |= high;
                assert!(matches!(
                    setup_base_sender(&key, b""),
                    Err(CryptoError::InvalidKey)
                ));
                assert!(matches!(
                    setup_base_recipient(&pair, &key, b""),
                    Err(CryptoError::InvalidKey)
                ));
                let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, key);
                assert!(agreement::agree(&pair.secret.private()?, peer, (), |_| Ok(())).is_err());
            }
        }
        Ok(())
    }
    #[test]
    fn final_slot_is_reserved() -> Result<()> {
        let pair = RecipientKeypair::generate()?;
        let (enc, mut tx) = setup_base_stream_sender(pair.public.as_bytes())?;
        let mut rx = setup_base_stream_recipient(&pair, &enc)?;
        tx.0.seq = MAX_HPKE_STREAM_CHUNKS - 1;
        rx.0.seq = tx.0.seq;
        assert_eq!(
            tx.seal_chunk(b"", false, b""),
            Err(CryptoError::HpkeStreamExhausted)
        );
        let ct = tx.seal_chunk(b"", true, b"")?;
        // Receiver wipes keys and fails permanently if a non-final chunk hits the reserved slot.
        let mut rx_bad = setup_base_stream_recipient(&pair, &enc)?;
        rx_bad.0.seq = MAX_HPKE_STREAM_CHUNKS - 1;
        assert!(matches!(
            rx_bad.open_chunk(b"", false, &ct),
            Err(CryptoError::HpkeStreamExhausted)
        ));
        assert_eq!(rx_bad.status(), HpkeStreamStatus::Failed);
        assert!(rx_bad.0.traffic.is_none());
        assert!(rx.open_chunk(b"", true, &ct)?.is_empty());
        assert!(rx.is_completed() && tx.is_completed());
        assert!(tx.0.traffic.is_none() && rx.0.traffic.is_none());
        rx.finish()?;
        Ok(())
    }
}
