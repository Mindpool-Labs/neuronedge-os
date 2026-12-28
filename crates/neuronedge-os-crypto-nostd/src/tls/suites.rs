use aes::{cipher::BlockEncrypt, Aes128, Aes256};
use aes_gcm::{aead::AeadInPlace, Aes128Gcm, Aes256Gcm, KeyInit};
use alloc::boxed::Box;
use hmac::{Hmac, Mac};
use rustls::{
    crypto::{cipher::*, hash, hmac as mac, tls13::HkdfUsingHmac},
    quic, CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error,
    ProtocolVersion, SupportedCipherSuite, Tls13CipherSuite,
};
use sha2::{Digest, Sha256, Sha384};
use zeroize::Zeroizing;

#[derive(Clone)]
struct Context<D>(D);
impl<D: Digest + Clone + Send + Sync + 'static> hash::Context for Context<D> {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(self.clone())
    }
    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }
    fn update(&mut self, data: &[u8]) {
        self.0.update(data)
    }
}
// Retain only an erasable key block. A fresh, operation-local MAC is
// consumed at finalization instead of keeping cloned digest state on the heap.
struct MacKey<const N: usize>(Zeroizing<[u8; N]>);
macro_rules! suite {
    ($name:ident,$alg:ident,$hash:ident,$id:ident,$bytes:literal,$block:literal,$aes:expr) => {
        struct $name;
        impl hash::Hash for $name {
            fn start(&self) -> Box<dyn hash::Context> {
                Box::new(Context($hash::new()))
            }
            fn hash(&self, data: &[u8]) -> hash::Output {
                hash::Output::new(&$hash::digest(data))
            }
            fn output_len(&self) -> usize {
                $bytes
            }
            fn algorithm(&self) -> hash::HashAlgorithm {
                hash::HashAlgorithm::$id
            }
        }
        impl mac::Key for MacKey<$block> {
            fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> mac::Tag {
                let mut m = <Hmac<$hash> as KeyInit>::new((&*self.0).into());
                m.update(first);
                for part in middle {
                    m.update(part)
                }
                m.update(last);
                let output = Zeroizing::new(<[u8; $bytes]>::from(m.finalize().into_bytes()));
                mac::Tag::new(output.as_ref())
            }
            fn tag_len(&self) -> usize {
                $bytes
            }
        }
        impl mac::Hmac for $name {
            fn with_key(&self, key: &[u8]) -> Box<dyn mac::Key> {
                // RFC 2104 key normalization for the infallible rustls interface.
                let mut block = Zeroizing::new([0u8; $block]);
                if key.len() > $block {
                    block[..$bytes].copy_from_slice(&$hash::digest(key))
                } else {
                    block[..key.len()].copy_from_slice(key)
                }
                Box::new(MacKey(block))
            }
            fn hash_output_len(&self) -> usize {
                $bytes
            }
        }
        pub(super) static $alg: SupportedCipherSuite =
            SupportedCipherSuite::Tls13(&Tls13CipherSuite {
                common: CipherSuiteCommon {
                    suite: CipherSuite::$alg,
                    hash_provider: &$name,
                    confidentiality_limit: 1 << 24,
                },
                hkdf_provider: &HkdfUsingHmac(&$name),
                aead_alg: &$aes,
                quic: Some(&$aes),
            });
    };
}
suite!(
    Hash384,
    TLS13_AES_256_GCM_SHA384,
    Sha384,
    SHA384,
    48,
    128,
    Aes(32)
);
suite!(
    Hash256,
    TLS13_AES_128_GCM_SHA256,
    Sha256,
    SHA256,
    32,
    64,
    Aes(16)
);

#[derive(Clone, Copy)]
struct Aes(usize);
struct Traffic {
    algorithm: Aes,
    key: AeadKey,
    iv: Iv,
}
impl Tls13AeadAlgorithm for Aes {
    fn key_len(&self) -> usize {
        self.0
    }
    fn encrypter(&self, k: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Traffic {
            algorithm: *self,
            key: k,
            iv,
        })
    }
    fn decrypter(&self, k: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Traffic {
            algorithm: *self,
            key: k,
            iv,
        })
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(if self.0 == 32 {
            ConnectionTrafficSecrets::Aes256Gcm { key, iv }
        } else {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        })
    }
}
impl Traffic {
    fn seal(&self, seq: u64, aad: &[u8], body: &mut [u8]) -> Result<aes_gcm::Tag, Error> {
        let n = Nonce::new(&self.iv, seq).0;
        let k = self.key.as_ref();
        if self.algorithm.0 == 32 {
            Aes256Gcm::new_from_slice(k)
                .map_err(|_| Error::EncryptError)?
                .encrypt_in_place_detached((&n).into(), aad, body)
        } else {
            Aes128Gcm::new_from_slice(k)
                .map_err(|_| Error::EncryptError)?
                .encrypt_in_place_detached((&n).into(), aad, body)
        }
        .map_err(|_| Error::EncryptError)
    }
    fn open<'a>(&self, seq: u64, aad: &[u8], buf: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let (body, tag) = buf.split_at_mut(buf.len().checked_sub(16).ok_or(Error::DecryptError)?);
        let n = Nonce::new(&self.iv, seq).0;
        let k = self.key.as_ref();
        if self.algorithm.0 == 32 {
            Aes256Gcm::new_from_slice(k)
                .map_err(|_| Error::DecryptError)?
                .decrypt_in_place_detached((&n).into(), aad, body, (&*tag).into())
        } else {
            Aes128Gcm::new_from_slice(k)
                .map_err(|_| Error::DecryptError)?
                .decrypt_in_place_detached((&n).into(), aad, body, (&*tag).into())
        }
        .map_err(|_| Error::DecryptError)?;
        Ok(body)
    }
}
impl MessageEncrypter for Traffic {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        if msg.payload.len() > 16384 {
            return Err(Error::EncryptError);
        }
        let len = self.encrypted_payload_len(msg.payload.len());
        let mut buf = PrefixedPayload::with_capacity(len);
        buf.extend_from_chunks(&msg.payload);
        buf.extend_from_slice(&msg.typ.to_array());
        let tag = self.seal(seq, &make_tls13_aad(len), buf.as_mut())?;
        buf.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            buf,
        ))
    }
    fn encrypted_payload_len(&self, len: usize) -> usize {
        len.saturating_add(17)
    }
}
impl MessageDecrypter for Traffic {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let len = msg.payload.len();
        if !(17..=16640).contains(&len) {
            return Err(Error::DecryptError);
        }
        self.open(seq, &make_tls13_aad(len), &mut msg.payload)?;
        msg.payload.truncate(len - 16);
        msg.into_tls13_unpadded_message()
    }
}
impl quic::Algorithm for Aes {
    fn packet_key(&self, k: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(Traffic {
            algorithm: *self,
            key: k,
            iv,
        })
    }
    fn header_protection_key(&self, k: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(Header {
            algorithm: *self,
            key: k,
        })
    }
    fn aead_key_len(&self) -> usize {
        self.0
    }
}
impl quic::PacketKey for Traffic {
    fn encrypt_in_place(&self, pn: u64, header: &[u8], buf: &mut [u8]) -> Result<quic::Tag, Error> {
        Ok(quic::Tag::from(self.seal(pn, header, buf)?.as_ref()))
    }
    fn decrypt_in_place<'a>(
        &self,
        pn: u64,
        header: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.open(pn, header, buf)
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }
    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}
struct Header {
    algorithm: Aes,
    key: AeadKey,
}
impl Header {
    // RFC 9001 section 5.4. The low two unmasked bits give the packet number length.
    fn apply(
        &self,
        sample: &[u8],
        first: &mut u8,
        pn: &mut [u8],
        decrypt: bool,
    ) -> Result<(), Error> {
        let mut mask: [u8; 16] = sample.try_into().map_err(|_| Error::DecryptError)?;
        let key = self.key.as_ref();
        if self.algorithm.0 == 32 {
            Aes256::new_from_slice(key)
                .map_err(|_| Error::DecryptError)?
                .encrypt_block((&mut mask).into());
        } else {
            Aes128::new_from_slice(key)
                .map_err(|_| Error::DecryptError)?
                .encrypt_block((&mut mask).into());
        }
        let bits = mask[0] & if *first & 128 != 0 { 15 } else { 31 };
        let plain = if decrypt { *first ^ bits } else { *first };
        let len = usize::from(plain & 3) + 1;
        if pn.len() > 4 || pn.len() < len {
            return Err(Error::DecryptError);
        }
        *first ^= bits;
        for (b, m) in pn[..len].iter_mut().zip(&mask[1..]) {
            *b ^= m
        }
        Ok(())
    }
}
impl quic::HeaderProtectionKey for Header {
    fn encrypt_in_place(&self, s: &[u8], f: &mut u8, p: &mut [u8]) -> Result<(), Error> {
        self.apply(s, f, p, false)
    }
    fn decrypt_in_place(&self, s: &[u8], f: &mut u8, p: &mut [u8]) -> Result<(), Error> {
        self.apply(s, f, p, true)
    }
    fn sample_len(&self) -> usize {
        16
    }
}
