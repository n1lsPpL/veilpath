//! Tor transcript composition over RustCrypto primitives. Guide 26–28.
use crate::{
    cell::PAYLOAD_LEN,
    error::{Error, Result},
};
use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type AesCtr = ctr::Ctr128BE<Aes128>;
const NTOR: &[u8] = b"ntor-curve25519-sha256-1";

pub struct Ntor {
    secret: crate::memory::Locked<StaticSecret>,
    identity: [u8; 20],
    onion: [u8; 32],
    public: [u8; 32],
}
impl Ntor {
    pub fn start(identity: [u8; 20], onion: [u8; 32]) -> (Self, Vec<u8>) {
        Self::with_secret(
            identity,
            onion,
            StaticSecret::random_from_rng(rand::rngs::OsRng),
        )
    }
    fn with_secret(identity: [u8; 20], onion: [u8; 32], secret: StaticSecret) -> (Self, Vec<u8>) {
        let public = PublicKey::from(&secret).to_bytes();
        let hello = [identity.as_slice(), onion.as_slice(), public.as_slice()].concat();
        (
            Self {
                secret: crate::memory::Locked::new(secret),
                identity,
                onion,
                public,
            },
            hello,
        )
    }
    /// Consumes the pending handshake; candidate keys cannot survive a failed AUTH.
    pub fn finish(self, reply: &[u8]) -> Result<Zeroizing<[u8; 72]>> {
        if reply.len() != 64 {
            return Err(Error::Invalid("ntor reply length"));
        }
        let y: [u8; 32] = reply[..32]
            .try_into()
            .map_err(|_| Error::Invalid("ntor Y"))?;
        let xy = self.secret.diffie_hellman(&PublicKey::from(y));
        let xb = self.secret.diffie_hellman(&PublicKey::from(self.onion));
        if !xy.was_contributory() || !xb.was_contributory() {
            return Err(Error::Authentication("ntor zero DH"));
        }
        let input = Zeroizing::new(
            [
                xy.as_bytes().as_slice(),
                xb.as_bytes(),
                &self.identity,
                &self.onion,
                &self.public,
                &y,
                NTOR,
            ]
            .concat(),
        );
        let verify = Zeroizing::new(hmac(b"ntor-curve25519-sha256-1:verify", &input)?);
        let auth = Zeroizing::new(
            [
                verify.as_slice(),
                &self.identity,
                &self.onion,
                &y,
                &self.public,
                NTOR,
                b"Server",
            ]
            .concat(),
        );
        let expected = hmac(b"ntor-curve25519-sha256-1:mac", &auth)?;
        if !bool::from(expected.ct_eq(&reply[32..])) {
            return Err(Error::Authentication("ntor AUTH"));
        }
        let hk = hkdf::Hkdf::<Sha256>::new(Some(b"ntor-curve25519-sha256-1:key_extract"), &input);
        let mut keys = Zeroizing::new([0; 72]);
        hk.expand(b"ntor-curve25519-sha256-1:key_expand", keys.as_mut())
            .map_err(|_| Error::Invalid("ntor KDF length"))?;
        Ok(keys)
    }
}
fn hmac(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::Invalid("HMAC key"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

/// Not Clone: advancing a cipher is irreversible for a live circuit.
pub struct HopCrypto {
    forward: AesCtr,
    backward: AesCtr,
    forward_digest: Sha1,
    backward_digest: Sha1,
}
impl HopCrypto {
    pub fn new(keys: &[u8; 72]) -> Self {
        let mut forward_digest = Sha1::new();
        forward_digest.update(&keys[..20]);
        let mut backward_digest = Sha1::new();
        backward_digest.update(&keys[20..40]);
        Self {
            forward: AesCtr::new((&keys[40..56]).into(), (&[0; 16]).into()),
            backward: AesCtr::new((&keys[56..72]).into(), (&[0; 16]).into()),
            forward_digest,
            backward_digest,
        }
    }
    pub fn originate(&mut self, payload: &mut [u8; PAYLOAD_LEN]) -> [u8; 20] {
        payload[1..3].fill(0);
        payload[5..9].fill(0);
        self.forward_digest.update(&payload[..]);
        let tag: [u8; 20] = self.forward_digest.clone().finalize().into();
        payload[5..9].copy_from_slice(&tag[..4]);
        tag
    }
    pub fn encrypt(&mut self, payload: &mut [u8; PAYLOAD_LEN]) {
        self.forward.apply_keystream(payload);
    }
    pub fn decrypt(&mut self, payload: &mut [u8; PAYLOAD_LEN]) -> Option<[u8; 20]> {
        self.backward.apply_keystream(payload);
        if payload[1..3] != [0, 0] {
            return None;
        }
        let wire: [u8; 4] = [payload[5], payload[6], payload[7], payload[8]];
        payload[5..9].fill(0);
        let mut candidate = self.backward_digest.clone();
        candidate.update(&payload[..]);
        let tag: [u8; 20] = candidate.clone().finalize().into();
        payload[5..9].copy_from_slice(&wire);
        if bool::from(tag[..4].ct_eq(&wire)) {
            self.backward_digest = candidate;
            Some(tag)
        } else {
            None
        }
    }
}

/// Historical Tor signatures contain a raw digest, without ASN.1 DigestInfo.
pub fn verify_raw_rsa(key: &rsa::RsaPublicKey, digest: &[u8], signature: &[u8]) -> Result<()> {
    key.verify(rsa::Pkcs1v15Sign::new_unprefixed(), digest, signature)
        .map_err(|_| Error::Authentication("Tor RSA signature"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tor_reference_ntor_and_independent_multihop_vectors() {
        let f: serde_json::Value =
            serde_json::from_str(include_str!("../tests/reference/ntor_tor1_vectors.json"))
                .unwrap();
        let bytes = |name: &str| hex::decode(f[name].as_str().unwrap()).unwrap();
        let make = || {
            Ntor::with_secret(
                bytes("identity").try_into().unwrap(),
                bytes("onion").try_into().unwrap(),
                StaticSecret::from(<[u8; 32]>::try_from(bytes("secret")).unwrap()),
            )
        };
        let (state, hello) = make();
        assert_eq!(hello, bytes("hello"));
        assert_eq!(
            state.finish(&bytes("reply")).unwrap().as_slice(),
            bytes("keys")
        );
        let mut wrong = bytes("reply");
        wrong[32] ^= 1;
        assert!(make().0.finish(&wrong).is_err());
        for direction in ["forward", "backward"] {
            let mut hops: Vec<_> = f["hop_keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| {
                    HopCrypto::new(
                        &hex::decode(v.as_str().unwrap())
                            .unwrap()
                            .try_into()
                            .unwrap(),
                    )
                })
                .collect();
            for case in f[direction].as_array().unwrap() {
                let target = case["target"].as_u64().unwrap() as usize;
                let plain: [u8; 509] = hex::decode(case["plain"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let cipher: [u8; 509] = hex::decode(case["cipher"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let tag = hex::decode(case["tag"].as_str().unwrap()).unwrap();
                if direction == "forward" {
                    let mut payload = plain;
                    assert_eq!(hops[target].originate(&mut payload).as_slice(), tag);
                    for hop in hops[..=target].iter_mut().rev() {
                        hop.encrypt(&mut payload);
                    }
                    assert_eq!(payload, cipher);
                } else {
                    let mut payload = cipher;
                    for (index, hop) in hops.iter_mut().enumerate().take(target + 1) {
                        let found = hop.decrypt(&mut payload);
                        if index == target {
                            assert_eq!(found.unwrap().as_slice(), tag);
                        } else {
                            assert!(found.is_none());
                        }
                    }
                    payload[5..9].fill(0);
                    assert_eq!(payload, plain);
                }
            }
        }
    }
    #[test]
    fn rejects_zero_dh_and_wrong_length() {
        let (h, _) = Ntor::start([1; 20], [0; 32]);
        assert!(h.finish(&[0; 64]).is_err());
        let (h, _) = Ntor::start([1; 20], [9; 32]);
        assert!(h.finish(&[0; 63]).is_err());
    }
    #[test]
    fn ctr_nist_vector_and_chunk_continuity() {
        // NIST SP800-38A F.5.1, independent of our relay encoder.
        let k = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv = hex::decode("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").unwrap();
        let mut data =
            hex::decode("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
                .unwrap();
        let mut c = AesCtr::new(k.as_slice().into(), iv.as_slice().into());
        for byte in &mut data {
            c.apply_keystream(std::slice::from_mut(byte));
        }
        assert_eq!(
            hex::encode(data),
            "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
        );
    }
}
