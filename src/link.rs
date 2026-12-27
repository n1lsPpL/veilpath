//! Client-initiated Tor link. TLS is authenticated by Tor CERTS before exposure.
use crate::{
    cell::{self, Cell, CellCodec},
    crypto::verify_raw_rsa,
    error::{Error, Result},
    relay::Relay,
    types::{Fingerprint, Reader},
};
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use rsa::{RsaPublicKey, pkcs1::DecodeRsaPublicKey, traits::PublicKeyParts};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::codec::Framed;
use x509_parser::prelude::*;

pub type Link = Framed<TlsStream<TcpStream>, CellCodec>;

/// This private verifier defers identity binding to CERTS. It still verifies TLS
/// handshake signatures. No public connector returns a stream using it unauthenticated.
#[derive(Debug)]
struct TorTlsVerifier;
impl ServerCertVerifier for TorTlsVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if cert.len() > 16384 || parse_x509_certificate(cert.as_ref()).is_err() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub async fn connect(relay: &Relay) -> Result<Link> {
    connect_traced(relay, |_| {}).await
}
pub(crate) async fn connect_traced(relay: &Relay, stage: impl Fn(&'static str)) -> Result<Link> {
    tokio::time::timeout(Duration::from_secs(45), connect_inner(relay, stage)).await?
}
async fn connect_inner(relay: &Relay, stage: impl Fn(&'static str)) -> Result<Link> {
    let descriptor = relay
        .descriptor
        .as_ref()
        .ok_or(Error::Route("guard descriptor missing"))?;
    stage("tcp");
    let tcp =
        tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(relay.address)).await??;
    stage("tls");
    tcp.set_nodelay(true)?;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| Error::Invalid("TLS versions"))?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(TorTlsVerifier))
    .with_no_client_auth();
    config.enable_sni = false;
    config.resumption = rustls::client::Resumption::disabled();
    let name = ServerName::IpAddress(relay.address.ip().into());
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await?;
    stage("link_auth");
    let peer = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or(Error::Authentication("TLS certificate missing"))?
        .as_ref()
        .to_vec();
    let mut link = Framed::new(tls, CellCodec::default());
    link.send(Cell {
        circuit: 0,
        command: cell::VERSIONS,
        payload: vec![0, 4, 0, 5],
    })
    .await?;
    let mut version = false;
    let mut authenticated = false;
    let mut challenge = false;
    for _ in 0..64 {
        let cell = link.next().await.ok_or(Error::Closed)??;
        if cell.circuit != 0 {
            return Err(Error::Protocol("nonzero circuit during link handshake"));
        }
        match cell.command {
            0 | 128 => {}
            cell::VERSIONS if !version => {
                if cell.payload.is_empty() || cell.payload.len() % 2 != 0 {
                    return Err(Error::Invalid("VERSIONS payload"));
                }
                let v = cell
                    .payload
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .filter(|v| [4, 5].contains(v))
                    .max()
                    .ok_or_else(|| Error::Unsupported("no common Link version".into()))?;
                link.codec_mut().negotiate(v)?;
                version = true;
            }
            cell::CERTS if version && !authenticated => {
                verify_certs(
                    &cell.payload,
                    &peer,
                    relay.fingerprint,
                    &descriptor.ed25519,
                    chrono::Utc::now().timestamp(),
                )?;
                authenticated = true;
                let mut body = vec![0; 4];
                match relay.address.ip() {
                    IpAddr::V4(ip) => {
                        body.extend_from_slice(&[4, 4]);
                        body.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        body.extend_from_slice(&[6, 16]);
                        body.extend_from_slice(&ip.octets());
                    }
                }
                body.push(0); // No client clock or local interface addresses.
                link.send(Cell::fixed(0, cell::NETINFO, &body)?).await?;
            }
            cell::AUTH_CHALLENGE if authenticated && !challenge => {
                let mut r = Reader::new(&cell.payload);
                r.take(32)?;
                let n = r.u16()? as usize;
                r.take(n * 2)?;
                r.end()?;
                challenge = true;
            }
            cell::NETINFO if authenticated => {
                validate_netinfo(&cell.payload)?;
                return Ok(link);
            }
            _ => return Err(Error::Protocol("unexpected link handshake cell")),
        }
    }
    Err(Error::Limit("link handshake cells"))
}

fn validate_netinfo(body: &[u8]) -> Result<()> {
    fn address(r: &mut Reader<'_>) -> Result<()> {
        let kind = r.u8()?;
        let n = r.u8()? as usize;
        if (kind == 4 && n != 4) || (kind == 6 && n != 16) {
            return Err(Error::Invalid("NETINFO address"));
        }
        r.take(n)?;
        Ok(())
    }
    let mut r = Reader::new(body);
    r.u32()?;
    address(&mut r)?;
    let n = r.u8()?;
    for _ in 0..n {
        address(&mut r)?;
    }
    Ok(())
}
struct EdCert<'a> {
    body: &'a [u8],
    signature: Signature,
    key: [u8; 32],
    signer: Option<[u8; 32]>,
}
impl<'a> EdCert<'a> {
    fn parse(raw: &'a [u8], kind: u8, key_type: u8, now: i64) -> Result<Self> {
        if raw.len() < 104 {
            return Err(Error::Invalid("Ed25519 certificate length"));
        }
        let mut r = Reader::new(raw);
        if r.u8()? != 1 || r.u8()? != kind {
            return Err(Error::Invalid("Ed25519 certificate type"));
        }
        if i64::from(r.u32()?) * 3600 < now {
            return Err(Error::Authentication("expired Ed25519 certificate"));
        }
        if r.u8()? != key_type {
            return Err(Error::Invalid("certified key type"));
        }
        let key = r.array()?;
        let n = r.u8()?;
        let mut signer = None;
        for _ in 0..n {
            let len = r.u16()? as usize;
            let kind = r.u8()?;
            let flags = r.u8()?;
            let data = r.take(len)?;
            if kind == 4 {
                if signer.is_some() {
                    return Err(Error::Invalid("duplicate certificate signer"));
                }
                signer = Some(
                    data.try_into()
                        .map_err(|_| Error::Invalid("certificate signer length"))?,
                );
            } else if flags & 1 != 0 {
                return Err(Error::Authentication(
                    "unknown critical certificate extension",
                ));
            }
        }
        let signature = Signature::from_bytes(&r.array()?);
        r.end()?;
        Ok(Self {
            body: &raw[..raw.len() - 64],
            signature,
            key,
            signer,
        })
    }
    fn verify(&self, signer: &[u8; 32]) -> Result<()> {
        if self.signer.is_some_and(|s| s != *signer) {
            return Err(Error::Authentication("certificate signing key mismatch"));
        }
        VerifyingKey::from_bytes(signer)
            .map_err(|_| Error::Invalid("Ed25519 key"))?
            .verify_strict(self.body, &self.signature)
            .map_err(|_| Error::Authentication("Ed25519 certificate signature"))
    }
}
pub fn verify_certs(
    raw: &[u8],
    tls_der: &[u8],
    expected: Fingerprint,
    ed_expected: &[u8; 32],
    now: i64,
) -> Result<()> {
    let mut r = Reader::new(raw);
    let count = r.u8()?;
    let mut certs = BTreeMap::new();
    for _ in 0..count {
        let kind = r.u8()?;
        let len = r.u16()? as usize;
        let body = r.take(len)?;
        if (1..=7).contains(&kind) && certs.insert(kind, body).is_some() {
            return Err(Error::Invalid("duplicate CERTS type"));
        }
    }
    r.end()?;
    let get = |kind| {
        certs
            .get(&kind)
            .copied()
            .ok_or(Error::Authentication("required Tor certificate missing"))
    };
    let id_der = get(2)?;
    let (tail, id) =
        parse_x509_certificate(id_der).map_err(|_| Error::Invalid("RSA identity certificate"))?;
    if !tail.is_empty() {
        return Err(Error::Invalid("X509 trailing data"));
    }
    let key_der = id.public_key().subject_public_key.data.as_ref();
    if Fingerprint(Sha1::digest(key_der).into()) != expected {
        return Err(Error::Authentication("guard RSA identity"));
    }
    let rsa =
        RsaPublicKey::from_pkcs1_der(key_der).map_err(|_| Error::Invalid("RSA identity key"))?;
    if rsa.n().bits() != 1024 {
        return Err(Error::Authentication("RSA identity must be 1024 bits"));
    }
    if id.validity().not_before.timestamp() > now || id.validity().not_after.timestamp() < now {
        return Err(Error::Authentication("RSA certificate validity"));
    }
    let signature = id.signature_value.data.as_ref();
    let tbs = id.tbs_certificate.as_ref();
    let valid = match id.signature_algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.5" => rsa.verify(
            rsa::Pkcs1v15Sign::new::<Sha1>(),
            &Sha1::digest(tbs),
            signature,
        ),
        "1.2.840.113549.1.1.11" => rsa.verify(
            rsa::Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(tbs),
            signature,
        ),
        "1.2.840.113549.1.1.12" => rsa.verify(
            rsa::Pkcs1v15Sign::new::<Sha384>(),
            &Sha384::digest(tbs),
            signature,
        ),
        "1.2.840.113549.1.1.13" => rsa.verify(
            rsa::Pkcs1v15Sign::new::<Sha512>(),
            &Sha512::digest(tbs),
            signature,
        ),
        _ => return Err(Error::Unsupported("X509 signature algorithm".into())),
    };
    valid.map_err(|_| Error::Authentication("RSA certificate self-signature"))?;
    // Modern identity is mandatory in this profile; never downgrade after failure.
    let signing = EdCert::parse(get(4)?, 4, 1, now)?;
    if signing.signer != Some(*ed_expected) {
        return Err(Error::Authentication("guard Ed25519 identity"));
    }
    signing.verify(ed_expected)?;
    let link = EdCert::parse(get(5)?, 5, 3, now)?;
    link.verify(&signing.key)?;
    if link.key != <[u8; 32]>::from(Sha256::digest(tls_der)) {
        return Err(Error::Authentication("TLS DER binding"));
    }
    let cross = get(7)?;
    let mut r = Reader::new(cross);
    if r.array::<32>()? != *ed_expected {
        return Err(Error::Authentication("crosscert Ed25519 identity"));
    }
    if i64::from(r.u32()?) * 3600 < now {
        return Err(Error::Authentication("crosscert expiry"));
    }
    let len = r.u8()? as usize;
    let signature = r.take(len)?;
    r.end()?;
    let mut hash = Sha256::new();
    hash.update(b"Tor TLS RSA/Ed25519 cross-certificate");
    hash.update(&cross[..36]);
    verify_raw_rsa(&rsa, &hash.finalize(), signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_certs_chain_binds_both_identities_and_tls() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/reference/trust_vectors.json")).unwrap();
        let now = fixture["now"].as_i64().unwrap();
        let f = &fixture["link"];
        let bytes = |name: &str| hex::decode(f[name].as_str().unwrap()).unwrap();
        let rsa = f["identity"].as_str().unwrap().parse().unwrap();
        let ed: [u8; 32] = bytes("ed25519").try_into().unwrap();
        let certs = bytes("certs");
        let tls = bytes("tls_der");
        verify_certs(&certs, &tls, rsa, &ed, now).unwrap();
        for name in ["duplicate", "missing", "unknown_critical"] {
            assert!(verify_certs(&bytes(name), &tls, rsa, &ed, now).is_err());
        }
        assert!(verify_certs(&certs, &tls, Fingerprint([0; 20]), &ed, now).is_err());
        assert!(verify_certs(&certs, &tls, rsa, &[0; 32], now).is_err());
        assert!(verify_certs(&certs, b"different TLS DER", rsa, &ed, now).is_err());
        assert!(verify_certs(&certs, &tls, rsa, &ed, now + 172800).is_err());
        let mut damaged = certs;
        *damaged.last_mut().unwrap() ^= 1;
        assert!(verify_certs(&damaged, &tls, rsa, &ed, now).is_err());
    }
    #[test]
    fn certificates_and_addresses_are_bounded() {
        assert!(
            verify_certs(
                &[2, 2, 0, 1, 0, 2, 0, 1, 0],
                &[],
                Fingerprint([0; 20]),
                &[0; 32],
                0
            )
            .is_err()
        );
        assert!(validate_netinfo(&[0, 0, 0, 0, 4, 16, 0]).is_err());
    }
}
