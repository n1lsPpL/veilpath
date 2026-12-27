//! RAM-only trust bootstrap. Original bytes are retained for every signed/hash-bound object.
//! Primary specification: guide 10–12. Verification: dirparse/authcert_parse.c,
//! ns_parse.c, microdesc_parse.c and nodelist/networkstatus.c.
use crate::{
    crypto::verify_raw_rsa,
    error::{Error, Result},
    relay::{ExitPolicy, Microdescriptor, Protocols, Relay},
    types::Fingerprint,
};
use arc_swap::ArcSwapOption;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use chrono::{NaiveDateTime, Utc};
use futures_util::{StreamExt, stream};
use rand::{Rng, seq::SliceRandom};
use rsa::{RsaPublicKey, pkcs1::DecodeRsaPublicKey, traits::PublicKeyParts};
use serde::Serialize;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub const MAX_DOCUMENT: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Authority {
    pub name: &'static str,
    pub identity: &'static str,
    pub address: &'static str,
}
/// V3 authority identities, not relay fingerprints. Source: auth_dirs.inc.
pub const AUTHORITIES: [Authority; 9] = [
    Authority {
        name: "moria1",
        identity: "F533C81CEF0BC0267857C99B2F471ADF249FA232",
        address: "128.31.0.39:9231",
    },
    Authority {
        name: "tor26",
        identity: "2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C",
        address: "217.196.147.77:80",
    },
    Authority {
        name: "dizum",
        identity: "E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58",
        address: "45.66.35.11:80",
    },
    Authority {
        name: "gabelmoo",
        identity: "ED03BB616EB2F60BEC80151114BB25CEF515B226",
        address: "131.188.40.189:80",
    },
    Authority {
        name: "dannenberg",
        identity: "0232AF901C31A04EE9848595AF9BB7620D4C5B2E",
        address: "193.23.244.244:80",
    },
    Authority {
        name: "maatuska",
        identity: "49015F787433103580E3B66A1707A00E60F2D15B",
        address: "171.25.193.9:443",
    },
    Authority {
        name: "longclaw",
        identity: "23D15D965BC35114467363C165C4F724B64B4F66",
        address: "199.58.81.140:80",
    },
    Authority {
        name: "bastet",
        identity: "27102BC123E7AF1D4741AE047E160C91ADC76B21",
        address: "204.13.164.118:80",
    },
    Authority {
        name: "faravahar",
        identity: "70849B868D606BAECFB6128C5E3D782029AA394F",
        address: "216.218.219.41:80",
    },
];

#[derive(Clone)]
pub struct DirectorySnapshot {
    pub valid_after: i64,
    pub fresh_until: i64,
    pub valid_until: i64,
    pub signatures: usize,
    pub relays: BTreeMap<Fingerprint, Arc<Relay>>,
    pub parameters: BTreeMap<String, i32>,
    pub weights: BTreeMap<String, u64>,
    pub required: Protocols,
    raw: Arc<String>,
}
impl DirectorySnapshot {
    pub fn usable(&self) -> bool {
        let now = Utc::now().timestamp();
        self.valid_after <= now && now < self.valid_until
    }
    pub fn consensus(&self) -> &str {
        &self.raw
    }
    pub fn descriptor_count(&self) -> usize {
        self.relays
            .values()
            .filter(|r| r.descriptor.is_some())
            .count()
    }
    pub fn next_refresh(&self) -> i64 {
        let interval = self.fresh_until - self.valid_after;
        let start = self.fresh_until + 3 * interval / 4;
        let span = (7 * (self.valid_until - start) / 8).max(1);
        start + rand::rngs::OsRng.gen_range(0..span)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Bootstrap {
    pub stage: &'static str,
    pub progress: u8,
    pub relays: usize,
    pub descriptors: usize,
    pub error: Option<String>,
    pub valid_until: Option<i64>,
}
impl Default for Bootstrap {
    fn default() -> Self {
        Self {
            stage: "starting",
            progress: 0,
            relays: 0,
            descriptors: 0,
            error: None,
            valid_until: None,
        }
    }
}
fn attach_descriptors(
    snapshot: &mut DirectorySnapshot,
    descriptors: &HashMap<[u8; 32], Arc<Microdescriptor>>,
) {
    for relay in snapshot.relays.values_mut() {
        if relay.descriptor.is_none()
            && let Some(d) = descriptors.get(&relay.microdescriptor_digest)
        {
            Arc::make_mut(relay).descriptor = Some(d.clone());
        }
    }
}

fn routable(snapshot: &DirectorySnapshot) -> bool {
    use crate::relay::{RelayChoice, Target, path, select_guard};
    // A successful witness enforces role weights, both conflict checks and policy.
    // Try a few paths to handle incompatible randomly selected guard/exit pairs.
    let Ok(target) = Target::new("example.com", 443) else {
        return false;
    };
    (0..8).any(|_| {
        select_guard(snapshot, &RelayChoice::Automatic)
            .and_then(|guard| path(snapshot, guard, &RelayChoice::Automatic, &target))
            .is_ok()
    })
}

#[derive(Default, Serialize, Clone)]
pub struct DirectoryTimings {
    #[serde(skip)]
    started: Option<std::time::Instant>,
    pub download_us: u64,
    pub decode_us: u64,
    pub certificate_us: u64,
    pub consensus_verify_us: u64,
    pub consensus_parse_us: u64,
    pub descriptor_parse_us: u64,
    pub first_publish_ms: Option<u64>,
    pub complete_ms: Option<u64>,
}
#[derive(Default)]
pub struct Timing(std::sync::Mutex<DirectoryTimings>);
impl Timing {
    pub fn view(&self) -> DirectoryTimings {
        crate::circuit::lock(&self.0).clone()
    }
    fn mark_publication(&self) {
        let mut times = crate::circuit::lock(&self.0);
        if times.first_publish_ms.is_none() {
            times.first_publish_ms = times.started.map(|t| t.elapsed().as_millis() as u64);
        }
    }
    fn finish(&self) {
        let mut times = crate::circuit::lock(&self.0);
        times.complete_ms = times.started.map(|t| t.elapsed().as_millis() as u64);
    }
}

pub struct DirectoryManager {
    pub timing: Timing,
    pub snapshot: ArcSwapOption<DirectorySnapshot>,
    pub status: watch::Sender<Bootstrap>,
    client: reqwest::Client,
    pub downloads: AtomicU64,
    pub download_bytes: AtomicU64,
}
impl DirectoryManager {
    pub fn new() -> Result<Arc<Self>> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()?;
        let (status, _) = watch::channel(Bootstrap::default());
        Ok(Arc::new(Self {
            timing: Timing::default(),
            snapshot: ArcSwapOption::empty(),
            status,
            client,
            downloads: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
        }))
    }
    pub fn current(&self) -> Result<Arc<DirectorySnapshot>> {
        self.snapshot
            .load_full()
            .filter(|s| s.usable())
            .ok_or_else(|| Error::Directory("no currently valid snapshot".into()))
    }
    fn progress(&self, stage: &'static str, progress: u8, relays: usize, descriptors: usize) {
        self.status.send_replace(Bootstrap {
            stage,
            progress,
            relays,
            descriptors,
            error: None,
            valid_until: None,
        });
    }
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let mut delay = 5;
        loop {
            let result = tokio::select! {_ = cancel.cancelled()=>break,r=self.bootstrap()=>r};
            let wait = match result {
                Ok(snapshot) => {
                    let next = snapshot.next_refresh();
                    if self
                        .snapshot
                        .load()
                        .as_ref()
                        .is_none_or(|old| snapshot.valid_after >= old.valid_after)
                    {
                        let ready = Bootstrap {
                            stage: "directory_ready",
                            progress: 100,
                            relays: snapshot.relays.len(),
                            descriptors: snapshot.descriptor_count(),
                            error: None,
                            valid_until: Some(snapshot.valid_until),
                        };
                        self.snapshot.store(Some(Arc::new(snapshot)));
                        self.timing.mark_publication();
                        self.timing.finish();
                        self.status.send_replace(ready);
                    }
                    delay = 5;
                    Duration::from_secs((next - Utc::now().timestamp()).max(60) as u64)
                }
                Err(error) => {
                    tracing::warn!(%error,"directory bootstrap or refresh failed");
                    self.status.send_modify(|s| {
                        s.stage = "retry_wait";
                        s.error = Some(error.to_string());
                    });
                    delay = crate::relay::jitter(delay);
                    Duration::from_secs(delay)
                }
            };
            tokio::select! {_=cancel.cancelled()=>break,_=tokio::time::sleep(wait)=>{}}
        }
        self.snapshot.store(None);
    }
    pub async fn bootstrap(&self) -> Result<DirectorySnapshot> {
        *crate::circuit::lock(&self.timing.0) = DirectoryTimings {
            started: Some(std::time::Instant::now()),
            ..Default::default()
        };
        self.progress("fetching_consensus", 10, 0, 0);
        let mut sources = AUTHORITIES.to_vec();
        sources.shuffle(&mut rand::rngs::OsRng);
        let mut last = Error::Directory("no reachable directory authority".into());
        for source in sources {
            let result = self.bootstrap_from(source.address).await;
            match result {
                Ok(s) => return Ok(s),
                Err(e) => {
                    tracing::debug!(authority=source.name,error=%e,"directory source failed");
                    last = e;
                }
            }
        }
        Err(last)
    }
    async fn bootstrap_from(&self, source: &str) -> Result<DirectorySnapshot> {
        let raw = self
            .download(source, "/tor/status-vote/current/consensus-microdesc.z")
            .await?;
        self.progress("fetching_authority_certificates", 25, 0, 0);
        let certs = self.download(source, "/tor/keys/all.z").await?;
        self.progress("validating_consensus", 35, 0, 0);
        let (mut snapshot, certificate_us, verify_us, parse_us) =
            tokio::task::spawn_blocking(move || {
                let trust: Result<BTreeSet<Fingerprint>> =
                    AUTHORITIES.iter().map(|a| a.identity.parse()).collect();
                let trust = trust?;
                let start = std::time::Instant::now();
                let certs = parse_certificates(&certs, &trust, Utc::now().timestamp())?;
                let certificate_us = start.elapsed().as_micros() as u64;
                let start = std::time::Instant::now();
                let mut verified = start;
                let snapshot =
                    validate_consensus_traced(raw, &certs, &trust, Utc::now().timestamp(), || {
                        verified = std::time::Instant::now()
                    })?;
                Ok::<_, Error>((
                    snapshot,
                    certificate_us,
                    (verified - start).as_micros() as u64,
                    verified.elapsed().as_micros() as u64,
                ))
            })
            .await
            .map_err(|_| Error::Closed)??;
        {
            let mut times = crate::circuit::lock(&self.timing.0);
            times.certificate_us += certificate_us;
            times.consensus_verify_us += verify_us;
            times.consensus_parse_us += parse_us;
        }
        let digests: Vec<_> = snapshot
            .relays
            .values()
            .map(|r| r.microdescriptor_digest)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let requests: Vec<_> = digests
            .chunks(64)
            .map(|chunk| {
                format!(
                    "/tor/micro/d/{}.z",
                    chunk
                        .iter()
                        .map(|d| STANDARD_NO_PAD.encode(d))
                        .collect::<Vec<_>>()
                        .join("-")
                )
            })
            .collect();
        self.progress("fetching_microdescriptors", 50, snapshot.relays.len(), 0);
        let expected: BTreeSet<_> = digests.into_iter().collect();
        let mut descriptors = HashMap::new();
        let mut early_check = None;
        let mut published = self.current().is_ok();
        let mut downloads = stream::iter(requests)
            .map(|path| async move { self.download(source, &path).await })
            .buffer_unordered(4);
        // A slow directory must not keep the entire client unusable for one
        // timeout per batch. Publish only verified descriptors collected within
        // this budget; missing descriptors remain explicit and unselectable.
        let deadline = tokio::time::sleep(Duration::from_secs(90));
        tokio::pin!(deadline);
        loop {
            let result = tokio::select! {
                _ = &mut deadline => break,
                _ = async { if let Some(at) = early_check { tokio::time::sleep_until(at).await; } }, if early_check.is_some() => {
                    early_check = None;
                    attach_descriptors(&mut snapshot, &descriptors);
                    let total_bw: u64 = snapshot.relays.values().map(|r| u64::from(r.bandwidth)).sum();
                    let covered: u64 = snapshot.relays.values().filter(|r| r.descriptor.is_some()).map(|r| u64::from(r.bandwidth)).sum();
                    if self.snapshot.load().as_ref().is_none_or(|old| snapshot.valid_after >= old.valid_after)
                        && snapshot.usable() && covered * 100 >= total_bw * 95 && routable(&snapshot) {
                        self.snapshot.store(Some(Arc::new(snapshot.clone())));
                        self.timing.mark_publication();
                        self.status.send_modify(|s| s.stage = "directory_partial");
                        published = true;
                    }
                    continue;
                },
                result = downloads.next() => match result { Some(result) => result, None => break },
            };
            if let Ok(raw) = result {
                let parse_start = std::time::Instant::now();
                let parsed = tokio::task::spawn_blocking(move || parse_microdescriptors(&raw))
                    .await
                    .map_err(|_| Error::Closed)?;
                crate::circuit::lock(&self.timing.0).descriptor_parse_us +=
                    parse_start.elapsed().as_micros() as u64;
                if let Ok(parsed) = parsed {
                    for (digest, descriptor) in parsed {
                        if expected.contains(&digest) {
                            descriptors.insert(digest, Arc::new(descriptor));
                        }
                    }
                }
            }
            if !published && descriptors.len() * 100 >= expected.len() * 95 && early_check.is_none()
            {
                early_check = Some(tokio::time::Instant::now() + Duration::from_millis(150));
            }
            self.progress(
                "fetching_microdescriptors",
                50 + ((descriptors.len() * 45 / expected.len().max(1)) as u8),
                snapshot.relays.len(),
                descriptors.len(),
            );
        }
        attach_descriptors(&mut snapshot, &descriptors);
        if !routable(&snapshot) {
            return Err(Error::Directory(
                "insufficient verified descriptors for a path".into(),
            ));
        }
        Ok(snapshot)
    }
    async fn download(&self, source: &str, path: &str) -> Result<Vec<u8>> {
        // Socket addresses, not destination hostnames; redirects and environment proxies disabled.
        let _: SocketAddr = source
            .parse()
            .map_err(|_| Error::Invalid("directory address"))?;
        let fetch_start = std::time::Instant::now();
        let response = self
            .client
            .get(format!("http://{source}{path}"))
            .header("Accept-Encoding", "identity")
            .send()
            .await?
            .error_for_status()?;
        if response
            .content_length()
            .is_some_and(|n| n > MAX_DOCUMENT as u64)
        {
            return Err(Error::Limit("directory document"));
        }
        let encoding = response
            .headers()
            .get("content-encoding")
            .and_then(|s| s.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let mut bytes = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if bytes.len() + chunk.len() > MAX_DOCUMENT {
                return Err(Error::Limit("compressed directory"));
            }
            bytes.extend_from_slice(&chunk);
        }
        self.downloads.fetch_add(1, Ordering::Relaxed);
        self.download_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        crate::circuit::lock(&self.timing.0).download_us +=
            fetch_start.elapsed().as_micros() as u64;
        let decode_start = std::time::Instant::now();
        let result = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            if encoding == "deflate" || (bytes.len() > 1 && bytes[0] == 0x78) {
                flate2::read::ZlibDecoder::new(bytes.as_slice())
                    .take((MAX_DOCUMENT + 1) as u64)
                    .read_to_end(&mut out)?;
            } else if encoding == "gzip" || bytes.starts_with(&[0x1f, 0x8b]) {
                flate2::read::GzDecoder::new(bytes.as_slice())
                    .take((MAX_DOCUMENT + 1) as u64)
                    .read_to_end(&mut out)?;
            } else if encoding.is_empty() || encoding == "identity" {
                out = bytes;
            } else {
                return Err(Error::Unsupported("directory compression".into()));
            }
            if out.len() > MAX_DOCUMENT {
                return Err(Error::Limit("decompressed directory"));
            }
            Ok(out)
        })
        .await
        .map_err(|_| Error::Closed)?;
        crate::circuit::lock(&self.timing.0).decode_us += decode_start.elapsed().as_micros() as u64;
        result
    }
}

pub struct AuthorityCertificate {
    identity: Fingerprint,
    signing_digest: Fingerprint,
    signing: RsaPublicKey,
    published: i64,
    expires: i64,
}
fn text_document(raw: &[u8]) -> Result<&str> {
    if raw.len() > MAX_DOCUMENT || raw.contains(&0) || raw.contains(&b'\r') {
        return Err(Error::Invalid("directory document size or line endings"));
    }
    std::str::from_utf8(raw).map_err(|_| Error::Invalid("directory UTF-8"))
}
pub fn decode64<const N: usize>(s: &str) -> Result<[u8; N]> {
    let bytes = STANDARD_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| Error::Invalid("base64 field"))?;
    bytes
        .try_into()
        .map_err(|_| Error::Invalid("base64 field length"))
}
fn field<'a>(text: &'a str, name: &str) -> Result<&'a str> {
    optional_field(text, name)?.ok_or(Error::Invalid("missing directory field"))
}
fn optional_field<'a>(text: &'a str, name: &str) -> Result<Option<&'a str>> {
    let prefix = format!("{name} ");
    let mut values = text.lines().filter_map(|l| l.strip_prefix(&prefix));
    let value = values.next();
    if values.next().is_some() {
        return Err(Error::Invalid("duplicate directory field"));
    }
    Ok(value)
}
fn time(s: &str) -> Result<i64> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
        .map(|d| d.and_utc().timestamp())
        .map_err(|_| Error::Invalid("directory time"))
}
fn object(text: &str, keyword: &str, tag: &str) -> Result<Vec<u8>> {
    let marker = format!("\n{keyword}\n");
    let at = text
        .find(&marker)
        .ok_or(Error::Invalid("missing PEM field"))?
        + marker.len();
    if text[at..].contains(&marker) {
        return Err(Error::Invalid("duplicate PEM field"));
    }
    decode_object(&text[at..], tag)
}
fn decode_object(text: &str, tag: &str) -> Result<Vec<u8>> {
    let start = format!("-----BEGIN {tag}-----\n");
    let end = format!("-----END {tag}-----");
    let body = text
        .strip_prefix(&start)
        .ok_or(Error::Invalid("PEM begin"))?;
    let end = body.find(&end).ok_or(Error::Invalid("PEM end"))?;
    if end > 16 * 1024 {
        return Err(Error::Limit("PEM object"));
    }
    let encoded: String = body[..end].lines().collect();
    STANDARD
        .decode(encoded)
        .map_err(|_| Error::Invalid("PEM base64"))
}
fn rsa_key(der: &[u8]) -> Result<RsaPublicKey> {
    let key = RsaPublicKey::from_pkcs1_der(der).map_err(|_| Error::Invalid("RSA public key"))?;
    if !(1024..=4096).contains(&key.n().bits()) {
        return Err(Error::Invalid("RSA key size"));
    }
    Ok(key)
}
pub fn parse_certificates(
    raw: &[u8],
    trust: &BTreeSet<Fingerprint>,
    now: i64,
) -> Result<Vec<AuthorityCertificate>> {
    let text = text_document(raw)?;
    let chunks = split_documents(text, "dir-key-certificate-version 3\n")?;
    if chunks.len() > 128 {
        return Err(Error::Limit("authority certificates"));
    }
    let mut result = Vec::new();
    for text in chunks {
        if let Ok(cert) = parse_certificate(text, trust, now) {
            result.push(cert);
        }
    }
    if result.is_empty() {
        return Err(Error::Authentication("no trusted authority certificates"));
    }
    Ok(result)
}
fn parse_certificate(
    text: &str,
    trust: &BTreeSet<Fingerprint>,
    now: i64,
) -> Result<AuthorityCertificate> {
    if text.len() > 128 * 1024 {
        return Err(Error::Limit("authority certificate"));
    }
    let declared: Fingerprint = field(text, "fingerprint")?.parse()?;
    if !trust.contains(&declared) {
        return Err(Error::Authentication("unknown authority"));
    }
    let id_der = object(text, "dir-identity-key", "RSA PUBLIC KEY")?;
    let identity = Fingerprint(Sha1::digest(&id_der).into());
    if identity != declared {
        return Err(Error::Authentication("authority identity fingerprint"));
    }
    let identity_key = rsa_key(&id_der)?;
    let signing_der = object(text, "dir-signing-key", "RSA PUBLIC KEY")?;
    let signing = rsa_key(&signing_der)?;
    let published = time(field(text, "dir-key-published")?)?;
    let expires = time(field(text, "dir-key-expires")?)?;
    if published > now || expires <= now || published >= expires {
        return Err(Error::Authentication("authority certificate validity"));
    }
    let marker = "\ndir-key-certification\n";
    let end = text
        .find(marker)
        .ok_or(Error::Invalid("certificate signature boundary"))?
        + marker.len();
    verify_raw_rsa(
        &identity_key,
        &Sha1::digest(&text.as_bytes()[..end]),
        &object(text, "dir-key-certification", "SIGNATURE")?,
    )?;
    verify_raw_rsa(
        &signing,
        &identity.0,
        &object(text, "dir-key-crosscert", "ID SIGNATURE")?,
    )?;
    Ok(AuthorityCertificate {
        identity,
        signing_digest: Fingerprint(Sha1::digest(signing_der).into()),
        signing,
        published,
        expires,
    })
}
fn split_documents<'a>(text: &'a str, anchor: &str) -> Result<Vec<&'a str>> {
    if !text.starts_with(anchor) {
        return Err(Error::Invalid("document start"));
    }
    let mut starts = vec![0];
    starts.extend(
        text.match_indices(&format!("\n{anchor}"))
            .map(|(at, _)| at + 1),
    );
    starts.push(text.len());
    Ok(starts.windows(2).map(|s| &text[s[0]..s[1]]).collect())
}

pub fn validate_consensus(
    raw: Vec<u8>,
    certs: &[AuthorityCertificate],
    trust: &BTreeSet<Fingerprint>,
    now: i64,
) -> Result<DirectorySnapshot> {
    validate_consensus_traced(raw, certs, trust, now, || {})
}
fn validate_consensus_traced(
    raw: Vec<u8>,
    certs: &[AuthorityCertificate],
    trust: &BTreeSet<Fingerprint>,
    now: i64,
    verified: impl FnOnce(),
) -> Result<DirectorySnapshot> {
    let text = text_document(&raw)?;
    if !text.starts_with("network-status-version 3 microdesc\n")
        || field(text, "vote-status")? != "consensus"
    {
        return Err(Error::Invalid("microdescriptor consensus"));
    }
    let end = text
        .find("\ndirectory-signature ")
        .ok_or(Error::Invalid("consensus signature boundary"))?
        + "\ndirectory-signature ".len();
    let signed = &raw[..end];
    let header_end = text.find("\nr ").ok_or(Error::Invalid("empty consensus"))? + 1;
    let header = &text[..header_end];
    let valid_after = time(field(header, "valid-after")?)?;
    let fresh_until = time(field(header, "fresh-until")?)?;
    let valid_until = time(field(header, "valid-until")?)?;
    if !(valid_after <= now
        && now < valid_until
        && valid_after < fresh_until
        && fresh_until < valid_until)
    {
        return Err(Error::Authentication("consensus validity"));
    }
    let method: u32 = field(header, "consensus-method")?
        .parse()
        .map_err(|_| Error::Invalid("consensus method"))?;
    if method < 24 {
        return Err(Error::Unsupported("consensus method before 24".into()));
    }
    let mut voters = BTreeSet::new();
    for line in header.lines().filter_map(|l| l.strip_prefix("dir-source ")) {
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.len() != 6 {
            return Err(Error::Invalid("directory source"));
        }
        if !voters.insert(parts[1].parse::<Fingerprint>()?) {
            return Err(Error::Invalid("duplicate directory voter"));
        }
    }
    let sha1 = Sha1::digest(signed);
    let sha256 = Sha256::digest(signed);
    let mut good = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let tail = &text[end - "directory-signature ".len()..];
    for piece in tail.split("directory-signature ").skip(1) {
        let (line, object) = piece
            .split_once('\n')
            .ok_or(Error::Invalid("consensus signature line"))?;
        let p: Vec<_> = line.split_whitespace().collect();
        let (alg, id, sign) = match p.as_slice() {
            [id, key] => ("sha1", *id, *key),
            [alg, id, key] => (*alg, *id, *key),
            _ => return Err(Error::Invalid("signature fields")),
        };
        let id: Fingerprint = id.parse()?;
        let sign: Fingerprint = sign.parse()?;
        if !voters.contains(&id) {
            return Err(Error::Authentication("signature without voter"));
        }
        if !trust.contains(&id) || !seen.insert((id, alg)) {
            continue;
        }
        let digest: &[u8] = match alg {
            "sha1" => &sha1,
            "sha256" => &sha256,
            _ => continue,
        };
        let signature = decode_object(object, "SIGNATURE")?;
        if certs
            .iter()
            .filter(|c| {
                c.identity == id
                    && c.signing_digest == sign
                    && c.published <= valid_after
                    && c.expires > now
            })
            .any(|c| verify_raw_rsa(&c.signing, digest, &signature).is_ok())
        {
            good.insert(id);
        }
    }
    if trust.is_empty() || good.len() <= trust.len() / 2 {
        return Err(Error::Authentication("consensus signature quorum"));
    }
    let required = optional_field(header, "required-client-protocols")?
        .map(Protocols::parse)
        .transpose()?
        .unwrap_or_default();
    required.require_supported()?;
    let parameters = parse_pairs(optional_field(header, "params")?.unwrap_or(""))?;
    if parameters
        .get("sendme_accept_min_version")
        .is_some_and(|v| *v > 1)
        || parameters
            .get("sendme_emit_min_version")
            .is_some_and(|v| *v > 1)
    {
        return Err(Error::Unsupported("SENDME version".into()));
    }
    let footer_at = text
        .find("\ndirectory-footer\n")
        .ok_or(Error::Invalid("directory footer"))?
        + 1;
    if footer_at < header_end {
        return Err(Error::Invalid("consensus order"));
    }
    let weight_pairs =
        parse_pairs::<u64>(optional_field(&text[footer_at..], "bandwidth-weights")?.unwrap_or(""))?;
    let mut relays = BTreeMap::new();
    verified();
    let mut shared = RouterFields::default();
    let router_text = &text[header_end..footer_at];
    for body in split_documents(router_text, "r ")? {
        let r = parse_router(body, &mut shared)?;
        if relays
            .last_key_value()
            .is_some_and(|(id, _)| *id >= r.fingerprint)
        {
            return Err(Error::Invalid("router identity order"));
        }
        relays.insert(r.fingerprint, Arc::new(r));
        if relays.len() > 20000 {
            return Err(Error::Limit("relay count"));
        }
    }
    Ok(DirectorySnapshot {
        valid_after,
        fresh_until,
        valid_until,
        signatures: good.len(),
        relays,
        parameters,
        weights: weight_pairs,
        required,
        raw: Arc::new(String::from_utf8(raw).map_err(|_| Error::Invalid("directory UTF-8"))?),
    })
}
fn parse_pairs<T: std::str::FromStr>(s: &str) -> Result<BTreeMap<String, T>> {
    let mut out = BTreeMap::new();
    for item in s.split_whitespace() {
        let (k, v) = item
            .split_once('=')
            .ok_or(Error::Invalid("directory parameter"))?;
        if out
            .insert(
                k.into(),
                v.parse()
                    .map_err(|_| Error::Invalid("directory parameter value"))?,
            )
            .is_some()
        {
            return Err(Error::Invalid("duplicate directory parameter"));
        }
    }
    Ok(out)
}
// The consensus normally repeats the same small set of flag and protocol lines.
// Borrow cache keys from the signed input only for the duration of parsing.
#[derive(Default)]
struct RouterFields<'a> {
    flags: HashMap<&'a str, Arc<BTreeSet<String>>>,
    protocols: HashMap<&'a str, Arc<Protocols>>,
}
fn parse_router<'a>(text: &'a str, shared: &mut RouterFields<'a>) -> Result<Relay> {
    let first = field(text, "r")?;
    let p: Vec<_> = first.split_whitespace().collect();
    if p.len() != 7 {
        return Err(Error::Invalid("microdesc router fields"));
    }
    let fingerprint = Fingerprint(decode64(p[1])?);
    let port: u16 = p[5].parse().map_err(|_| Error::Invalid("OR port"))?;
    let ip: std::net::Ipv4Addr = p[4].parse().map_err(|_| Error::Invalid("relay IPv4"))?;
    if port == 0 {
        return Err(Error::Invalid("zero OR port"));
    }
    let flag_line = field(text, "s")?;
    let flags = shared
        .flags
        .entry(flag_line)
        .or_insert_with(|| {
            let mut flags: BTreeSet<String> =
                flag_line.split_whitespace().map(str::to_owned).collect();
            flags.insert("Running".into());
            flags.insert("Valid".into());
            Arc::new(flags)
        })
        .clone();
    let protocol_line = field(text, "pr")?;
    let protocols = match shared.protocols.entry(protocol_line) {
        std::collections::hash_map::Entry::Occupied(e) => e.get().clone(),
        std::collections::hash_map::Entry::Vacant(e) => {
            e.insert(Arc::new(Protocols::parse(protocol_line)?)).clone()
        }
    };
    let ipv6 = text
        .lines()
        .filter_map(|l| l.strip_prefix("a "))
        .find_map(|s| s.parse::<SocketAddr>().ok().filter(|a| a.is_ipv6()));
    let weights = parse_pairs::<u32>(field(text, "w")?)?;
    let fraction = weights.get("GuardFraction").copied();
    if fraction.is_some_and(|f| f > 100) {
        return Err(Error::Invalid("GuardFraction"));
    }
    Ok(Relay {
        fingerprint,
        nickname: p[0].into(),
        address: SocketAddr::new(ip.into(), port),
        ipv6,
        dir_port: p[6].parse().map_err(|_| Error::Invalid("DirPort"))?,
        flags,
        bandwidth: *weights
            .get("Bandwidth")
            .ok_or(Error::Invalid("missing bandwidth"))?,
        unmeasured: weights.get("Unmeasured") == Some(&1),
        guard_fraction: fraction.map(|v| v as u8),
        protocols,
        microdescriptor_digest: decode64(field(text, "m")?)?,
        descriptor: None,
    })
}
pub fn parse_microdescriptors(raw: &[u8]) -> Result<HashMap<[u8; 32], Microdescriptor>> {
    let text = text_document(raw)?;
    let mut out = HashMap::new();
    for body in split_documents(text, "onion-key\n")? {
        if body.len() > 32 * 1024 {
            return Err(Error::Limit("microdescriptor"));
        }
        let ntor_key = decode64(field(body, "ntor-onion-key")?)?;
        let eds: Vec<_> = body
            .lines()
            .filter_map(|l| l.strip_prefix("id ed25519 "))
            .collect();
        if eds.len() != 1 {
            return Err(Error::Invalid("Ed25519 identity"));
        }
        let family = optional_field(body, "family")?
            .unwrap_or("")
            .split_whitespace()
            .filter_map(|v| v.strip_prefix('$'))
            .map(|v| v.split(['~', '=']).next().unwrap_or(v).parse())
            .collect::<Result<Vec<_>>>()?;
        let family_ids = optional_field(body, "family-ids")?
            .unwrap_or("")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let policy = optional_field(body, "p")?
            .map(ExitPolicy::parse)
            .transpose()?
            .unwrap_or_default();
        let ipv6_policy = optional_field(body, "p6")?
            .map(ExitPolicy::parse)
            .transpose()?
            .unwrap_or_default();
        out.insert(
            Sha256::digest(body.as_bytes()).into(),
            Microdescriptor {
                ntor_key,
                ed25519: decode64(eds[0])?,
                family,
                family_ids,
                policy,
                ipv6_policy,
            },
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relay_fields_share_validated_values_without_masking_bad_input() {
        let row = format!(
            "r Test {} 2030-01-01 00:00:00 127.0.0.1 9001 80\ns Guard Fast\npr Relay=2\nw Bandwidth=1\nm {}\n",
            STANDARD_NO_PAD.encode([0; 20]),
            STANDARD_NO_PAD.encode([0; 32])
        );
        let bad = row.replace("Relay=2", "Relay=2,1");
        let mut cache = RouterFields::default();
        let first = parse_router(&row, &mut cache).unwrap();
        let second = parse_router(&row, &mut cache).unwrap();
        assert!(Arc::ptr_eq(&first.flags, &second.flags));
        assert!(Arc::ptr_eq(&first.protocols, &second.protocols));
        assert!(first.flag("Running") && first.protocols.has("Relay", 2));
        assert!(parse_router(&bad, &mut cache).is_err());
    }
    #[test]
    fn independent_authority_chain_requires_distinct_majority_and_exact_bytes() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/reference/trust_vectors.json")).unwrap();
        let trust: BTreeSet<Fingerprint> = fixture["trust"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().parse().unwrap())
            .collect();
        let now = fixture["now"].as_i64().unwrap();
        let certs = parse_certificates(
            fixture["certificates"].as_str().unwrap().as_bytes(),
            &trust,
            now,
        )
        .unwrap();
        assert_eq!(certs.len(), 9);
        let five = fixture["consensus_five"].as_str().unwrap();
        assert_eq!(
            validate_consensus(five.as_bytes().to_vec(), &certs, &trust, now)
                .unwrap()
                .signatures,
            5
        );
        for name in ["consensus_four", "consensus_duplicates"] {
            assert!(
                validate_consensus(
                    fixture[name].as_str().unwrap().as_bytes().to_vec(),
                    &certs,
                    &trust,
                    now
                )
                .is_err()
            );
        }
        assert!(
            validate_consensus(
                five.replace("Bandwidth=1000", "Bandwidth=9999")
                    .into_bytes(),
                &certs,
                &trust,
                now
            )
            .is_err()
        );
        assert!(validate_consensus(five.as_bytes().to_vec(), &certs, &trust, now + 86400).is_err());
        let poisoned = fixture["certificates"]
            .as_str()
            .unwrap()
            .replace("dir-key-published 2029", "dir-key-published 2028");
        assert!(parse_certificates(poisoned.as_bytes(), &trust, now).is_err());
    }
    #[test]
    fn hash_binds_exact_microdescriptor_bytes() {
        let raw = format!(
            "onion-key\nntor-onion-key {}\nid ed25519 {}\np accept 80,443\n",
            STANDARD_NO_PAD.encode([7; 32]),
            STANDARD_NO_PAD.encode([8; 32])
        );
        let parsed = parse_microdescriptors(raw.as_bytes()).unwrap();
        let digest: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        assert!(parsed.contains_key(&digest));
        let changed = raw.replace("80,443", "80,444");
        let changed = parse_microdescriptors(changed.as_bytes()).unwrap();
        assert!(!changed.contains_key(&digest));
    }
    #[test]
    fn duplicate_required_fields_are_rejected() {
        assert!(field("valid-after a\nvalid-after b\n", "valid-after").is_err());
        assert!(optional_field("params a=1\nparams a=2\n", "params").is_err());
        let raw = format!(
            "onion-key\nntor-onion-key {}\nid ed25519 {}\np accept 80\np accept 443\n",
            STANDARD_NO_PAD.encode([7; 32]),
            STANDARD_NO_PAD.encode([8; 32])
        );
        assert!(parse_microdescriptors(raw.as_bytes()).is_err());
    }
    #[test]
    fn untrusted_certificates_never_form_quorum() {
        assert!(parse_certificates(b"dir-key-certificate-version 3\nfingerprint 0000000000000000000000000000000000000000\n",&BTreeSet::new(),0).is_err());
    }
}
