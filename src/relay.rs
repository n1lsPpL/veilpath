use crate::{
    directory::DirectorySnapshot,
    error::{Error, Result},
    types::Fingerprint,
};
use rand::{
    Rng,
    distributions::{Distribution, WeightedIndex},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Protocols(pub BTreeMap<String, BTreeSet<u16>>);
impl Protocols {
    pub fn parse(s: &str) -> Result<Self> {
        let mut out = BTreeMap::new();
        if s.len() > 8192 {
            return Err(Error::Limit("protocol list"));
        }
        for word in s.split_whitespace() {
            let (name, versions) = word
                .split_once('=')
                .ok_or(Error::Invalid("protocol list"))?;
            if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric()) {
                return Err(Error::Invalid("protocol name"));
            }
            let mut values = BTreeSet::new();
            let mut previous = None;
            for range in versions.split(',') {
                let (lo, hi) = range.split_once('-').unwrap_or((range, range));
                let lo: u16 = lo.parse().map_err(|_| Error::Invalid("protocol range"))?;
                let hi: u16 = hi.parse().map_err(|_| Error::Invalid("protocol range"))?;
                if lo > hi || hi > 255 || previous.is_some_and(|p| lo <= p) {
                    return Err(Error::Invalid("ordered protocol range"));
                }
                values.extend(lo..=hi);
                previous = Some(hi);
            }
            if out.insert(name.to_owned(), values).is_some() {
                return Err(Error::Invalid("duplicate protocol"));
            }
        }
        Ok(Self(out))
    }
    pub fn has(&self, name: &str, version: u16) -> bool {
        self.0.get(name).is_some_and(|s| s.contains(&version))
    }
    pub fn require_supported(&self) -> Result<()> {
        let supported =
            Self::parse("Cons=1-2 Desc=1-2 FlowCtrl=1 Link=4-5 LinkAuth=3 Microdesc=1-3 Relay=2")?;
        for (name, versions) in &self.0 {
            for version in versions {
                if !supported.has(name, *version) {
                    return Err(Error::Unsupported(format!("{name}={version}")));
                }
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct ExitPolicy {
    pub accept: bool,
    pub ports: Vec<(u16, u16)>,
}
impl Default for ExitPolicy {
    fn default() -> Self {
        Self {
            accept: true,
            ports: vec![],
        }
    }
}
impl ExitPolicy {
    pub fn parse(s: &str) -> Result<Self> {
        let (action, ranges) = s.split_once(' ').ok_or(Error::Invalid("exit policy"))?;
        let accept = match action {
            "accept" => true,
            "reject" => false,
            _ => return Err(Error::Invalid("policy action")),
        };
        let mut ports = Vec::new();
        let mut last = 0;
        for range in ranges.split(',') {
            let (a, b) = range.split_once('-').unwrap_or((range, range));
            let a: u16 = a.parse().map_err(|_| Error::Invalid("policy port"))?;
            let b: u16 = b.parse().map_err(|_| Error::Invalid("policy port"))?;
            if a == 0 || a > b || a <= last {
                return Err(Error::Invalid("policy ranges"));
            }
            ports.push((a, b));
            last = b;
        }
        Ok(Self { accept, ports })
    }
    pub fn allows(&self, port: u16) -> bool {
        port != 0 && self.ports.iter().any(|(a, b)| (*a..=*b).contains(&port)) == self.accept
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Microdescriptor {
    pub ntor_key: [u8; 32],
    pub ed25519: [u8; 32],
    pub family: Vec<Fingerprint>,
    pub family_ids: Vec<String>,
    pub policy: ExitPolicy,
    pub ipv6_policy: ExitPolicy,
}
#[derive(Clone, Debug, Serialize)]
pub struct Relay {
    pub fingerprint: Fingerprint,
    pub nickname: String,
    pub address: SocketAddr,
    pub ipv6: Option<SocketAddr>,
    pub dir_port: u16,
    pub flags: Arc<BTreeSet<String>>,
    pub bandwidth: u32,
    pub unmeasured: bool,
    pub guard_fraction: Option<u8>,
    pub protocols: Arc<Protocols>,
    pub microdescriptor_digest: [u8; 32],
    pub descriptor: Option<Arc<Microdescriptor>>,
}
impl Relay {
    pub fn flag(&self, s: &str) -> bool {
        self.flags.contains(s)
    }
    pub fn usable(&self) -> bool {
        self.descriptor.is_some()
            && self.flag("Running")
            && self.flag("Valid")
            && !self.flag("Sybil")
            && self.protocols.has("Relay", 2)
    }
    pub fn guard(&self) -> bool {
        self.usable() && self.flag("Guard") && !self.flag("MiddleOnly")
    }
    pub fn exit(&self, port: u16, ipv6: bool) -> bool {
        self.usable()
            && self.flag("Exit")
            && !self.flag("BadExit")
            && !self.flag("MiddleOnly")
            && self.descriptor.as_ref().is_some_and(|d| {
                if ipv6 {
                    d.ipv6_policy.allows(port)
                } else {
                    d.policy.allows(port)
                }
            })
    }
    pub fn unusable_reason(&self) -> Option<&'static str> {
        if self.descriptor.is_none() {
            Some("missing verified microdescriptor")
        } else if !self.flag("Running") || !self.flag("Valid") {
            Some("not running and valid")
        } else if self.flag("Sybil") {
            Some("Sybil flag")
        } else if !self.protocols.has("Relay", 2) {
            Some("missing Relay=2")
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelayChoice {
    #[default]
    Automatic,
    Pinned {
        fingerprint: Fingerprint,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InstanceConfig {
    pub label: String,
    pub entry: RelayChoice,
    pub exit: RelayChoice,
    pub max_circuits: usize,
    pub min_ready_circuits: usize,
    pub max_streams_per_circuit: usize,
    pub max_circuit_age_secs: u64,
}
impl Default for InstanceConfig {
    fn default() -> Self {
        Self {
            label: "New route".into(),
            entry: RelayChoice::Automatic,
            exit: RelayChoice::Automatic,
            max_circuits: 4,
            min_ready_circuits: 1,
            max_streams_per_circuit: 32,
            max_circuit_age_secs: 600,
        }
    }
}
impl InstanceConfig {
    pub fn validate(&self) -> Result<()> {
        if self.label.len() > 128
            || !(1..=16).contains(&self.max_circuits)
            || self.min_ready_circuits > self.max_circuits
            || !(1..=64).contains(&self.max_streams_per_circuit)
            || !(30..=3600).contains(&self.max_circuit_age_secs)
        {
            return Err(Error::Invalid("instance configuration limits"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub ipv6: bool,
}
impl Target {
    pub fn new(host: &str, port: u16) -> Result<Self> {
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if host.ends_with(".onion") || host.trim_end_matches('.').ends_with(".onion") {
            return Err(Error::Unsupported("onion services".into()));
        }
        if host.is_empty()
            || host.len() > 253
            || port == 0
            || host.contains('%')
            || host
                .bytes()
                .any(|b| b <= 32 || b >= 127 || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
        {
            return Err(Error::Invalid("destination"));
        }
        let ip = host.parse::<IpAddr>().ok();
        if ip.is_none()
            && !host.trim_end_matches('.').split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(Error::Invalid("hostname"));
        }
        Ok(Self {
            host,
            port,
            ipv6: matches!(ip, Some(IpAddr::V6(_))),
        })
    }
    pub fn begin(&self) -> Vec<u8> {
        let mut body = if self.ipv6 {
            format!("[{}]:{}\0", self.host, self.port).into_bytes()
        } else {
            format!("{}:{}\0", self.host, self.port).into_bytes()
        };
        // IPv6 literal explicitly excludes IPv4. Ordinary domains use remote IPv4 DNS.
        body.extend_from_slice(&(if self.ipv6 { 3u32 } else { 0 }).to_be_bytes());
        body
    }
}

pub fn conflict(a: &Relay, b: &Relay) -> bool {
    if a.fingerprint == b.fingerprint {
        return true;
    }
    if let (IpAddr::V4(a), IpAddr::V4(b)) = (a.address.ip(), b.address.ip())
        && a.octets()[..2] == b.octets()[..2]
    {
        return true;
    }
    if let (Some(a), Some(b)) = (a.ipv6, b.ipv6)
        && let (IpAddr::V6(a), IpAddr::V6(b)) = (a.ip(), b.ip())
        && a.octets()[..4] == b.octets()[..4]
    {
        return true;
    }
    match (&a.descriptor, &b.descriptor) {
        (Some(ad), Some(bd)) => {
            (ad.family.contains(&b.fingerprint) && bd.family.contains(&a.fingerprint))
                || ad.family_ids.iter().any(|id| bd.family_ids.contains(id))
        }
        _ => true,
    }
}
#[derive(Clone, Copy)]
enum Role {
    Guard,
    Middle,
    Exit,
}
fn weight(r: &Relay, role: Role, d: &DirectorySnapshot) -> u64 {
    let guard = r.flag("Guard");
    let exit = r.flag("Exit") && !r.flag("BadExit");
    let p = match role {
        Role::Guard => 'g',
        Role::Middle => 'm',
        Role::Exit => 'e',
    };
    let class = match (guard, exit) {
        (true, true) => 'd',
        (true, false) => 'g',
        (false, true) => 'e',
        _ => 'm',
    };
    let scale = d
        .parameters
        .get("bwweightscale")
        .copied()
        .unwrap_or(10000)
        .clamp(1, i32::MAX) as u64;
    let component = |c: char| {
        let role = d
            .weights
            .get(&format!("W{p}{c}"))
            .copied()
            .unwrap_or(scale)
            .min(scale);
        let dir = if r.flag("V2Dir") {
            d.weights
                .get(&format!("W{c}b"))
                .copied()
                .unwrap_or(scale)
                .min(scale)
        } else {
            scale
        };
        role.saturating_mul(dir)
    };
    let bw = u64::from(r.bandwidth);
    let weighted = if guard && !matches!(role, Role::Guard) {
        if let Some(f) = r.guard_fraction {
            let g = (bw * u64::from(f) + 50) / 100;
            g.saturating_mul(component(class))
                .saturating_add((bw - g).saturating_mul(component(if exit { 'e' } else { 'm' })))
        } else {
            bw.saturating_mul(component(class))
        }
    } else {
        bw.saturating_mul(component(class))
    };
    weighted / scale
}
fn choose(candidates: Vec<Arc<Relay>>, role: Role, d: &DirectorySnapshot) -> Result<Arc<Relay>> {
    let weights: Vec<_> = candidates.iter().map(|r| weight(r, role, d)).collect();
    let distribution =
        WeightedIndex::new(weights).map_err(|_| Error::Route("no weighted candidates"))?;
    Ok(candidates[distribution.sample(&mut rand::rngs::OsRng)].clone())
}
pub fn select_guard(d: &DirectorySnapshot, choice: &RelayChoice) -> Result<Arc<Relay>> {
    match choice {
        RelayChoice::Pinned { fingerprint } => d
            .relays
            .get(fingerprint)
            .filter(|r| r.guard())
            .cloned()
            .ok_or(Error::Route("pinned entry unavailable or unsuitable")),
        RelayChoice::Automatic => choose(
            d.relays.values().filter(|r| r.guard()).cloned().collect(),
            Role::Guard,
            d,
        ),
    }
}
pub fn path(
    d: &DirectorySnapshot,
    guard: Arc<Relay>,
    choice: &RelayChoice,
    target: &Target,
) -> Result<[Arc<Relay>; 3]> {
    let exit = match choice {
        RelayChoice::Pinned { fingerprint } => d
            .relays
            .get(fingerprint)
            .filter(|r| r.exit(target.port, target.ipv6) && !conflict(&guard, r))
            .cloned()
            .ok_or(Error::Route(
                "pinned exit unavailable, conflicts with entry, or rejects port",
            ))?,
        RelayChoice::Automatic => choose(
            d.relays
                .values()
                .filter(|r| r.exit(target.port, target.ipv6) && !conflict(&guard, r))
                .cloned()
                .collect(),
            Role::Exit,
            d,
        )?,
    };
    let middle = choose(
        d.relays
            .values()
            .filter(|r| r.usable() && !conflict(&guard, r) && !conflict(&exit, r))
            .cloned()
            .collect(),
        Role::Middle,
        d,
    )?;
    Ok([guard, middle, exit])
}
pub fn jitter(previous: u64) -> u64 {
    rand::rngs::OsRng.gen_range(5..previous.saturating_mul(3).clamp(6, 300))
}
pub fn ipv4(bytes: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_local_dns_and_onion_never_reaches_exit() {
        assert_eq!(
            Target::new("example.com", 443).unwrap().begin(),
            b"example.com:443\0\0\0\0\0"
        );
        assert!(Target::new("abc.onion.", 443).is_err());
        assert!(Target::new("a\0b", 80).is_err());
    }
    #[test]
    fn policies_and_protocol_ranges() {
        let p = ExitPolicy::parse("accept 80,443,1000-2000").unwrap();
        assert!(p.allows(443));
        assert!(!p.allows(25));
        assert!(ExitPolicy::parse("accept 0-65535").is_err());
        assert!(Protocols::parse("Relay=2-6,3").is_err());
        assert!(Protocols::parse("Link=4-5 Link=3").is_err());
    }
}
