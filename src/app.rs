//! Shared service layer for GUI and REST. Circuit handles never cross instance ownership.
use crate::{
    circuit::{BuildSchedule, CircuitHandle, CircuitView, StreamSlot, StreamView, lock},
    config::Config,
    directory::{Bootstrap, DirectoryManager},
    error::{Error, Result},
    relay::{self, InstanceConfig, RelayChoice, Target},
    types::{CircuitId, Fingerprint, InstanceId},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::DuplexStream,
    sync::{Semaphore, broadcast, watch},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    InstanceCreated {
        instance: InstanceId,
    },
    InstanceUpdated {
        instance: InstanceId,
    },
    InstanceStopped {
        instance: InstanceId,
    },
    InstanceDeleted {
        instance: InstanceId,
    },
    CircuitBuildStarted {
        instance: InstanceId,
        circuit: CircuitId,
    },
    CircuitReady {
        instance: InstanceId,
        circuit: CircuitId,
    },
    CircuitFailed {
        instance: InstanceId,
        circuit: CircuitId,
    },
    CircuitClosed {
        circuit: CircuitId,
    },
    DirectoryChanged {
        stage: &'static str,
    },
}
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub sequence: u64,
    pub timestamp: i64,
    pub severity: &'static str,
    #[serde(flatten)]
    pub kind: EventKind,
}
#[derive(Clone, Debug, Serialize)]
pub struct InstanceView {
    pub id: InstanceId,
    pub config: InstanceConfig,
    pub enabled: bool,
    pub guard: Option<Fingerprint>,
    pub circuits: usize,
    pub streams: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}
#[derive(Serialize)]
pub struct SystemView {
    pub name: &'static str,
    pub version: &'static str,
    pub uptime_secs: u64,
    pub proxy_address: std::net::SocketAddr,
    pub api_address: std::net::SocketAddr,
    pub bootstrap: Bootstrap,
    pub instances: usize,
    pub circuits: usize,
    pub streams: usize,
    pub proxy_requests: u64,
    pub directory_usable: bool,
    pub directory_timing: crate::directory::DirectoryTimings,
    pub memory_lock: crate::memory::LockStatus,
}

enum Request<'a> {
    Additional,
    Stream {
        generation: u64,
        hedge: Option<&'a CircuitHandle>,
    },
}
struct Instance {
    generation: AtomicU64,
    id: InstanceId,
    config: Mutex<InstanceConfig>,
    enabled: AtomicBool,
    guard: Mutex<Option<Fingerprint>>,
    pool: Mutex<Vec<Arc<CircuitHandle>>>,
    historical_sent: AtomicU64,
    historical_received: AtomicU64,
    build_limit: Arc<Semaphore>,
    changed: watch::Sender<()>,
    cancel: CancellationToken,
}
#[derive(Serialize)]
pub struct Metrics {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub active_circuits: usize,
    pub active_streams: usize,
    pub circuits_built: u64,
    pub circuit_build_failures: u64,
    pub directory_downloads: u64,
    pub directory_bytes: u64,
    pub proxy_requests: u64,
    pub connect_tunnels: u64,
}
pub struct App {
    pub config: Config,
    pub directory: Arc<DirectoryManager>,
    pub cancel: CancellationToken,
    instances: Mutex<BTreeMap<InstanceId, Arc<Instance>>>,
    next_instance: AtomicU64,
    next_circuit: AtomicU64,
    pub events: broadcast::Sender<Event>,
    history: Mutex<VecDeque<Event>>,
    sequence: AtomicU64,
    pub requests: AtomicU64,
    pub connect_tunnels: AtomicU64,
    builds: AtomicU64,
    build_failures: AtomicU64,
    stream_limit: Arc<Semaphore>,
    build_limit: Arc<Semaphore>,
    started: Instant,
}
impl App {
    pub fn new(config: Config) -> Result<Arc<Self>> {
        let (events, _) = broadcast::channel(256);
        let stream_limit = Arc::new(Semaphore::new(config.max_connections));
        Ok(Arc::new(Self {
            config,
            directory: DirectoryManager::new()?,
            cancel: CancellationToken::new(),
            instances: Mutex::new(BTreeMap::new()),
            next_instance: AtomicU64::new(1),
            next_circuit: AtomicU64::new(1),
            events,
            history: Mutex::new(VecDeque::with_capacity(512)),
            sequence: AtomicU64::new(1),
            requests: AtomicU64::new(0),
            connect_tunnels: AtomicU64::new(0),
            builds: AtomicU64::new(0),
            build_failures: AtomicU64::new(0),
            stream_limit,
            build_limit: Arc::new(Semaphore::new(16)),
            started: Instant::now(),
        }))
    }
    pub fn start(self: &Arc<Self>) {
        tokio::spawn(self.directory.clone().run(self.cancel.child_token()));
        let app = self.clone();
        tokio::spawn(async move {
            let mut status = app.directory.status.subscribe();
            loop {
                tokio::select! {_=app.cancel.cancelled()=>break,r=status.changed()=>{if r.is_err(){break;}let stage=status.borrow_and_update().stage;app.emit(EventKind::DirectoryChanged{stage});}}
            }
        });
    }
    pub fn shutdown(&self) {
        self.cancel.cancel();
        for instance in lock(&self.instances).values() {
            instance.cancel.cancel();
            for c in lock(&instance.pool).iter() {
                c.close();
            }
        }
    }
    pub fn emit(&self, kind: EventKind) {
        if matches!(kind, EventKind::CircuitReady { .. }) {
            self.builds.fetch_add(1, Ordering::Relaxed);
        }
        if matches!(kind, EventKind::CircuitFailed { .. }) {
            self.build_failures.fetch_add(1, Ordering::Relaxed);
        }
        let event = Event {
            sequence: self.sequence.fetch_add(1, Ordering::Relaxed),
            timestamp: chrono::Utc::now().timestamp(),
            severity: if matches!(kind, EventKind::CircuitFailed { .. }) {
                "error"
            } else {
                "info"
            },
            kind,
        };
        let mut history = lock(&self.history);
        if history.len() == 512 {
            history.pop_front();
        }
        history.push_back(event.clone());
        drop(history);
        let _ = self.events.send(event);
    }
    pub fn history(&self) -> Vec<Event> {
        lock(&self.history).iter().cloned().collect()
    }
    pub fn metrics(&self) -> Metrics {
        let instances = self.instances();
        Metrics {
            bytes_sent: instances.iter().map(|i| i.bytes_sent).sum(),
            bytes_received: instances.iter().map(|i| i.bytes_received).sum(),
            active_circuits: instances.iter().map(|i| i.circuits).sum(),
            active_streams: instances.iter().map(|i| i.streams).sum(),
            circuits_built: self.builds.load(Ordering::Relaxed),
            circuit_build_failures: self.build_failures.load(Ordering::Relaxed),
            directory_downloads: self.directory.downloads.load(Ordering::Relaxed),
            directory_bytes: self.directory.download_bytes.load(Ordering::Relaxed),
            proxy_requests: self.requests.load(Ordering::Relaxed),
            connect_tunnels: self.connect_tunnels.load(Ordering::Relaxed),
        }
    }
    pub fn system(&self) -> SystemView {
        let instances: Vec<_> = lock(&self.instances).values().cloned().collect();
        let mut circuits = 0;
        let mut streams = 0;
        for i in &instances {
            let pool = lock(&i.pool);
            circuits += pool.len();
            streams += pool.iter().map(|c| c.stream_count()).sum::<usize>();
        }
        SystemView {
            name: "Veilpath",
            version: env!("CARGO_PKG_VERSION"),
            uptime_secs: self.started.elapsed().as_secs(),
            proxy_address: self.config.proxy_bind,
            api_address: self.config.api_bind,
            bootstrap: self.directory.status.borrow().clone(),
            instances: instances.len(),
            circuits,
            streams,
            proxy_requests: self.requests.load(Ordering::Relaxed),
            directory_timing: self.directory.timing.view(),
            directory_usable: self.directory.current().is_ok(),
            memory_lock: crate::memory::status(),
        }
    }
    fn instance(&self, id: InstanceId) -> Result<Arc<Instance>> {
        lock(&self.instances)
            .get(&id)
            .cloned()
            .ok_or(Error::UnknownInstance)
    }
    pub fn create(self: &Arc<Self>, config: InstanceConfig) -> Result<InstanceView> {
        config.validate()?;
        let id = InstanceId(self.next_instance.fetch_add(1, Ordering::Relaxed));
        let instance = Arc::new(Instance {
            generation: AtomicU64::new(0),
            id,
            config: Mutex::new(config),
            enabled: AtomicBool::new(true),
            guard: Mutex::new(None),
            pool: Mutex::new(Vec::new()),
            historical_sent: AtomicU64::new(0),
            historical_received: AtomicU64::new(0),
            build_limit: Arc::new(Semaphore::new(2)),
            changed: watch::channel(()).0,
            cancel: self.cancel.child_token(),
        });
        {
            let mut instances = lock(&self.instances);
            if instances.len() >= 100 {
                return Err(Error::Limit("instances"));
            }
            instances.insert(id, instance.clone());
        }
        self.emit(EventKind::InstanceCreated { instance: id });
        let app = self.clone();
        let maintenance = instance.clone();
        tokio::spawn(async move {
            let mut delay = 5;
            loop {
                tokio::select! {_=maintenance.cancel.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(delay))=>{}}
                if !maintenance.enabled.load(Ordering::Acquire) || app.directory.current().is_err()
                {
                    continue;
                }
                let cfg = lock(&maintenance.config).clone();
                let target = Target::new("example.com", 443);
                if let Ok(target) = target {
                    let ready = lock(&maintenance.pool)
                        .iter()
                        .filter(|c| c.accepts(&target, cfg.max_circuit_age_secs))
                        .count();
                    if ready < cfg.min_ready_circuits {
                        match app.additional(&maintenance, &target).await {
                            Ok(_) => delay = 30,
                            Err(_) => delay = relay::jitter(delay),
                        }
                    } else {
                        delay = 30;
                    }
                }
            }
        });
        Ok(self.instance_view(&instance))
    }
    fn instance_view(&self, i: &Instance) -> InstanceView {
        let config = lock(&i.config).clone();
        let pool = lock(&i.pool);
        InstanceView {
            id: i.id,
            config,
            enabled: i.enabled.load(Ordering::Acquire),
            guard: *lock(&i.guard),
            circuits: pool.iter().filter(|c| c.alive()).count(),
            streams: pool.iter().map(|c| c.stream_count()).sum(),
            bytes_sent: pool.iter().map(|c| c.bytes_sent()).sum::<u64>()
                + i.historical_sent.load(Ordering::Relaxed),
            bytes_received: pool.iter().map(|c| c.bytes_received()).sum::<u64>()
                + i.historical_received.load(Ordering::Relaxed),
        }
    }
    pub fn instances(&self) -> Vec<InstanceView> {
        let instances: Vec<_> = lock(&self.instances).values().cloned().collect();
        instances.iter().map(|i| self.instance_view(i)).collect()
    }
    pub fn get_instance(&self, id: InstanceId) -> Result<InstanceView> {
        Ok(self.instance_view(&*self.instance(id)?))
    }
    pub fn update(&self, id: InstanceId, config: InstanceConfig) -> Result<InstanceView> {
        self.change(id, |current| *current = config)
    }
    pub fn change(
        &self,
        id: InstanceId,
        edit: impl FnOnce(&mut InstanceConfig),
    ) -> Result<InstanceView> {
        let instance = self.instance(id)?;
        let mut current = lock(&instance.config);
        let mut config = current.clone();
        edit(&mut config);
        config.validate()?;
        // Old circuits drain; they never accept requests under a new policy.
        if current.entry != config.entry
            || current.exit != config.exit
            || current.max_streams_per_circuit != config.max_streams_per_circuit
        {
            instance.generation.fetch_add(1, Ordering::Release);
            for circuit in lock(&instance.pool).iter() {
                circuit.retire();
            }
        }
        if current.entry != config.entry {
            *lock(&instance.guard) = None;
        }
        *current = config;
        instance.changed.send_replace(());
        drop(current);
        self.emit(EventKind::InstanceUpdated { instance: id });
        Ok(self.instance_view(&instance))
    }
    pub fn set_entry(&self, id: InstanceId, entry: RelayChoice) -> Result<InstanceView> {
        self.change(id, |cfg| cfg.entry = entry)
    }
    pub fn set_exit(&self, id: InstanceId, exit: RelayChoice) -> Result<InstanceView> {
        self.change(id, |cfg| cfg.exit = exit)
    }
    pub fn set_enabled(&self, id: InstanceId, enabled: bool) -> Result<InstanceView> {
        let i = self.instance(id)?;
        let policy = lock(&i.config);
        i.enabled.store(enabled, Ordering::Release);
        if !enabled {
            i.generation.fetch_add(1, Ordering::Release);
            i.changed.send_replace(());
            for c in lock(&i.pool).iter() {
                c.close();
            }
            self.emit(EventKind::InstanceStopped { instance: id });
        }
        drop(policy);
        Ok(self.instance_view(&i))
    }
    pub fn delete(&self, id: InstanceId) -> Result<()> {
        let i = lock(&self.instances)
            .remove(&id)
            .ok_or(Error::UnknownInstance)?;
        i.cancel.cancel();
        self.emit(EventKind::InstanceDeleted { instance: id });
        Ok(())
    }
    pub fn circuits(&self) -> Vec<CircuitView> {
        let instances: Vec<_> = lock(&self.instances).values().cloned().collect();
        instances
            .iter()
            .flat_map(|i| lock(&i.pool).iter().map(|c| c.view()).collect::<Vec<_>>())
            .collect()
    }
    pub fn streams(&self) -> Vec<StreamView> {
        let instances: Vec<_> = lock(&self.instances).values().cloned().collect();
        instances
            .iter()
            .flat_map(|i| {
                lock(&i.pool)
                    .iter()
                    .flat_map(|c| c.stream_views())
                    .collect::<Vec<_>>()
            })
            .collect()
    }
    pub fn close_circuit(&self, id: CircuitId, retire: bool) -> Result<()> {
        let instances: Vec<_> = lock(&self.instances).values().cloned().collect();
        for instance in instances {
            for c in lock(&instance.pool).iter() {
                if c.id == id {
                    if retire {
                        c.retire();
                    } else {
                        c.close();
                    }
                    self.emit(EventKind::CircuitClosed { circuit: id });
                    return Ok(());
                }
            }
        }
        Err(Error::Invalid("unknown circuit"))
    }
    pub async fn build(self: &Arc<Self>, id: InstanceId, target: Target) -> Result<CircuitView> {
        let i = self.instance(id)?;
        Ok(self.additional(&i, &target).await?.view())
    }
    pub fn validate_route(&self, id: InstanceId, target: &Target) -> Result<Vec<Fingerprint>> {
        let i = self.instance(id)?;
        let cfg = lock(&i.config);
        let d = self.directory.current()?;
        let guard = if let Some(fp) = *lock(&i.guard) {
            d.relays
                .get(&fp)
                .filter(|r| r.guard())
                .cloned()
                .ok_or(Error::Route(
                    "session guard unavailable; no silent rotation",
                ))?
        } else {
            relay::select_guard(&d, &cfg.entry)?
        };
        Ok(relay::path(&d, guard, &cfg.exit, target)?
            .iter()
            .map(|r| r.fingerprint)
            .collect())
    }
    async fn additional(
        self: &Arc<Self>,
        i: &Instance,
        target: &Target,
    ) -> Result<Arc<CircuitHandle>> {
        let (handle, _) = self.schedule(i, target, Request::Additional)?;
        handle.wait_ready().await?;
        if !handle.suitable(target, lock(&i.config).max_circuit_age_secs) {
            handle.retire();
            return Err(Error::Stopped);
        }
        Ok(handle)
    }

    // The policy lock serializes route selection and publication. The handle is
    // visible (and counts toward the pool limit) before either semaphore wait.
    fn schedule(
        self: &Arc<Self>,
        i: &Instance,
        target: &Target,
        request: Request<'_>,
    ) -> Result<(Arc<CircuitHandle>, Option<StreamSlot>)> {
        let cfg = lock(&i.config);
        if !i.enabled.load(Ordering::Acquire) || i.cancel.is_cancelled() {
            return Err(Error::Stopped);
        }
        let (additional, hedge) = match request {
            Request::Additional => (true, None),
            Request::Stream { generation, hedge }
                if i.generation.load(Ordering::Acquire) == generation =>
            {
                (false, hedge)
            }
            Request::Stream { .. } => return Err(Error::Stopped),
        };
        if let Some(original) = hedge
            && !original.suitable(target, cfg.max_circuit_age_secs)
        {
            return Err(Error::Stopped);
        }
        let mut pool = lock(&i.pool);
        pool.retain(|c| {
            if c.created.elapsed().as_secs() >= cfg.max_circuit_age_secs {
                c.retire();
            }
            if c.alive() {
                return true;
            }
            i.historical_sent
                .fetch_add(c.bytes_sent(), Ordering::Relaxed);
            i.historical_received
                .fetch_add(c.bytes_received(), Ordering::Relaxed);
            false
        });
        if !additional {
            if let Some((c, slot)) = pool
                .iter()
                .filter(|c| c.accepts(target, cfg.max_circuit_age_secs))
                .find_map(|c| c.reserve().map(|slot| (c.clone(), slot)))
            {
                return Ok((c, Some(slot)));
            }
            let full = pool.len() >= cfg.max_circuits;
            let matches = |c: &&Arc<CircuitHandle>| {
                c.pending() && c.suitable(target, cfg.max_circuit_age_secs)
            };
            let independent = hedge.is_some() && !full && pool.iter().filter(matches).count() == 1;
            if hedge.is_some() && !independent {
                return Err(Error::Limit("parallel demand build"));
            }
            if !independent
                && let Some((c, slot)) = pool
                    .iter()
                    .filter(matches)
                    .filter(|c| c.demand || full)
                    .find_map(|c| c.reserve().map(|slot| (c.clone(), slot)))
            {
                return Ok((c, Some(slot)));
            }
        }
        if pool.len() >= cfg.max_circuits {
            if !additional
                && pool
                    .iter()
                    .any(|c| c.suitable(target, cfg.max_circuit_age_secs))
            {
                return Err(Error::Limit("instance stream capacity"));
            }
            return Err(Error::Limit("instance circuit pool"));
        }
        let selection_started = Instant::now();
        let directory = self.directory.current()?;
        let guard = if let Some(id) = *lock(&i.guard) {
            directory
                .relays
                .get(&id)
                .filter(|r| r.guard())
                .cloned()
                .ok_or(Error::Route(
                    "session guard unavailable; no silent rotation",
                ))?
        } else {
            relay::select_guard(&directory, &cfg.entry)?
        };
        *lock(&i.guard) = Some(guard.fingerprint);
        let path = relay::path(&directory, guard, &cfg.exit, target)?;
        let id = CircuitId(self.next_circuit.fetch_add(1, Ordering::Relaxed));
        let instance = i.id;
        let changed = i.changed.clone();
        let app = self.clone();
        self.emit(EventKind::CircuitBuildStarted {
            instance,
            circuit: id,
        });
        let handle = CircuitHandle::start(
            id,
            instance,
            path,
            cfg.max_streams_per_circuit,
            &i.cancel,
            BuildSchedule {
                changed: i.changed.clone(),
                instance: i.build_limit.clone(),
                process: self.build_limit.clone(),
                selection_started,
                demand: !additional,
            },
            move |ready| {
                app.emit(if ready {
                    EventKind::CircuitReady {
                        instance,
                        circuit: id,
                    }
                } else {
                    EventKind::CircuitFailed {
                        instance,
                        circuit: id,
                    }
                });
                changed.send_replace(());
            },
        );
        let slot = if additional { None } else { handle.reserve() };
        pool.push(handle.clone());
        Ok((handle, slot))
    }
    pub async fn open(self: &Arc<Self>, id: InstanceId, target: Target) -> Result<DuplexStream> {
        let i = self.instance(id)?;
        if !i.enabled.load(Ordering::Acquire) {
            return Err(Error::Stopped);
        }
        let permit = self
            .stream_limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Limit("global streams"))?;
        let mut updates = i.changed.subscribe();
        let generation = i.generation.load(Ordering::Acquire);
        let (mut circuit, mut slot) = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match self.schedule(
                    &i,
                    &target,
                    Request::Stream {
                        generation,
                        hedge: None,
                    },
                ) {
                    Err(Error::Directory(_)) => {
                        // Subscribe first, then recheck: publication may race the
                        // failed route lookup. A policy/stop signal also wakes us.
                        let mut progress = self.directory.status.subscribe();
                        if self.directory.current().is_err() {
                            tokio::select! {
                                _ = i.cancel.cancelled() => return Err(Error::Stopped),
                                _ = progress.changed() => {},
                                _ = updates.changed() => {},
                            }
                        }
                    }
                    Err(Error::Limit("instance stream capacity")) => tokio::select! {
                        _ = i.cancel.cancelled() => return Err(Error::Stopped),
                        _ = updates.changed() => {}
                    },
                    result => return result,
                }
            }
        })
        .await??;
        // One delayed second attempt, only for competing demand on the same
        // unfinished build. Never change guard, pins, or retry a failed build.
        let mut hedge_checked = false;
        loop {
            let remaining = Duration::from_millis(500).saturating_sub(circuit.created.elapsed());
            tokio::select! {
                biased;
                result = circuit.wait_ready() => { result?; break; }
                _ = i.cancel.cancelled() => return Err(Error::Stopped),
                _ = updates.changed() => {
                    let cfg = lock(&i.config);
                    if !i.enabled.load(Ordering::Acquire) || !circuit.suitable(&target,cfg.max_circuit_age_secs) {
                        return Err(Error::Stopped);
                    }
                    if let Some((ready, permit)) = lock(&i.pool).iter()
                        .filter(|c| c.id != circuit.id && c.accepts(&target,cfg.max_circuit_age_secs))
                        .find_map(|c| c.reserve().map(|permit|(c.clone(),permit))) {
                        circuit = ready;
                        slot = Some(permit);
                        break;
                    }
                }
                _ = tokio::time::sleep(remaining), if !hedge_checked => {
                    hedge_checked = true;
                    if circuit.shared_demand() {
                        // Keep our original reservation until the alternative is secured.
                        if let Ok((other, reserved)) = self.schedule(&i,&target,Request::Stream {generation, hedge: Some(&circuit)}) {
                            circuit = other;
                            slot = reserved;
                        }
                    }
                }
            }
        }
        if !circuit.suitable(&target, lock(&i.config).max_circuit_age_secs) {
            circuit.retire();
            return Err(Error::Stopped);
        }
        circuit
            .open(target, permit, slot.ok_or(Error::Limit("circuit streams"))?)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn stop_wakes_cold_request_and_releases_global_permit() {
        use clap::Parser;
        let cli =
            crate::config::Cli::try_parse_from(["veilpath", "--max-connections", "1"]).unwrap();
        let app = App::new(cli.validate().unwrap()).unwrap();
        let instance = app
            .create(InstanceConfig {
                min_ready_circuits: 0,
                ..Default::default()
            })
            .unwrap();
        let open = app.open(instance.id, Target::new("test.invalid", 443).unwrap());
        tokio::pin!(open);
        assert!(futures_util::poll!(&mut open).is_pending());
        assert_eq!(app.stream_limit.available_permits(), 0);
        app.set_enabled(instance.id, false).unwrap();
        assert!(matches!(open.await, Err(Error::Stopped)));
        assert_eq!(app.stream_limit.available_permits(), 1);
        assert!(app.circuits().is_empty());
        app.shutdown();
    }
}
