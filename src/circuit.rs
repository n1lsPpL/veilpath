//! A circuit task is the sole owner of its link, hop crypto, windows and stream IDs.
use crate::{
    cell::{self, Cell, PAYLOAD_LEN, RelayCommand as R, RelayMessage},
    crypto::{HopCrypto, Ntor},
    error::{BuildFailure, BuildFailureKind, Error, Result},
    flow::{CircuitFlow, StreamFlow},
    link::{self, Link},
    relay::{Relay, Target},
    types::{CircuitId, InstanceId, Reader},
};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    ConnectingEntry,
    CreatingFirstHop,
    ExtendingMiddle,
    ExtendingExit,
    Ready,
    Retiring,
    Closed,
    Failed,
}
#[derive(Clone, Debug, Serialize)]
pub struct StreamView {
    pub id: u16,
    pub instance_id: InstanceId,
    pub circuit_id: CircuitId,
    pub state: &'static str,
    pub port: u16,
    pub host: String,
    pub opened_at: i64,
    pub open_ms: Option<u64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct CircuitView {
    pub id: CircuitId,
    pub instance_id: InstanceId,
    pub state: CircuitState,
    pub path: Vec<RelayHop>,
    pub age_secs: u64,
    pub build_ms: u64,
    pub streams: usize,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub failure: Option<String>,
    pub build_failure: Option<BuildFailure>,
    pub phase: &'static str,
    pub phase_ms: BTreeMap<&'static str, u64>,
}
#[derive(Clone, Debug, Serialize)]
pub struct RelayHop {
    pub role: &'static str,
    pub nickname: String,
    pub fingerprint: crate::types::Fingerprint,
    pub address: std::net::SocketAddr,
}

pub struct StreamSlot {
    permit: Option<OwnedSemaphorePermit>,
    changed: watch::Sender<()>,
}
impl Drop for StreamSlot {
    fn drop(&mut self) {
        // Release before signalling. A waiter either sees the free permit or
        // has already subscribed and will observe the new watch version.
        drop(self.permit.take());
        if self.changed.receiver_count() > 0 {
            self.changed.send_replace(());
        }
    }
}
pub struct BuildSchedule {
    pub changed: watch::Sender<()>,
    pub instance: Arc<Semaphore>,
    pub process: Arc<Semaphore>,
    pub selection_started: Instant,
    pub demand: bool,
}

struct Timeline {
    phase: &'static str,
    since: Instant,
    durations: BTreeMap<&'static str, u64>,
}
impl Timeline {
    fn enter(&mut self, phase: &'static str) {
        self.durations
            .insert(self.phase, self.since.elapsed().as_millis() as u64);
        self.since = Instant::now();
        self.phase = phase;
    }
}
pub struct CircuitHandle {
    pub id: CircuitId,
    pub instance: InstanceId,
    pub route: [Arc<Relay>; 3],
    pub created: Instant,
    state: watch::Sender<CircuitState>,
    commands: mpsc::Sender<Command>,
    cancel: CancellationToken,
    retired: AtomicBool,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    build_ms: AtomicU64,
    streams: Mutex<BTreeMap<u16, StreamView>>,
    failure: Mutex<Option<String>>,
    slots: Arc<Semaphore>,
    changed: watch::Sender<()>,
    capacity: usize,
    pub demand: bool,
    timeline: Mutex<Timeline>,
    build_failure: Mutex<Option<BuildFailure>>,
    pumps: Arc<AtomicUsize>,
}
impl CircuitHandle {
    pub fn start(
        id: CircuitId,
        instance: InstanceId,
        route: [Arc<Relay>; 3],
        max_streams: usize,
        parent: &CancellationToken,
        schedule: BuildSchedule,
        on_build: impl FnOnce(bool) + Send + 'static,
    ) -> Arc<Self> {
        let (commands, rx) = mpsc::channel(128);
        let (state, _) = watch::channel(CircuitState::ConnectingEntry);
        let handle = Arc::new(Self {
            id,
            instance,
            route,
            created: schedule.selection_started,
            state,
            commands,
            cancel: parent.child_token(),
            retired: AtomicBool::new(false),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            build_ms: AtomicU64::new(0),
            streams: Mutex::new(BTreeMap::new()),
            failure: Mutex::new(None),
            capacity: max_streams,
            changed: schedule.changed,
            slots: Arc::new(Semaphore::new(max_streams)),
            demand: schedule.demand,
            timeline: Mutex::new(Timeline {
                phase: "path_selection",
                since: schedule.selection_started,
                durations: BTreeMap::new(),
            }),
            build_failure: Mutex::new(None),
            pumps: Arc::new(AtomicUsize::new(0)),
        });
        let task = handle.clone();
        lock(&handle.timeline).enter("queue");
        tokio::spawn(async move {
            let handshake = async {
                let admission = async {
                    let local = schedule
                        .instance
                        .acquire()
                        .await
                        .map_err(|_| Error::Closed)?;
                    let global = schedule
                        .process
                        .acquire()
                        .await
                        .map_err(|_| Error::Closed)?;
                    Ok::<_, Error>((local, global))
                };
                let _permits = tokio::time::timeout(Duration::from_secs(60), admission).await??;
                tokio::time::timeout(Duration::from_secs(60), build(&task)).await?
            };
            let result = tokio::select! {
                biased;
                _ = task.cancel.cancelled() => Err(Error::Stopped),
                result = handshake => result,
            };
            let result = match result {
                Ok(engine)
                    if !task.retired.load(Ordering::Acquire) && !task.cancel.is_cancelled() =>
                {
                    task.build_ms
                        .store(task.created.elapsed().as_millis() as u64, Ordering::Relaxed);
                    lock(&task.timeline).enter("ready");
                    task.state.send_replace(CircuitState::Ready);
                    on_build(true);
                    run(task.clone(), rx, engine).await
                }
                other => {
                    let error = other.err().unwrap_or(Error::Stopped);
                    let failure = task.record_failure(&error);
                    *lock(&task.build_failure) = Some(failure.clone());
                    *lock(&task.failure) = Some(failure.to_string());
                    task.state.send_replace(CircuitState::Failed);
                    on_build(false);
                    task.cancel.cancel();
                    return;
                }
            };
            match result {
                Ok(()) => {
                    task.state.send_replace(CircuitState::Closed);
                }
                Err(e) => {
                    *lock(&task.failure) = Some(e.to_string());
                    task.state.send_replace(CircuitState::Failed);
                    tracing::debug!(instance=task.instance.0,circuit=task.id.0,error=%e,"circuit failed");
                }
            }
            task.cancel.cancel();
            lock(&task.streams).clear();
            task.changed.send_replace(());
        });
        handle
    }
    pub async fn wait_ready(&self) -> Result<()> {
        let mut status = self.state.subscribe();
        loop {
            let state = *status.borrow_and_update();
            match state {
                CircuitState::Ready if self.available() => return Ok(()),
                CircuitState::Failed => {
                    return Err(lock(&self.build_failure)
                        .clone()
                        .map_or(Error::Closed, Error::Build));
                }
                CircuitState::Closed | CircuitState::Retiring | CircuitState::Ready => {
                    return Err(Error::Stopped);
                }
                _ => {}
            }
            status.changed().await.map_err(|_| Error::Closed)?;
        }
    }
    fn record_failure(&self, error: &Error) -> BuildFailure {
        let mut timeline = lock(&self.timeline);
        let phase_ms = timeline.since.elapsed().as_millis() as u64;
        let phase = timeline.phase;
        timeline.durations.insert(phase, phase_ms);
        let elapsed_ms = self.created.elapsed().as_millis() as u64;
        self.build_ms.store(elapsed_ms, Ordering::Relaxed);
        let kind = match error {
            Error::Timeout => BuildFailureKind::Timeout,
            Error::Destroy(_) => BuildFailureKind::RelayDestroy,
            Error::Authentication(_) => BuildFailureKind::Authentication,
            Error::Io(_) => BuildFailureKind::Io,
            Error::Stopped => BuildFailureKind::Stopped,
            Error::Closed => BuildFailureKind::Closed,
            _ => BuildFailureKind::Protocol,
        };
        BuildFailure {
            kind,
            phase,
            elapsed_ms,
            phase_ms,
            detail: error.to_string(),
        }
    }
    fn available(&self) -> bool {
        !self.cancel.is_cancelled() && !self.retired.load(Ordering::Acquire)
    }
    pub fn pending(&self) -> bool {
        matches!(
            *self.state.borrow(),
            CircuitState::ConnectingEntry
                | CircuitState::CreatingFirstHop
                | CircuitState::ExtendingMiddle
                | CircuitState::ExtendingExit
        )
    }
    pub fn suitable(&self, target: &Target, max_age: u64) -> bool {
        self.available()
            && self.created.elapsed().as_secs() < max_age
            && self.route[2].exit(target.port, target.ipv6)
    }
    pub fn accepts(&self, target: &Target, max_age: u64) -> bool {
        *self.state.borrow() == CircuitState::Ready
            && self.suitable(target, max_age)
            && self.slots.available_permits() > 0
    }
    pub fn shared_demand(&self) -> bool {
        self.demand && self.pending() && self.capacity - self.slots.available_permits() > 1
    }
    pub fn reserve(&self) -> Option<StreamSlot> {
        self.slots
            .clone()
            .try_acquire_owned()
            .ok()
            .map(|permit| StreamSlot {
                permit: Some(permit),
                changed: self.changed.clone(),
            })
    }
    pub fn alive(&self) -> bool {
        !matches!(
            *self.state.borrow(),
            CircuitState::Closed | CircuitState::Failed
        )
    }
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        if self.pending() {
            self.close();
        }
        if *self.state.borrow() == CircuitState::Ready {
            self.state.send_replace(CircuitState::Retiring);
        }
    }
    pub fn close(&self) {
        self.cancel.cancel();
    }
    pub fn stream_count(&self) -> usize {
        lock(&self.streams).len()
    }
    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed)
    }
    pub fn bytes_received(&self) -> u64 {
        self.bytes_received.load(Ordering::Relaxed)
    }
    pub fn stream_views(&self) -> Vec<StreamView> {
        lock(&self.streams).values().cloned().collect()
    }
    pub fn view(&self) -> CircuitView {
        let (phase, phase_ms) = {
            let timeline = lock(&self.timeline);
            let mut times = timeline.durations.clone();
            if self.pending() && !times.contains_key(timeline.phase) {
                times.insert(timeline.phase, timeline.since.elapsed().as_millis() as u64);
            }
            (timeline.phase, times)
        };
        CircuitView {
            phase,
            phase_ms,
            build_failure: lock(&self.build_failure).clone(),
            id: self.id,
            instance_id: self.instance,
            state: *self.state.borrow(),
            path: self
                .route
                .iter()
                .zip(["entry", "middle", "exit"])
                .map(|(r, role)| RelayHop {
                    role,
                    nickname: r.nickname.clone(),
                    fingerprint: r.fingerprint,
                    address: r.address,
                })
                .collect(),
            age_secs: self.created.elapsed().as_secs(),
            build_ms: self.build_ms.load(Ordering::Relaxed),
            streams: lock(&self.streams).len(),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            failure: lock(&self.failure).clone(),
        }
    }
    pub async fn open(
        &self,
        target: Target,
        permit: OwnedSemaphorePermit,
        slot: StreamSlot,
    ) -> Result<DuplexStream> {
        if self.retired.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::Open {
                target,
                reply,
                permit,
                slot,
            })
            .await
            .map_err(|_| Error::Closed)?;
        tokio::time::timeout(Duration::from_secs(30), rx)
            .await?
            .map_err(|_| Error::Closed)?
    }
}
pub fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

enum Command {
    Open {
        target: Target,
        reply: oneshot::Sender<Result<DuplexStream>>,
        permit: OwnedSemaphorePermit,
        slot: StreamSlot,
    },
    Data {
        id: u16,
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    Drained(u16),
    Close(u16),
}
enum Output {
    Data(Vec<u8>),
    End,
}
struct StreamPermits {
    _global: OwnedSemaphorePermit,
    _slot: StreamSlot,
}
struct StreamState {
    _permits: Arc<StreamPermits>,
    flow: StreamFlow,
    opening: Option<oneshot::Sender<Result<DuplexStream>>>,
    local: Option<DuplexStream>,
    output: mpsc::Sender<Output>,
    pending: Option<(Vec<u8>, oneshot::Sender<Result<()>>)>,
    opened: Instant,
    cancel: CancellationToken,
}
struct Engine {
    link: Link,
    circuit: u32,
    hops: Vec<crate::memory::Locked<HopCrypto>>,
    flow: CircuitFlow,
    streams: BTreeMap<u16, StreamState>,
    half_closed: BTreeMap<u16, HalfClosed>,
    next_stream: u32,
}
// connection_half_edge_* in connection_edge.c: late cells consume remaining
// credits; END removes the half-stream. IDs are never reused.
struct HalfClosed {
    data: u16,
    sendmes: u16,
    connected: bool,
}
impl HalfClosed {
    fn accept(&mut self, command: R) -> Result<()> {
        let credit = match command {
            R::Data => &mut self.data,
            R::Sendme => &mut self.sendmes,
            R::Connected if self.connected => {
                self.connected = false;
                return Ok(());
            }
            R::End => return Ok(()),
            _ => return Err(Error::Protocol("unexpected half-closed stream cell")),
        };
        *credit = credit
            .checked_sub(1)
            .ok_or(Error::Protocol("half-closed stream credit exhausted"))?;
        Ok(())
    }
}
impl Engine {
    async fn send(
        &mut self,
        hop: usize,
        command: R,
        stream: u16,
        body: &[u8],
        early: bool,
    ) -> Result<[u8; 20]> {
        let mut payload = RelayMessage {
            command,
            stream,
            body,
        }
        .encode()?;
        let crypto = self
            .hops
            .get_mut(hop)
            .ok_or(Error::Protocol("unopened target hop"))?;
        let tag = crypto.originate(&mut payload);
        for crypto in self.hops[..=hop].iter_mut().rev() {
            crypto.encrypt(&mut payload);
        }
        // Any failure after crypto advancement is fatal; no cipher rollback/replay.
        tokio::time::timeout(
            Duration::from_secs(30),
            self.link.send(Cell {
                circuit: self.circuit,
                command: if early {
                    cell::RELAY_EARLY
                } else {
                    cell::RELAY
                },
                payload: payload.to_vec(),
            }),
        )
        .await??;
        Ok(tag)
    }
    fn decrypt(&mut self, cell: Cell) -> Result<(usize, [u8; PAYLOAD_LEN], [u8; 20])> {
        if cell.circuit != self.circuit {
            return Err(Error::Protocol("circuit ID mismatch"));
        }
        if cell.command == cell::DESTROY {
            return Err(Error::Destroy(cell.payload.first().copied().unwrap_or(0)));
        }
        if cell.command != cell::RELAY {
            return Err(Error::Protocol("unexpected circuit cell"));
        }
        let mut payload: [u8; PAYLOAD_LEN] = cell
            .payload
            .try_into()
            .map_err(|_| Error::Invalid("relay cell size"))?;
        for (i, crypto) in self.hops.iter_mut().enumerate() {
            if let Some(tag) = crypto.decrypt(&mut payload) {
                return Ok((i, payload, tag));
            }
        }
        Err(Error::Authentication("unrecognized relay digest"))
    }
    async fn next_circuit_cell(&mut self) -> Result<Cell> {
        loop {
            let cell = self.link.next().await.ok_or(Error::Closed)??;
            if matches!(cell.command, 0 | 128) && cell.circuit == 0 {
                continue;
            }
            return Ok(cell);
        }
    }
}

async fn build(handle: &CircuitHandle) -> Result<Engine> {
    let link = link::connect_traced(&handle.route[0], |phase| {
        lock(&handle.timeline).enter(phase)
    })
    .await?;
    let mut engine = Engine {
        link,
        circuit: rand::rngs::OsRng.gen_range(0x80000000..=u32::MAX),
        hops: Vec::with_capacity(3),
        flow: CircuitFlow::default(),
        streams: BTreeMap::new(),
        half_closed: BTreeMap::new(),
        next_stream: 1,
    };
    for (index, relay) in handle.route.iter().enumerate() {
        lock(&handle.timeline).enter(["first_hop", "middle", "exit"][index]);
        handle.state.send_replace(
            [
                CircuitState::CreatingFirstHop,
                CircuitState::ExtendingMiddle,
                CircuitState::ExtendingExit,
            ][index],
        );
        let descriptor = relay
            .descriptor
            .as_ref()
            .ok_or(Error::Route("descriptor missing"))?;
        let (handshake, hello) = Ntor::start(relay.fingerprint.0, descriptor.ntor_key);
        let mut create = vec![0, 2];
        create.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        create.extend_from_slice(&hello);
        let response = if index == 0 {
            engine
                .link
                .send(Cell::fixed(engine.circuit, cell::CREATE2, &create)?)
                .await?;
            let reply = engine.next_circuit_cell().await?;
            if reply.circuit != engine.circuit || reply.command != cell::CREATED2 {
                return Err(if reply.command == cell::DESTROY {
                    Error::Destroy(reply.payload[0])
                } else {
                    Error::Protocol("expected CREATED2")
                });
            }
            cell::created2(&reply.payload, true)?.to_vec()
        } else {
            // Canonical order from onion.c: IPv4, RSA identity, Ed25519 identity.
            let std::net::IpAddr::V4(ip) = relay.address.ip() else {
                return Err(Error::Route("extension needs IPv4 OR address"));
            };
            let mut body = vec![3, 0, 6];
            body.extend_from_slice(&ip.octets());
            body.extend_from_slice(&relay.address.port().to_be_bytes());
            body.extend_from_slice(&[2, 20]);
            body.extend_from_slice(&relay.fingerprint.0);
            body.extend_from_slice(&[3, 32]);
            body.extend_from_slice(&descriptor.ed25519);
            body.extend_from_slice(&create);
            // Exactly two extensions: safely below the eight-cell RELAY_EARLY budget.
            engine.send(index - 1, R::Extend2, 0, &body, true).await?;
            loop {
                let cell = engine.next_circuit_cell().await?;
                let (hop, payload, _) = engine.decrypt(cell)?;
                let msg = RelayMessage::decode(&payload)?;
                if msg.command == R::Drop && msg.stream == 0 {
                    continue;
                }
                if msg.command == R::Truncated {
                    return Err(Error::Destroy(msg.body.first().copied().unwrap_or(0)));
                }
                if hop != index - 1 || msg.stream != 0 || msg.command != R::Extended2 {
                    return Err(Error::Protocol("unexpected EXTENDED2"));
                }
                break cell::created2(msg.body, false)?.to_vec();
            }
        };
        engine.hops.push(crate::memory::Locked::new(HopCrypto::new(
            &*handshake.finish(&response)?,
        )));
    }
    Ok(engine)
}

async fn run(
    handle: Arc<CircuitHandle>,
    mut rx: mpsc::Receiver<Command>,
    mut engine: Engine,
) -> Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut last_activity = Instant::now();
    loop {
        tokio::select! {
            _=handle.cancel.cancelled()=>break,
            item=engine.link.next()=>{
                let cell=item.ok_or(Error::Closed)??;
                if matches!(cell.command,0|128)&&cell.circuit==0{continue;}
                last_activity=Instant::now();
                receive(&handle,&mut engine,cell).await?;
            },
            command=rx.recv()=>{match command{Some(command)=>dispatch(&handle,&mut engine,command).await?,None=>break,}},
            _=tick.tick()=>{
                let expired:Vec<_>=engine.streams.iter().filter(|(_,s)|s.opening.as_ref().is_some_and(|r|r.is_closed()||s.opened.elapsed()>Duration::from_secs(25))||s.cancel.is_cancelled()).map(|(id,_)|*id).collect();
                for id in expired{close_stream(&handle,&mut engine,id,7).await?;}
                if handle.retired.load(Ordering::Acquire)&&engine.streams.is_empty()&&handle.pumps.load(Ordering::Acquire)==0{break;}
                if last_activity.elapsed()>Duration::from_secs(300){engine.link.send(Cell::fixed(0,0,&[])?).await?;last_activity=Instant::now();}
            }
        }
        flush_pending(&handle, &mut engine).await?;
    }
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        engine
            .link
            .send(Cell::fixed(engine.circuit, cell::DESTROY, &[3])?),
    )
    .await;
    for (_, stream) in engine.streams {
        stream.cancel.cancel();
    }
    Ok(())
}
async fn dispatch(handle: &Arc<CircuitHandle>, e: &mut Engine, command: Command) -> Result<()> {
    match command {
        Command::Open {
            target,
            reply,
            permit,
            slot,
        } => {
            if handle.retired.load(Ordering::Acquire)
                || handle.cancel.is_cancelled()
                || reply.is_closed()
                || e.next_stream > u16::MAX as u32
                || !handle.route[2].exit(target.port, target.ipv6)
            {
                let _ = reply.send(Err(Error::Limit("circuit streams or exit policy")));
                return Ok(());
            }
            let id = e.next_stream as u16;
            e.next_stream += 1; // Never reused on this circuit.
            let (local, remote) = tokio::io::duplex(32 * 1024);
            let (output, out_rx) = mpsc::channel(501);
            let cancel = handle.cancel.child_token();
            let permits = Arc::new(StreamPermits {
                _global: permit,
                _slot: slot,
            });
            e.streams.insert(
                id,
                StreamState {
                    _permits: permits.clone(),
                    flow: StreamFlow::default(),
                    opening: Some(reply),
                    local: Some(local),
                    output,
                    pending: None,
                    opened: Instant::now(),
                    cancel: cancel.clone(),
                },
            );
            lock(&handle.streams).insert(
                id,
                StreamView {
                    id,
                    instance_id: handle.instance,
                    circuit_id: handle.id,
                    state: "opening",
                    port: target.port,
                    host: target.host.clone(),
                    open_ms: None,
                    opened_at: chrono::Utc::now().timestamp(),
                    bytes_sent: 0,
                    bytes_received: 0,
                },
            );
            spawn_stream_pump(
                id,
                remote,
                out_rx,
                handle.commands.clone(),
                cancel,
                permits,
                handle.pumps.clone(),
            );
            e.send(2, R::Begin, id, &target.begin(), false).await?;
        }
        Command::Data { id, bytes, reply } => {
            if let Some(s) = e.streams.get_mut(&id) {
                if s.opening.is_some() || s.pending.is_some() || bytes.len() > cell::RELAY_DATA_LEN
                {
                    return Err(Error::Protocol("stream writer state"));
                }
                s.pending = Some((bytes, reply));
            } else {
                let _ = reply.send(Err(Error::Closed));
            }
        }
        Command::Drained(id) => {
            if let Some(s) = e.streams.get_mut(&id)
                && s.flow.drained()
            {
                e.send(2, R::Sendme, id, &[], false).await?;
            }
        }
        Command::Close(id) => {
            close_stream(handle, e, id, 6).await?;
        }
    }
    Ok(())
}
async fn flush_pending(handle: &CircuitHandle, e: &mut Engine) -> Result<()> {
    let ids: Vec<_> = e
        .streams
        .iter()
        .filter(|(_, s)| s.pending.is_some() && s.flow.package > 0)
        .map(|(id, _)| *id)
        .collect();
    for id in ids {
        if e.flow.package == 0 {
            break;
        }
        let Some((bytes, reply)) = e.streams.get_mut(&id).and_then(|s| s.pending.take()) else {
            continue;
        };
        let tag = e.send(2, R::Data, id, &bytes, false).await?;
        e.flow.sent(tag)?;
        if let Some(s) = e.streams.get_mut(&id) {
            s.flow.sent()?;
        }
        handle
            .bytes_sent
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        if let Some(view) = lock(&handle.streams).get_mut(&id) {
            view.bytes_sent += bytes.len() as u64;
        }
        let _ = reply.send(Ok(()));
    }
    Ok(())
}
async fn receive(handle: &CircuitHandle, e: &mut Engine, cell: Cell) -> Result<()> {
    let (hop, payload, tag) = e.decrypt(cell)?;
    let msg = RelayMessage::decode(&payload)?;
    if msg.command == R::Drop && msg.stream == 0 {
        return Ok(());
    }
    if msg.command == R::Truncated {
        return Err(Error::Destroy(msg.body.first().copied().unwrap_or(0)));
    }
    if hop != 2 {
        return Err(Error::Protocol("stream/control response from non-exit hop"));
    }
    if msg.command == R::Sendme && msg.stream == 0 {
        return e.flow.acknowledge(msg.body);
    }
    if msg.stream == 0 {
        return Err(Error::Protocol("zero stream ID"));
    }
    if msg.command == R::Data
        && let Some(body) = e.flow.received(tag)?
    {
        e.send(2, R::Sendme, 0, &body, false).await?;
    }
    let Some(s) = e.streams.get_mut(&msg.stream) else {
        if let Some(half) = e.half_closed.get_mut(&msg.stream) {
            half.accept(msg.command)?;
            if msg.command == R::End {
                e.half_closed.remove(&msg.stream);
            }
            return Ok(());
        }
        return Err(Error::Protocol("unknown stream ID"));
    };
    match msg.command {
        R::Connected => {
            validate_connected(msg.body)?;
            let reply = s
                .opening
                .take()
                .ok_or(Error::Protocol("duplicate CONNECTED"))?;
            let local = s
                .local
                .take()
                .ok_or(Error::Protocol("missing local stream"))?;
            if reply.send(Ok(local)).is_err() {
                s.cancel.cancel();
            }
            if let Some(view) = lock(&handle.streams).get_mut(&msg.stream) {
                view.state = "open";
                view.open_ms = Some(s.opened.elapsed().as_millis() as u64);
            }
        }
        R::Data => {
            if s.opening.is_some() {
                return Err(Error::Protocol("DATA before CONNECTED"));
            }
            s.flow.received()?;
            s.output
                .try_send(Output::Data(msg.body.to_vec()))
                .map_err(|_| Error::Limit("stream receive queue"))?;
            handle
                .bytes_received
                .fetch_add(msg.body.len() as u64, Ordering::Relaxed);
            if let Some(view) = lock(&handle.streams).get_mut(&msg.stream) {
                view.bytes_received += msg.body.len() as u64;
            }
        }
        R::Sendme => {
            s.flow.acknowledge(msg.body)?;
        }
        R::End => {
            let reason = *msg.body.first().ok_or(Error::Invalid("empty END"))?;
            if let Some(reply) = s.opening.take() {
                let _ = reply.send(Err(Error::StreamEnd(reason)));
            }
            if let Some((_, reply)) = s.pending.take() {
                let _ = reply.send(Err(Error::StreamEnd(reason)));
            }
            let _ = s.output.try_send(Output::End);
            // Output sender drops, but the pump drains previously queued DATA first.
            e.streams.remove(&msg.stream);
            lock(&handle.streams).remove(&msg.stream);
        }
        _ => return Err(Error::Protocol("unexpected stream relay message")),
    }
    Ok(())
}
fn validate_connected(body: &[u8]) -> Result<()> {
    if body.len() == 8 && body[..4] != [0; 4] {
        return Ok(());
    }
    if body.len() == 25 && body[..5] == [0, 0, 0, 0, 6] {
        return Ok(());
    }
    Err(Error::Invalid("CONNECTED address/TTL"))
}
async fn close_stream(handle: &CircuitHandle, e: &mut Engine, id: u16, reason: u8) -> Result<()> {
    if let Some(mut s) = e.streams.remove(&id) {
        if e.half_closed.len() >= 1024 {
            return Err(Error::Limit("half-closed streams"));
        }
        e.half_closed.insert(
            id,
            HalfClosed {
                data: s.flow.deliver,
                sendmes: (crate::flow::STREAM_WINDOW - s.flow.package)
                    / crate::flow::STREAM_INCREMENT,
                connected: s.opening.is_some(),
            },
        );
        if let Some(reply) = s.opening.take() {
            let _ = reply.send(Err(Error::Timeout));
        }
        if let Some((_, reply)) = s.pending.take() {
            let _ = reply.send(Err(Error::Closed));
        }
        // Dropping the sender closes the pump after its queued response bytes drain.
        lock(&handle.streams).remove(&id);
        e.send(2, R::End, id, &[reason], false).await?;
    }
    Ok(())
}
fn spawn_stream_pump(
    id: u16,
    remote: DuplexStream,
    mut output: mpsc::Receiver<Output>,
    commands: mpsc::Sender<Command>,
    cancel: CancellationToken,
    permits: Arc<StreamPermits>,
    pumps: Arc<AtomicUsize>,
) {
    struct PumpGuard(Arc<AtomicUsize>);
    impl Drop for PumpGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }
    pumps.fetch_add(1, Ordering::Relaxed);
    let guard = PumpGuard(pumps);
    tokio::spawn(async move {
        let _guard = guard;
        let _permits = permits;
        let (mut read, mut write) = tokio::io::split(remote);
        let input = async {
            let mut buf = [0; cell::RELAY_DATA_LEN];
            loop {
                let n = read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let (reply, rx) = oneshot::channel();
                commands
                    .send(Command::Data {
                        id,
                        bytes: buf[..n].to_vec(),
                        reply,
                    })
                    .await
                    .map_err(|_| Error::Closed)?;
                rx.await.map_err(|_| Error::Closed)??;
            }
            Ok::<_, Error>(())
        };
        let outbound = async {
            while let Some(packet) = output.recv().await {
                match packet {
                    Output::Data(bytes) => {
                        tokio::time::timeout(Duration::from_secs(300), write.write_all(&bytes))
                            .await??;
                        commands
                            .send(Command::Drained(id))
                            .await
                            .map_err(|_| Error::Closed)?;
                    }
                    Output::End => break,
                }
            }
            write.shutdown().await?;
            Ok::<_, Error>(())
        };
        tokio::pin!(outbound);
        tokio::select! {
            _=cancel.cancelled()=>{},
            _=input=>{
                // A remote END may reject an outstanding write while response DATA
                // is still queued. Never let the writer race discard that DATA.
                let _ = commands.send(Command::Close(id)).await;
                tokio::select! {_=cancel.cancelled()=>{},_=&mut outbound=>{}}
            },
            _=&mut outbound=>{}
        }
        cancel.cancel();
        let _ = commands.send(Command::Close(id)).await;
    });
}

#[derive(Debug, Serialize)]
pub struct ResolvedAnswer {
    pub kind: u8,
    pub value: String,
    pub ttl: u32,
}
/// Transactional parser; unknown answer types are skipped, never interpreted.
pub fn parse_resolved(body: &[u8]) -> Result<Vec<ResolvedAnswer>> {
    let mut r = Reader::new(body);
    let mut out = Vec::new();
    while r.remaining() > 0 {
        let kind = r.u8()?;
        let len = r.u8()? as usize;
        let value = r.take(len)?;
        let ttl = r.u32()?;
        let value = match kind {
            4 => std::net::Ipv4Addr::from(
                <[u8; 4]>::try_from(value).map_err(|_| Error::Invalid("resolved IPv4"))?,
            )
            .to_string(),
            6 => std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(value).map_err(|_| Error::Invalid("resolved IPv6"))?,
            )
            .to_string(),
            0 => {
                if value.is_empty() {
                    return Err(Error::Invalid("resolved hostname"));
                }
                std::str::from_utf8(value)
                    .map_err(|_| Error::Invalid("resolved hostname"))?
                    .into()
            }
            0xf0 | 0xf1 => continue,
            _ => continue,
        };
        out.push(ResolvedAnswer { kind, value, ttl });
    }
    if out.is_empty() {
        return Err(Error::StreamEnd(2));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn half_closed_cells_have_finite_credits() {
        let mut half = HalfClosed {
            data: 2,
            sendmes: 1,
            connected: true,
        };
        assert!(half.accept(R::Connected).is_ok());
        assert!(half.accept(R::Connected).is_err());
        assert!(half.accept(R::Sendme).is_ok());
        assert!(half.accept(R::Sendme).is_err());
        assert!(half.accept(R::Data).is_ok());
        assert!(half.accept(R::Data).is_ok());
        assert!(half.accept(R::Data).is_err());
    }
    #[tokio::test]
    async fn cancelled_reservation_releases_capacity_before_wakeup() {
        let slots = Arc::new(Semaphore::new(1));
        let (changed, mut waiting) = watch::channel(());
        let slot = StreamSlot {
            permit: Some(slots.clone().try_acquire_owned().unwrap()),
            changed,
        };
        assert!(slots.clone().try_acquire_owned().is_err());
        drop(slot);
        waiting.changed().await.unwrap();
        assert!(slots.try_acquire_owned().is_ok());
    }
    #[tokio::test]
    async fn remote_end_drains_response_despite_rejected_pending_write() {
        let limit = Arc::new(tokio::sync::Semaphore::new(1));
        let local = Arc::new(Semaphore::new(1));
        let slot = StreamSlot {
            permit: Some(local.clone().try_acquire_owned().unwrap()),
            changed: watch::channel(()).0,
        };
        let permits = Arc::new(StreamPermits {
            _global: limit.clone().try_acquire_owned().unwrap(),
            _slot: slot,
        });
        let (mut client, remote) = tokio::io::duplex(64);
        let (commands, mut command_rx) = mpsc::channel(128);
        let (output, output_rx) = mpsc::channel(501);
        spawn_stream_pump(
            1,
            remote,
            output_rx,
            commands,
            CancellationToken::new(),
            permits,
            Arc::new(AtomicUsize::new(0)),
        );
        client.write_all(b"request").await.unwrap();
        let Some(Command::Data { reply, .. }) = command_rx.recv().await else {
            panic!("expected DATA")
        };
        let expected = vec![42; 498 * 100];
        for packet in expected.chunks(498) {
            output.send(Output::Data(packet.to_vec())).await.unwrap();
        }
        output.send(Output::End).await.unwrap();
        drop(output);
        reply.send(Err(Error::Closed)).unwrap();
        assert_eq!(local.available_permits(), 0);
        assert_eq!(limit.available_permits(), 0);
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, expected);
    }
    #[test]
    fn resolve_is_transactional() {
        let mut b = vec![4, 4, 1, 2, 3, 4, 0, 0, 0, 60];
        assert_eq!(parse_resolved(&b).unwrap()[0].value, "1.2.3.4");
        b.extend_from_slice(&[6, 16, 0]);
        assert!(parse_resolved(&b).is_err());
    }
    #[test]
    fn connected_lengths() {
        assert!(validate_connected(&[1, 2, 3, 4, 0, 0, 0, 60]).is_ok());
        assert!(validate_connected(&[0; 8]).is_err());
        assert!(validate_connected(&[]).is_err());
    }
}
