//! Helpers for the client ↔ `MemoryServer` integration tests (`tests/client_*.rs`).
//!
//! Included with `#[path = "common/memory.rs"] mod memory;` so that the live-server tests do not compile it.
#![allow(dead_code, unreachable_pub)]

use simsmb::testing::{Fault, MemoryServer, MemoryTransport, ShareConfig};
use simsmb::{Client, ClientConfig, Credentials, Error, FixedEnvironment, NtStatus, Result, Transport};
use std::future::Future;
use std::io;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

pub type Shared = Arc<Mutex<MemoryServer>>;
pub type TestClient = Client<TestTransport, FixedEnvironment>;

pub const USER: &str = "alice";
pub const PASSWORD: &str = "pw";
pub const SHARE: &str = "data";

/// Run a future that never needs to wait: every `MemoryTransport` operation is ready immediately, so a pending
/// future means the client would hang.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("future is pending: the client would hang"),
    }
}

/// The client's deterministic environment.
pub fn env() -> FixedEnvironment {
    env_seed(7)
}

pub fn env_seed(seed: u64) -> FixedEnvironment {
    FixedEnvironment::new(seed, SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}

/// A server with user `alice`/`pw` and the writable disk share `data`.
pub fn server() -> MemoryServer {
    MemoryServer::new().with_user(Credentials::new(USER, PASSWORD)).with_share(ShareConfig::disk(SHARE))
}

pub fn config() -> ClientConfig {
    ClientConfig::new("mem", Credentials::new(USER, PASSWORD))
}

pub fn lock(server: &Shared) -> MutexGuard<'_, MemoryServer> {
    server.lock().unwrap()
}

/// Every message the client sent and received, in order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Wire {
    pub sent: Vec<Vec<u8>>,
    pub received: Vec<Vec<u8>>,
}

/// Schedules faults relative to the requests a [`TestTransport`] sends; cloneable so that a test can keep a handle
/// after the transport moved into a client.
#[derive(Debug, Clone, Default)]
pub struct Hooks(Arc<Mutex<HookState>>);

#[derive(Debug, Default)]
struct HookState {
    sends: usize,
    pending: Vec<(usize, Fault)>,
}

impl Hooks {
    /// Inject `fault` just before request number `index` (0 = NEGOTIATE) is handled.
    pub fn at(&self, index: usize, fault: Fault) {
        self.0.lock().unwrap().pending.push((index, fault));
    }

    /// Inject `fault` just before the `k`-th request from now (0 = the next one).
    pub fn after(&self, k: usize, fault: Fault) {
        let mut state = self.0.lock().unwrap();
        let index = state.sends + k;
        state.pending.push((index, fault));
    }

    /// Requests sent so far.
    pub fn sends(&self) -> usize {
        self.0.lock().unwrap().sends
    }
}

/// A `MemoryTransport` that records the traffic and can inject faults right before chosen requests reach the server.
#[derive(Debug)]
pub struct TestTransport {
    inner: MemoryTransport,
    pub wire: Arc<Mutex<Wire>>,
    pub hooks: Hooks,
}

impl TestTransport {
    pub fn new(server: &Shared) -> Self {
        Self { inner: MemoryServer::connect(server), wire: Arc::default(), hooks: Hooks::default() }
    }

    /// Inject `fault` just before request number `index` (0 = NEGOTIATE) is handled.
    pub fn with_fault_at(self, index: usize, fault: Fault) -> Self {
        self.hooks.at(index, fault);
        self
    }

    pub fn memory(&self) -> &MemoryTransport {
        &self.inner
    }

    pub fn sends(&self) -> usize {
        self.hooks.sends()
    }
}

impl Transport for TestTransport {
    async fn send(&mut self, message: Vec<u8>) -> io::Result<()> {
        let due: Vec<Fault> = {
            let mut state = self.hooks.0.lock().unwrap();
            let now = state.sends;
            state.sends += 1;
            let due = state.pending.iter().filter(|(i, _)| *i == now).map(|(_, f)| *f).collect();
            state.pending.retain(|(i, _)| *i != now);
            due
        };
        for fault in due {
            self.inner.server().lock().unwrap().inject(fault);
        }
        self.wire.lock().unwrap().sent.push(message.clone());
        self.inner.send_now(&message)
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        let message = self.inner.receive_now()?;
        self.wire.lock().unwrap().received.push(message.clone());
        Ok(message)
    }
}

pub fn try_connect_with(transport: TestTransport, config: ClientConfig) -> Result<TestClient> {
    block_on(Client::connect(config, transport, env()))
}

pub fn try_connect(server: &Shared, config: ClientConfig) -> Result<TestClient> {
    try_connect_with(TestTransport::new(server), config)
}

pub fn connect(server: &Shared, config: ClientConfig) -> TestClient {
    try_connect(server, config).unwrap_or_else(|e| panic!("connect: {e}"))
}

/// Short name of an error variant, for table-driven assertions.
pub fn kind(error: &Error) -> &'static str {
    match error {
        Error::Status { .. } => "Status",
        Error::Auth(_) => "Auth",
        Error::Malformed(_) => "Malformed",
        Error::Security(_) => "Security",
        Error::Unsupported(_) => "Unsupported",
        Error::LimitExceeded(_) => "LimitExceeded",
        Error::InvalidArgument(_) => "InvalidArgument",
        Error::Transport(_) => "Transport",
        Error::Random => "Random",
        Error::Poisoned => "Poisoned",
        _ => "other",
    }
}

#[track_caller]
pub fn expect_status<T: std::fmt::Debug>(result: Result<T>, command: simsmb::Command, status: NtStatus) {
    match result {
        Err(Error::Status { command: c, status: s }) if c == command && s == status => {}
        other => panic!("expected {status} for {command}, got {other:?}"),
    }
}

#[track_caller]
pub fn expect_kind<T: std::fmt::Debug>(result: Result<T>, expected: &str) -> Error {
    match result {
        Err(e) if kind(&e) == expected => e,
        other => panic!("expected Error::{expected}, got {other:?}"),
    }
}

/// The client refuses every further request.
#[track_caller]
pub fn assert_poisoned<T: Transport>(client: &mut Client<T, FixedEnvironment>) {
    assert!(!client.is_usable(), "is_usable() must agree with Error::Poisoned");
    match block_on(client.echo()) {
        Err(Error::Poisoned) => {}
        other => panic!("expected Error::Poisoned, got {other:?}"),
    }
}

/// The client still works.
#[track_caller]
pub fn assert_usable<T: Transport>(client: &mut Client<T, FixedEnvironment>) {
    assert!(client.is_usable());
    if let Err(e) = block_on(client.echo()) {
        panic!("client should still be usable: {e:?}");
    }
}
