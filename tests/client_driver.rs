//! Client ↔ `MemoryServer`: cancel safety, the sans-IO `Driver`, and deterministic wire bytes.

#[path = "common/memory.rs"]
mod memory;

use memory::*;
use simsmb::testing::{Fault, MemoryServer, ShareConfig};
use simsmb::*;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

/// A transport whose `send` or `receive` can be made to never complete.
#[derive(Debug)]
struct Stall {
    inner: TestTransport,
    send: Arc<AtomicBool>,
    receive: Arc<AtomicBool>,
    /// Receives that still complete before `receive` stalls.
    receives_left: Arc<AtomicUsize>,
}

impl Transport for Stall {
    async fn send(&mut self, message: Vec<u8>) -> io::Result<()> {
        if self.send.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.inner.send(message).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        let budget = self.receives_left.load(Ordering::SeqCst);
        if self.receive.load(Ordering::SeqCst) || budget == 0 {
            std::future::pending::<()>().await;
        }
        self.receives_left.store(budget.saturating_sub(1), Ordering::SeqCst);
        self.inner.receive().await
    }
}

struct Stalled {
    server: Shared,
    client: Client<Stall, FixedEnvironment>,
    tree: TreeId,
    file: FileId,
    send: Arc<AtomicBool>,
    receive: Arc<AtomicBool>,
    receives_left: Arc<AtomicUsize>,
}

fn stalled() -> Stalled {
    let server = server().with_file(SHARE, "f", &[7; 300_000]).into_shared();
    let (send, receive) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let receives_left = Arc::new(AtomicUsize::new(usize::MAX));
    let transport = Stall {
        inner: TestTransport::new(&server),
        send: Arc::clone(&send),
        receive: Arc::clone(&receive),
        receives_left: Arc::clone(&receives_left),
    };
    let mut client = block_on(Client::connect(config(), transport, env())).unwrap();
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    let file = block_on(client.create(tree, "f", &CreateOptions::new().write(true))).unwrap().file_id;
    Stalled { server, client, tree, file, send, receive, receives_left }
}

/// Poll once; the future must be waiting on the transport.
fn poll_once<F: Future>(future: F) {
    let mut future = pin!(future);
    assert!(future.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending(), "expected the request to be in flight");
}

#[test]
fn dropping_a_request_in_flight_poisons_the_client() {
    type Op = fn(&mut Client<Stall, FixedEnvironment>, TreeId, FileId);
    let ops: [(&str, Op); 7] = [
        ("echo", |c, _, _| poll_once(c.echo())),
        ("read", |c, t, f| poll_once(c.read(t, f, 0, 10))),
        ("read_range", |c, t, f| poll_once(c.read_range(t, f, 0, 300_000))),
        ("write_all", |c, t, f| poll_once(c.write_all(t, f, 0, &[1; 200_000]))),
        ("create", |c, t, _| poll_once(c.create(t, "g", &CreateOptions::new()))),
        ("list_shares", |c, _, _| poll_once(c.list_shares())),
        ("tree_connect", |c, _, _| poll_once(c.tree_connect(SHARE))),
    ];
    for (name, op) in ops {
        for stall_send in [false, true] {
            let mut s = stalled();
            if stall_send {
                s.send.store(true, Ordering::SeqCst);
            } else {
                s.receive.store(true, Ordering::SeqCst);
            }
            op(&mut s.client, s.tree, s.file);
            // The transport works again, but the abandoned request (and possibly its response) is out of sync.
            s.send.store(false, Ordering::SeqCst);
            s.receive.store(false, Ordering::SeqCst);
            assert_poisoned(&mut s.client);
            expect_kind(block_on(s.client.read(s.tree, s.file, 0, 1)), "Poisoned");
            expect_kind(block_on(s.client.tree_disconnect(s.tree)), "Poisoned");
            // Nothing was logged off on the server; the failed LOGOFF drops the transport and so the connection.
            assert_eq!(lock(&s.server).session_count(), 1, "{name}");
            expect_kind(block_on(s.client.logoff()), "Poisoned");
            assert_eq!(lock(&s.server).connection_count(), 0, "{name}");
        }
    }
}

#[test]
fn dropping_after_some_requests_of_a_multi_request_operation() {
    // write_all of 3 MiB and list_shares take several requests; stall after some of them completed.
    for completed in [1, 2] {
        let mut s = stalled();
        s.receives_left.store(completed, Ordering::SeqCst);
        poll_once(s.client.write_all(s.tree, s.file, 0, &[3; 3 << 20]));
        s.receives_left.store(usize::MAX, Ordering::SeqCst);
        assert_poisoned(&mut s.client);
        let content = lock(&s.server).file(SHARE, "f").unwrap();
        assert_eq!(content.iter().filter(|&&b| b == 3).count(), (completed + 1) << 20);
        let mut s = stalled();
        s.receives_left.store(completed + 2, Ordering::SeqCst);
        poll_once(s.client.list_shares());
        s.receives_left.store(usize::MAX, Ordering::SeqCst);
        assert_poisoned(&mut s.client);
    }
}

#[test]
fn futures_that_were_never_polled_or_completed_leave_the_client_usable() {
    let mut s = stalled();
    drop(s.client.echo());
    drop(s.client.read(s.tree, s.file, 0, 10));
    assert_usable(&mut s.client);
    {
        let mut future = pin!(s.client.read(s.tree, s.file, 0, 10));
        match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Ok(data)) => assert_eq!(data, [7; 10]),
            other => panic!("{other:?}"),
        }
    }
    assert_usable(&mut s.client);
}

#[tokio::test]
async fn timeout_on_a_silent_server_poisons_the_client() {
    let mut s = stalled();
    s.receive.store(true, Ordering::SeqCst);
    let elapsed = tokio::time::timeout(std::time::Duration::from_millis(20), s.client.read(s.tree, s.file, 0, 10)).await;
    assert!(elapsed.is_err());
    s.receive.store(false, Ordering::SeqCst);
    assert!(matches!(s.client.echo().await, Err(Error::Poisoned)));
}

/// Run `workflow` through a `Driver` against `server` via `MemoryServer::handle`; returns the output and the steps.
fn drive<T, F: Future<Output = T>>(server: &mut MemoryServer, workflow: impl FnOnce(DriverTransport) -> F) -> (T, Wire, usize) {
    let connection = server.open_connection();
    let mut driver = Driver::new(workflow);
    let mut queue: VecDeque<Vec<u8>> = VecDeque::new();
    let mut wire = Wire::default();
    let mut receives = 0;
    let mut step = driver.advance(None).unwrap();
    loop {
        step = match step {
            Step::Send(request) => {
                queue.extend(server.handle(connection, &request));
                wire.sent.push(request);
                let response = queue.pop_front().expect("a response");
                wire.received.push(response.clone());
                driver.advance(Some(response)).unwrap()
            }
            Step::Receive => {
                receives += 1;
                let response = queue.pop_front().expect("another queued response");
                wire.received.push(response.clone());
                driver.advance(Some(response)).unwrap()
            }
            Step::Done(output) => {
                assert!(queue.is_empty(), "responses left over");
                // Out of order: the workflow is finished.
                assert!(matches!(driver.advance(None), Err(Error::InvalidArgument("driver already finished"))));
                assert!(matches!(driver.advance(Some(vec![1])), Err(Error::InvalidArgument("driver already finished"))));
                return (output, wire, receives);
            }
        };
    }
}

type Outcome = (Vec<String>, Vec<u8>);

async fn workflow<T: Transport>(transport: T, config: ClientConfig, env: FixedEnvironment) -> Result<Outcome> {
    let mut client = Client::connect(config, transport, env).await?;
    let shares = client.list_shares().await?.into_iter().map(|s| s.name).collect();
    let tree = client.tree_connect(SHARE).await?;
    let options = CreateOptions::new().write(true).disposition(Disposition::Create);
    let f = client.create(tree, "driven.bin", &options).await?.file_id;
    client.write_all(tree, f, 0, &[0xAB; 150_000]).await?;
    let data = client.read_range(tree, f, 0, 200_000).await?;
    client.close(tree, f).await?;
    let enc = client.tree_connect("enc").await?;
    let g = client.create(enc, "secret", &options).await?.file_id;
    client.write_all(enc, g, 0, b"top secret").await?;
    client.close(enc, g).await?;
    client.logoff().await?;
    Ok((shares, data))
}

fn driver_server() -> MemoryServer {
    server().with_share(ShareConfig::disk("enc").with_encryption(true))
}

#[test]
fn driver_runs_a_whole_workflow() {
    for dialect in [Dialect::Smb202, Dialect::Smb302, Dialect::Smb311] {
        let mut server = driver_server().with_reject_unencrypted_access(false);
        let config = config().with_dialects([dialect]);
        let (result, wire, receives) = drive(&mut server, |t| workflow(t, config, env()));
        let (shares, data) = result.unwrap_or_else(|e| panic!("{dialect}: {e}"));
        assert_eq!(shares, [SHARE, "enc", "IPC$"]);
        assert_eq!(data, [0xAB; 150_000]);
        assert_eq!(receives, 0);
        assert_eq!(server.file(SHARE, "driven.bin").unwrap().len(), 150_000);
        assert_eq!(server.file("enc", "secret").as_deref(), Some(&b"top secret"[..]));
        assert_eq!(server.session_count(), 0);
        assert_eq!(wire.sent.len(), wire.received.len());
        // The same workflow over the async client and a `MemoryTransport` produces identical bytes.
        let shared = driver_server().with_reject_unencrypted_access(false).into_shared();
        let transport = TestTransport::new(&shared);
        let log = Arc::clone(&transport.wire);
        block_on(workflow(transport, config_for(dialect), env())).unwrap();
        assert!(*log.lock().unwrap() == wire, "{dialect}: driver and async client differ");
    }
}

fn config_for(dialect: Dialect) -> ClientConfig {
    config().with_dialects([dialect])
}

#[test]
fn driver_asks_for_more_messages_after_interim_responses_and_breaks() {
    let mut server = driver_server();
    server.inject(Fault::Interim(3));
    server.inject(Fault::OplockBreak);
    let (result, _, receives) = drive(&mut server, |t| async move {
        let mut client = Client::connect(config(), t, env()).await?;
        client.echo().await?;
        client.echo().await
    });
    result.unwrap();
    // The NEGOTIATE response was preceded by a break and three interim responses.
    assert_eq!(receives, 4);
}

#[test]
fn driver_out_of_order_calls() {
    // A message before the first step.
    let mut driver = Driver::new(|t| workflow(t, config(), env()));
    assert!(matches!(driver.advance(Some(vec![0; 64])), Err(Error::InvalidArgument("Driver::advance called out of order"))));
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument("driver already finished"))));

    // No message after Step::Send.
    let mut driver = Driver::new(|t| workflow(t, config(), env()));
    assert!(matches!(driver.advance(None), Ok(Step::Send(_))));
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument("Driver::advance called out of order"))));
    assert!(matches!(driver.advance(Some(vec![])), Err(Error::InvalidArgument("driver already finished"))));

    // A workflow waiting on something other than the driver transport.
    let mut driver = Driver::new(|_t| std::future::pending::<()>());
    assert!(matches!(
        driver.advance(None),
        Err(Error::InvalidArgument("workflow is waiting on something other than the driver transport"))
    ));
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument("driver already finished"))));

    // Two messages sent without receiving: the second send fails inside the workflow, which then finishes with the
    // first message undelivered.
    let mut driver = Driver::new(|mut t| async move {
        t.send(vec![1]).await?;
        t.send(vec![2]).await
    });
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument("workflow finished with an undelivered message"))));

    // A garbage response ends the workflow with the client's error, not a driver error.
    let mut driver = Driver::new(|t| workflow(t, config(), env()));
    assert!(matches!(driver.advance(None), Ok(Step::Send(_))));
    match driver.advance(Some(b"\xFESMB garbage".to_vec())) {
        Ok(Step::Done(Err(Error::Malformed(_)))) => {}
        other => panic!("{other:?}"),
    }
    // An empty message.
    let mut driver = Driver::new(|t| workflow(t, config(), env()));
    assert!(matches!(driver.advance(None), Ok(Step::Send(_))));
    assert!(matches!(driver.advance(Some(Vec::new())), Ok(Step::Done(Err(Error::Malformed(_))))));
}

/// Wire bytes of the workflow with fixed environments on both sides.
fn record(dialect: Dialect, client_seed: u64, ciphers: &[Cipher]) -> Wire {
    let server = driver_server().into_shared();
    let transport = TestTransport::new(&server);
    let log = Arc::clone(&transport.wire);
    let config = config().with_dialects([dialect]).with_ciphers(ciphers.iter().copied());
    block_on(workflow(transport, config, env_seed(client_seed))).unwrap();
    log.lock().unwrap().clone()
}

#[test]
fn identical_runs_produce_identical_wire_bytes() {
    for dialect in [Dialect::Smb300, Dialect::Smb302, Dialect::Smb311] {
        for ciphers in [&[Cipher::Aes128Ccm][..], &[Cipher::Aes128Gcm, Cipher::Aes128Ccm], &[Cipher::Aes256Gcm], &[Cipher::Aes256Ccm]] {
            if dialect != Dialect::Smb311 && ciphers[0] != Cipher::Aes128Ccm {
                continue;
            }
            let a = record(dialect, 1, ciphers);
            let b = record(dialect, 1, ciphers);
            assert!(a == b, "{dialect} {ciphers:?}: runs differ");
            assert!(a.sent.iter().any(|m| m.starts_with(b"\xFDSMB")), "{dialect}: nothing was encrypted");
            // Another client seed changes the ClientGuid, salt, NTLM client challenge, keys and nonces.
            let c = record(dialect, 2, ciphers);
            assert_ne!(a.sent[0], c.sent[0], "{dialect}");
            assert_ne!(a.sent[2], c.sent[2], "{dialect}: NTLM AUTHENTICATE");
            assert_eq!(a.sent.len(), c.sent.len());
            for (x, y) in a.sent.iter().zip(&c.sent).filter(|(x, _)| x.starts_with(b"\xFDSMB") || x[16] & 8 != 0) {
                assert_ne!(x, y, "{dialect} {ciphers:?}: protected request repeated under a different seed");
            }
        }
    }
}
