//! Client ↔ `MemoryServer`: every fault-injection hook at every position that matters, with the exact error class
//! and whether the client is poisoned afterwards.

#[path = "common/memory.rs"]
mod memory;

use memory::*;
use simsmb::testing::{Fault, MemoryServer, NegotiateTamper, ShareConfig};

use simsmb::*;
use std::io;

/// Where a fault is injected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// Before the NEGOTIATE request.
    Negotiate,
    /// Before the first SESSION_SETUP request.
    Setup1,
    /// Before the second (final) SESSION_SETUP request.
    Setup2,
    /// Before TREE_CONNECT (and, on 3.0/3.0.2, the VALIDATE_NEGOTIATE_INFO IOCTL that follows it).
    TreeConnect,
    /// Before a READ of an open file.
    Op,
}

const EVERYWHERE: [At; 5] = [At::Negotiate, At::Setup1, At::Setup2, At::TreeConnect, At::Op];

impl At {
    const fn request_index(self) -> Option<usize> {
        match self {
            Self::Negotiate => Some(0),
            Self::Setup1 => Some(1),
            Self::Setup2 => Some(2),
            Self::TreeConnect | Self::Op => None,
        }
    }

    const fn during_connect(self) -> bool {
        self.request_index().is_some()
    }
}

/// The step of the workflow that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Connect,
    TreeConnect,
    Create,
    Read,
    Done,
}

const FILE: &[u8] = b"file contents";

/// What happened to a workflow.
struct Run {
    result: Result<()>,
    stage: Stage,
    client: Option<TestClient>,
    server: Shared,
}

impl Run {
    #[track_caller]
    fn ok(mut self, what: &str) -> Self {
        if let Err(e) = &self.result {
            panic!("{what}: expected success, got {e:?} at {:?}", self.stage);
        }
        assert_usable(self.client.as_mut().expect("connected"));
        self
    }

    /// The workflow failed with `expected` at `stage`; the client (if it got connected) is poisoned unless the
    /// error is a plain status.
    #[track_caller]
    fn err(mut self, what: &str, stage: Stage, expected: &str) -> Error {
        let error = match std::mem::replace(&mut self.result, Ok(())) {
            Err(e) if kind(&e) == expected => e,
            other => panic!("{what}: expected Error::{expected} at {stage:?}, got {other:?} at {:?}", self.stage),
        };
        assert_eq!(self.stage, stage, "{what}: {error:?}");
        assert_eq!(self.client.is_none(), stage == Stage::Connect, "{what}");
        if let Some(client) = self.client.as_mut() {
            if expected == "Status" {
                assert_usable(client);
            } else {
                assert_poisoned(client);
                // A poisoned client refuses everything without touching the transport.
                expect_kind(block_on(client.tree_connect(SHARE)), "Poisoned");
                expect_kind(block_on(client.list_shares()), "Poisoned");
            }
        }
        error
    }

    fn pending(&self) -> Vec<Fault> {
        lock(&self.server).pending_faults().to_vec()
    }
}

fn base() -> MemoryServer {
    server().with_file(SHARE, "f.txt", FILE).with_share(ShareConfig::disk("enc").with_encryption(true)).with_file("enc", "f.txt", FILE)
}

/// connect → tree connect `share` → open `f.txt` → READ it, with `fault` injected at `at`.
fn run_on(server: MemoryServer, config: ClientConfig, share: &str, fault: Fault, at: At) -> Run {
    let server = server.into_shared();
    let mut transport = TestTransport::new(&server);
    if let Some(i) = at.request_index() {
        transport = transport.with_fault_at(i, fault);
    }
    let mut client = match try_connect_with(transport, config) {
        Ok(client) => client,
        Err(e) => return Run { result: Err(e), stage: Stage::Connect, client: None, server },
    };
    let mut stage = Stage::TreeConnect;
    let result = (|| {
        if at == At::TreeConnect {
            lock(&server).inject(fault);
        }
        let tree = block_on(client.tree_connect(share))?;
        stage = Stage::Create;
        let f = block_on(client.create(tree, "f.txt", &CreateOptions::new()))?.file_id;
        if at == At::Op {
            lock(&server).inject(fault);
        }
        stage = Stage::Read;
        let data = block_on(client.read(tree, f, 0, 100))?;
        assert_eq!(data, FILE);
        stage = Stage::Done;
        Ok(())
    })();
    Run { result, stage, client: Some(client), server }
}

fn run(dialect: Dialect, fault: Fault, at: At) -> Run {
    run_on(base(), config().with_dialects([dialect]), SHARE, fault, at)
}

/// Server with session encryption (3.x only).
fn run_encrypted(dialect: Dialect, fault: Fault, at: At) -> Run {
    run_on(base().with_encrypt_data(true), config().with_dialects([dialect]), SHARE, fault, at)
}

/// Stage at which a fault injected at `at` that hits the very next response surfaces.
fn stage_of(at: At) -> Stage {
    match at {
        At::Negotiate | At::Setup1 | At::Setup2 => Stage::Connect,
        At::TreeConnect => Stage::TreeConnect,
        At::Op => Stage::Read,
    }
}

const SMB3: [Dialect; 3] = [Dialect::Smb300, Dialect::Smb302, Dialect::Smb311];

#[test]
fn corrupt_or_stripped_signatures() {
    for fault in [Fault::CorruptSignature, Fault::StripSignature] {
        for dialect in Dialect::ALL {
            for at in EVERYWHERE {
                // NEGOTIATE and the first SESSION_SETUP response are unsigned: the fault waits for the final, signed
                // SESSION_SETUP response.
                run(dialect, fault, at).err(&format!("{fault:?} {dialect} {at:?}"), stage_of(at), "Security");
            }
        }
        // An error response is verified before its status is reported.
        let server = base().into_shared();
        let mut client = connect(&server, config());
        let tree = block_on(client.tree_connect(SHARE)).unwrap();
        lock(&server).inject(fault);
        expect_kind(block_on(client.create(tree, "missing", &CreateOptions::new())), "Security");
        assert_poisoned(&mut client);
        // Encrypted sessions carry no signatures after SESSION_SETUP: a fault queued later never fires.
        for dialect in SMB3 {
            let what = format!("{fault:?} encrypted {dialect}");
            let r = run_encrypted(dialect, fault, At::TreeConnect).ok(&what);
            assert_eq!(r.pending(), [fault], "{what}");
        }
    }
}

#[test]
fn unencrypted_responses_on_encrypted_sessions_and_trees() {
    for dialect in SMB3 {
        // Session encryption: NEGOTIATE and SESSION_SETUP are never encrypted, so a fault queued during connect
        // fires on the first response after it (TREE_CONNECT).
        for at in EVERYWHERE {
            let stage = if at.during_connect() { Stage::TreeConnect } else { stage_of(at) };
            run_encrypted(dialect, Fault::Unencrypted, at).err(&format!("session {dialect} {at:?}"), stage, "Security");
        }
        // Share encryption: the TREE_CONNECT response is not encrypted ([MS-SMB2] 3.3.4.1.4), the first request on
        // the tree is. On 3.0/3.0.2 that is the VALIDATE_NEGOTIATE_INFO IOCTL inside `tree_connect`.
        let first = if dialect == Dialect::Smb311 { Stage::Create } else { Stage::TreeConnect };
        for (at, stage) in [(At::Negotiate, first), (At::TreeConnect, first), (At::Op, Stage::Read)] {
            let what = format!("share {dialect} {at:?}");
            run_on(base(), config().with_dialects([dialect]), "enc", Fault::Unencrypted, at).err(&what, stage, "Security");
        }
        // EncryptionPolicy::Required on a server that does not ask for encryption: every response after session
        // setup must be encrypted.
        let config = config().with_dialects([dialect]).with_encryption(EncryptionPolicy::Required);
        for at in EVERYWHERE {
            let stage = if at.during_connect() { Stage::TreeConnect } else { stage_of(at) };
            let what = format!("required {dialect} {at:?}");
            run_on(base(), config.clone(), SHARE, Fault::Unencrypted, at).err(&what, stage, "Security");
        }
    }
    // An unencrypted error response on an encrypted session is a security failure, not a status.
    let server = base().with_encrypt_data(true).into_shared();
    let mut client = connect(&server, config());
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    lock(&server).inject(Fault::Unencrypted);
    expect_kind(block_on(client.create(tree, "missing", &CreateOptions::new())), "Security");
    assert_poisoned(&mut client);
    // Signed sessions never produce an encrypted response, so the fault stays queued.
    for dialect in Dialect::ALL {
        let r = run(dialect, Fault::Unencrypted, At::Negotiate).ok(&format!("signed {dialect}"));
        assert_eq!(r.pending(), [Fault::Unencrypted]);
    }
}

#[test]
fn wrong_message_ids() {
    for dialect in [Dialect::Smb202, Dialect::Smb302, Dialect::Smb311] {
        for at in EVERYWHERE {
            for id in [1_000_000, u64::MAX - 1, u64::MAX] {
                let what = format!("{dialect} {at:?} {id}");
                let e = run(dialect, Fault::MessageId(id), at).err(&what, stage_of(at), "Malformed");
                // MessageId 0xFFFF_FFFF_FFFF_FFFF is reserved for unsolicited oplock breaks.
                let reason = if id == u64::MAX {
                    "unsolicited message is not an oplock break"
                } else {
                    "response MessageId does not match the request"
                };
                assert!(matches!(e, Error::Malformed(r) if r == reason), "{what}: {e:?}");
            }
        }
        // The request id itself is accepted: NEGOTIATE always uses MessageId 0.
        run(dialect, Fault::MessageId(0), At::Negotiate).ok(&format!("{dialect} id 0"));
    }
    // Encrypted responses carry the id inside the encrypted message.
    run_encrypted(Dialect::Smb311, Fault::MessageId(7_777), At::Op).err("encrypted", Stage::Read, "Malformed");
}

#[test]
fn interim_responses() {
    let max = 3;
    let limits = Limits::default().with_max_interim_responses(max);
    for (dialect, encrypt) in [
        (Dialect::Smb202, false),
        (Dialect::Smb210, false),
        (Dialect::Smb302, false),
        (Dialect::Smb311, false),
        (Dialect::Smb311, true),
        (Dialect::Smb300, true),
    ] {
        let server = || base().with_encrypt_data(encrypt);
        let config = config().with_dialects([dialect]).with_limits(limits);
        for at in EVERYWHERE {
            for n in 1..=max as u8 {
                let what = format!("{dialect} encrypt {encrypt} {at:?} Interim({n})");
                let r = run_on(server(), config.clone(), SHARE, Fault::Interim(n), at);
                if at == At::TreeConnect {
                    // The async header has no TreeId field, so an asynchronous TREE_CONNECT response cannot tell the
                    // client its TreeId ([MS-SMB2] 2.2.1.1, 3.2.5.5): fail closed.
                    let e = r.err(&what, Stage::TreeConnect, "Malformed");
                    assert!(matches!(e, Error::Malformed("TREE_CONNECT response without a TreeId")), "{what}: {e:?}");
                    continue;
                }
                assert!(r.ok(&what).pending().is_empty(), "{what}");
            }
            let what = format!("{dialect} encrypt {encrypt} {at:?} Interim({})", max + 1);
            let e = run_on(server(), config.clone(), SHARE, Fault::Interim(max as u8 + 1), at).err(&what, stage_of(at), "LimitExceeded");
            assert!(matches!(e, Error::LimitExceeded("too many interim responses")), "{what}: {e:?}");
        }
    }
    // The default limit (64) allows many interim responses.
    run(Dialect::Smb311, Fault::Interim(64), At::Op).ok("64 interims");
    run(Dialect::Smb311, Fault::Interim(65), At::Op).err("65 interims", Stage::Read, "LimitExceeded");
}

#[test]
fn unsolicited_oplock_breaks_are_ignored() {
    let max = 2;
    let limits = Limits::default().with_max_interim_responses(max);
    for (dialect, encrypt) in [(Dialect::Smb202, false), (Dialect::Smb302, false), (Dialect::Smb311, false), (Dialect::Smb311, true)] {
        let config = config().with_dialects([dialect]).with_limits(limits);
        for at in EVERYWHERE {
            let what = format!("{dialect} encrypt {encrypt} {at:?}");
            let r = run_on(base().with_encrypt_data(encrypt), config.clone(), SHARE, Fault::OplockBreak, at).ok(&what);
            assert!(r.pending().is_empty(), "{what}");
            // A break and `max` interim responses: one message too many while waiting for one response.
            let server = base().with_encrypt_data(encrypt).into_shared();
            let mut client = connect(&server, config.clone());
            let mut s = lock(&server);
            s.inject(Fault::OplockBreak);
            s.inject(Fault::Interim(max as u8 - 1));
            drop(s);
            block_on(client.echo()).unwrap_or_else(|e| panic!("{what}: {e}"));
            let mut s = lock(&server);
            s.inject(Fault::OplockBreak);
            s.inject(Fault::Interim(max as u8));
            drop(s);
            let e = expect_kind(block_on(client.echo()), "LimitExceeded");
            assert!(matches!(e, Error::LimitExceeded("too many unsolicited messages" | "too many interim responses")), "{what}: {e:?}");
            assert_poisoned(&mut client);
        }
    }
}

/// Length of the response that a fault injected at `at` would hit, from a clean run.
fn clean_response_len(server: impl Fn() -> MemoryServer, config: &ClientConfig, at: At) -> usize {
    let shared = server().into_shared();
    let transport = TestTransport::new(&shared);
    let wire = std::sync::Arc::clone(&transport.wire);
    let mut client = try_connect_with(transport, config.clone()).unwrap();
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    let f = block_on(client.create(tree, "f.txt", &CreateOptions::new())).unwrap().file_id;
    let before_read = wire.lock().unwrap().received.len();
    block_on(client.read(tree, f, 0, 100)).unwrap();
    let wire = wire.lock().unwrap();
    let index = match at {
        At::Negotiate => 0,
        At::Setup1 => 1,
        At::Setup2 => 2,
        At::TreeConnect => 3,
        At::Op => before_read,
    };
    wire.received[index].len()
}

#[test]
fn truncated_responses() {
    for (dialect, encrypt) in [(Dialect::Smb210, false), (Dialect::Smb311, false), (Dialect::Smb311, true), (Dialect::Smb302, true)] {
        let server = || base().with_encrypt_data(encrypt);
        let config = config().with_dialects([dialect]);
        for at in EVERYWHERE {
            let len = clean_response_len(server, &config, at);
            let mut cuts: Vec<usize> = (0..len).step_by(13).collect();
            cuts.extend([1, 3, 4, 5, 8, 51, 52, 53, 63, 64, 65, len / 2, len - 2, len - 1]);
            for k in cuts {
                let what = format!("{dialect} encrypt {encrypt} {at:?} Truncate({k}) of {len}");
                // Signed responses fail the signature check once the header is intact; encrypted ones fail the
                // transform header checks; unsigned ones fail to decode.
                let signed = matches!(at, At::Setup2) || (!encrypt && !matches!(at, At::Negotiate | At::Setup1));
                let encrypted = encrypt && matches!(at, At::TreeConnect | At::Op);
                let expected = if encrypted || k < 64 || !signed { "Malformed" } else { "Security" };
                run_on(server(), config.clone(), SHARE, Fault::Truncate(k), at).err(&what, stage_of(at), expected);
            }
            for k in [len, len + 1, usize::MAX] {
                run_on(server(), config.clone(), SHARE, Fault::Truncate(k), at).ok(&format!("{dialect} {at:?} Truncate({k}) of {len}"));
            }
        }
    }
}

#[test]
fn oversized_length_fields() {
    for (dialect, encrypt) in [(Dialect::Smb202, false), (Dialect::Smb302, false), (Dialect::Smb311, false), (Dialect::Smb311, true)] {
        for at in EVERYWHERE {
            let what = format!("{dialect} encrypt {encrypt} {at:?}");
            let r = run_on(base().with_encrypt_data(encrypt), config().with_dialects([dialect]), SHARE, Fault::OversizeLength, at);
            if at == At::TreeConnect {
                // TREE_CONNECT responses have no length field: the fault is used up without effect.
                assert!(r.ok(&what).pending().is_empty());
            } else {
                r.err(&what, stage_of(at), "Malformed");
            }
        }
        // CREATE (create contexts length), an error response (ByteCount), QUERY_INFO, QUERY_DIRECTORY and the
        // pipe IOCTL of share enumeration; ECHO has no length field.
        let server = base().with_encrypt_data(encrypt).into_shared();
        let config = config().with_dialects([dialect]);
        type Op = fn(&mut TestClient, TreeId, &Hooks) -> Result<()>;
        let ops: [(&str, Op); 7] = [
            ("create", |c, t, h| {
                h.after(0, Fault::OversizeLength);
                block_on(c.create(t, "f.txt", &CreateOptions::new())).map(drop)
            }),
            ("error", |c, t, h| {
                h.after(0, Fault::OversizeLength);
                block_on(c.create(t, "missing", &CreateOptions::new())).map(drop)
            }),
            ("query_info", |c, t, h| {
                let f = block_on(c.create(t, "f.txt", &CreateOptions::new()))?.file_id;
                h.after(0, Fault::OversizeLength);
                block_on(c.query_info(t, f)).map(drop)
            }),
            ("query_directory", |c, t, h| {
                let d = block_on(c.create(t, "", &CreateOptions::new()))?.file_id;
                h.after(0, Fault::OversizeLength);
                block_on(c.query_directory(t, d, "*")).map(drop)
            }),
            ("pipe create", |c, _, h| {
                // TREE_CONNECT IPC$, CREATE srvsvc
                h.after(1, Fault::OversizeLength);
                block_on(c.list_shares()).map(drop)
            }),
            ("pipe ioctl", |c, _, h| {
                // TREE_CONNECT IPC$, CREATE srvsvc, IOCTL (bind)
                h.after(2, Fault::OversizeLength);
                block_on(c.list_shares()).map(drop)
            }),
            ("echo", |c, _, h| {
                h.after(0, Fault::OversizeLength);
                block_on(c.echo())
            }),
        ];
        for (name, op) in ops {
            let what = format!("{dialect} encrypt {encrypt} {name}");
            let transport = TestTransport::new(&server);
            let hooks = transport.hooks.clone();
            let mut client = try_connect_with(transport, config.clone()).unwrap();
            let tree = block_on(client.tree_connect(SHARE)).unwrap();
            let result = op(&mut client, tree, &hooks);
            assert!(lock(&server).pending_faults().is_empty(), "{what}");
            if name == "echo" {
                result.unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_usable(&mut client);
            } else {
                expect_kind(result, "Malformed");
                assert_poisoned(&mut client);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Outcome {
    Ok,
    Fail(Stage, &'static str),
}

#[test]
fn tampered_negotiate_responses() {
    use NegotiateTamper as T;
    use Outcome::{Fail, Ok as Pass};
    use Stage::{Connect, TreeConnect};
    const PREAUTH: u16 = 1;
    const ENCRYPTION: u16 = 2;
    const SIGNING: u16 = 8;
    let all = &Dialect::ALL[..];
    let default = &Dialect::DEFAULT[..];
    let smb30x = &[Dialect::Smb300, Dialect::Smb302][..];
    let smb2x = &[Dialect::Smb202, Dialect::Smb210][..];
    let if_req = EncryptionPolicy::IfRequired;
    let required = EncryptionPolicy::Required;
    // (client dialects, server dialects, tamper, policy, outcome)
    type Case<'a> = (&'a [Dialect], &'a [Dialect], NegotiateTamper, EncryptionPolicy, Outcome);
    let cases: Vec<Case<'_>> = vec![
        // 3.1.1: anything that changes the response changes the preauth hash, so the final SESSION_SETUP signature
        // (made with keys derived from the server's hash) does not verify; values that were never offered are
        // refused right away.
        (default, all, T::Dialect(Dialect::Smb302), if_req, Fail(Connect, "Security")),
        (default, all, T::Dialect(Dialect::Smb300), if_req, Fail(Connect, "Security")),
        (default, all, T::Dialect(Dialect::Smb210), if_req, Fail(Connect, "Security")),
        (default, all, T::Dialect(Dialect::Smb202), if_req, Fail(Connect, "Security")),
        (default, all, T::DropContext(PREAUTH), if_req, Fail(Connect, "Malformed")),
        (default, all, T::DropContext(ENCRYPTION), if_req, Fail(Connect, "Security")),
        (default, all, T::DropContext(SIGNING), if_req, Fail(Connect, "Security")),
        (default, all, T::DropContext(0x0005), if_req, Pass), // not present: nothing changes
        (default, all, T::Cipher(1), if_req, Fail(Connect, "Security")),
        (default, all, T::Cipher(0), if_req, Fail(Connect, "Security")),
        (default, all, T::Cipher(9), if_req, Fail(Connect, "Security")),
        (default, all, T::SigningAlgorithm(0), if_req, Fail(Connect, "Security")),
        (default, all, T::SigningAlgorithm(1), if_req, Fail(Connect, "Security")),
        (default, all, T::SigningAlgorithm(9), if_req, Fail(Connect, "Security")),
        (default, all, T::SecurityMode(1), if_req, Fail(Connect, "Security")),
        (default, all, T::Capabilities(0), if_req, Fail(Connect, "Security")),
        // Removing encryption under EncryptionPolicy::Required is refused before SESSION_SETUP.
        (default, all, T::Cipher(0), required, Fail(Connect, "Unsupported")),
        (default, all, T::DropContext(ENCRYPTION), required, Fail(Connect, "Unsupported")),
        // 3.0 / 3.0.2: keys do not depend on the NEGOTIATE bytes (and 3.0 and 3.0.2 derive identical keys), so the
        // downgrade is caught by FSCTL_VALIDATE_NEGOTIATE_INFO on the first TREE_CONNECT.
        (default, smb30x, T::Dialect(Dialect::Smb300), if_req, Fail(TreeConnect, "Security")),
        (default, smb30x, T::SecurityMode(1), if_req, Fail(TreeConnect, "Security")),
        (default, smb30x, T::Capabilities(0x0000_0004), if_req, Fail(TreeConnect, "Security")),
        (smb30x, smb30x, T::Capabilities(0x0000_0045), if_req, Fail(TreeConnect, "Security")),
        (&[Dialect::Smb300], all, T::SecurityMode(1), if_req, Fail(TreeConnect, "Security")),
        (default, smb30x, T::Capabilities(0x0000_0004), required, Fail(Connect, "Unsupported")),
        // A different key derivation (HMAC-SHA256 with the session key) breaks the SESSION_SETUP signature.
        (default, smb30x, T::Dialect(Dialect::Smb210), if_req, Fail(Connect, "Security")),
        (default, smb30x, T::Dialect(Dialect::Smb311), if_req, Fail(Connect, "Malformed")),
        (smb30x, smb30x, T::Dialect(Dialect::Smb311), if_req, Fail(Connect, "Security")),
        // 2.x only: no downgrade protection exists beyond mandatory signing, and 2.0.2 and 2.1 sign identically.
        (smb2x, all, T::SecurityMode(1), if_req, Pass),
        (smb2x, all, T::Capabilities(0), if_req, Pass),
        (smb2x, all, T::Dialect(Dialect::Smb202), if_req, Pass),
        (smb2x, all, T::Dialect(Dialect::Smb300), if_req, Fail(Connect, "Security")),
        (&[Dialect::Smb210], all, T::Dialect(Dialect::Smb202), if_req, Fail(Connect, "Security")),
    ];
    for (client, server, tamper, policy, outcome) in cases {
        let what = format!("client {client:?} server {server:?} {tamper:?} {policy:?}");
        let srv = base().with_dialects(server);
        let config = config().with_dialects(client.iter().copied()).with_encryption(policy);
        let shared = srv.into_shared();
        let transport = TestTransport::new(&shared).with_fault_at(0, Fault::Negotiate(tamper));
        let wire = std::sync::Arc::clone(&transport.wire);
        let connected = try_connect_with(transport, config);
        assert!(lock(&shared).pending_faults().is_empty(), "{what}");
        let mut client = match (outcome, connected) {
            (Fail(Connect, kind), result) => {
                match result {
                    Err(e) if memory::kind(&e) == kind => {}
                    other => panic!("{what}: expected Error::{kind}, got {other:?}"),
                }
                if kind == "Unsupported" {
                    // Nothing but NEGOTIATE left the client.
                    assert_eq!(wire.lock().unwrap().sent.len(), 1, "{what}");
                    assert_eq!(lock(&shared).session_count(), 0, "{what}");
                }
                continue;
            }
            (_, Ok(client)) => client,
            (_, Err(e)) => panic!("{what}: connect failed: {e:?}"),
        };
        let tree = block_on(client.tree_connect(SHARE));
        match outcome {
            Pass => {
                let tree = tree.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                let f = block_on(client.create(tree, "f.txt", &CreateOptions::new())).unwrap().file_id;
                assert_eq!(block_on(client.read(tree, f, 0, 100)).unwrap(), FILE, "{what}");
            }
            Fail(TreeConnect, "Security") => {
                let e = match tree {
                    Err(e) if kind(&e) == "Security" => e,
                    other => panic!("{what}: expected Error::Security, got {other:?}"),
                };
                assert!(matches!(e, Error::Security("VALIDATE_NEGOTIATE_INFO does not match the NEGOTIATE response")), "{what}: {e:?}");
                assert_poisoned(&mut client);
            }
            other => unreachable!("{other:?}"),
        }
    }
}

#[test]
fn downgraded_encryption_capability_and_an_encrypted_share() {
    // A 3.0.2 NEGOTIATE response stripped of SMB2_GLOBAL_CAP_ENCRYPTION: the client cannot encrypt, but the server
    // marks the share SMB2_SHAREFLAG_ENCRYPT_DATA. The client refuses the tree and disconnects it; the server (which
    // can encrypt) answers that TREE_DISCONNECT encrypted ([MS-SMB2] 3.3.4.1.4), which the client cannot decrypt, so
    // the client ends up poisoned.
    let shared = base().with_dialects(&[Dialect::Smb302]).into_shared();
    let transport = TestTransport::new(&shared).with_fault_at(0, Fault::Negotiate(NegotiateTamper::Capabilities(0x0000_0004)));
    let mut client = try_connect_with(transport, config()).unwrap();
    assert_eq!(client.session().cipher, None);
    let e = expect_kind(block_on(client.tree_connect("enc")), "Unsupported");
    assert!(matches!(e, Error::Unsupported("share requires encryption, but no cipher was negotiated")), "{e:?}");
    assert_poisoned(&mut client);
    // Over 3.1.1 the same tampering is caught by the preauth hash already.
    let shared = base().into_shared();
    let transport = TestTransport::new(&shared).with_fault_at(0, Fault::Negotiate(NegotiateTamper::DropContext(2)));
    expect_kind(try_connect_with(transport, config()), "Security");
}

#[test]
fn injected_statuses_for_every_command() {
    let denied = NtStatus::ACCESS_DENIED;
    // During connect.
    let connect_cases: [(usize, Command, NtStatus, &str); 6] = [
        (0, Command::Negotiate, NtStatus::NOT_SUPPORTED, "Status"),
        (1, Command::SessionSetup, denied, "Status"),
        (2, Command::SessionSetup, NtStatus::LOGON_FAILURE, "Status"),
        // An "error" response claiming success for the first leg must be signed by a session that does not exist.
        (1, Command::SessionSetup, NtStatus::SUCCESS, "Security"),
        // A third leg is not part of NTLM.
        (2, Command::SessionSetup, NtStatus::MORE_PROCESSING_REQUIRED, "Malformed"),
        (1, Command::SessionSetup, NtStatus::NOT_SUPPORTED, "Status"),
    ];
    for dialect in [Dialect::Smb202, Dialect::Smb311] {
        for (index, command, status, expected) in connect_cases {
            let what = format!("{dialect} {index} {command} {status}");
            let shared = base().into_shared();
            let transport = TestTransport::new(&shared).with_fault_at(index, Fault::Status { command, status });
            let result = try_connect_with(transport, config().with_dialects([dialect]));
            assert!(lock(&shared).pending_faults().is_empty(), "{what}");
            if expected == "Status" {
                expect_status(result, command, status);
            } else {
                expect_kind(result, expected);
            }
            assert_eq!(lock(&shared).session_count(), 0, "{what}");
        }
    }

    // After connect: every command, on a signed and on an encrypted session.
    for encrypt in [false, true] {
        let shared = base().with_encrypt_data(encrypt).with_directory(SHARE, "d").into_shared();
        let mut client = connect(&shared, config());
        let tree = block_on(client.tree_connect(SHARE)).unwrap();
        let f = block_on(client.create(tree, "f.txt", &CreateOptions::new().write(true).delete(true))).unwrap().file_id;
        let d = block_on(client.create(tree, "d", &CreateOptions::new())).unwrap().file_id;
        let inject = |command| lock(&shared).inject(Fault::Status { command, status: denied });
        let check = |result: Result<()>, command: Command| {
            expect_status(result, command, denied);
            assert!(lock(&shared).pending_faults().is_empty(), "{command}");
        };
        inject(Command::TreeConnect);
        check(block_on(client.tree_connect(SHARE)).map(drop), Command::TreeConnect);
        inject(Command::Create);
        check(block_on(client.create(tree, "new", &CreateOptions::new().disposition(Disposition::Create))).map(drop), Command::Create);
        assert!(lock(&shared).file(SHARE, "new").is_none());
        inject(Command::Read);
        check(block_on(client.read(tree, f, 0, 10)).map(drop), Command::Read);
        inject(Command::Write);
        check(block_on(client.write(tree, f, 0, b"zz")).map(drop), Command::Write);
        assert_eq!(lock(&shared).file(SHARE, "f.txt").as_deref(), Some(FILE));
        inject(Command::Flush);
        check(block_on(client.flush(tree, f)), Command::Flush);
        inject(Command::QueryInfo);
        check(block_on(client.query_info(tree, f)).map(drop), Command::QueryInfo);
        inject(Command::SetInfo);
        check(block_on(client.set_end_of_file(tree, f, 0)), Command::SetInfo);
        inject(Command::SetInfo);
        check(block_on(client.rename(tree, f, "g.txt", false)), Command::SetInfo);
        inject(Command::QueryDirectory);
        check(block_on(client.query_directory(tree, d, "*")).map(drop), Command::QueryDirectory);
        inject(Command::Echo);
        check(block_on(client.echo()), Command::Echo);
        inject(Command::Ioctl);
        check(block_on(client.list_shares()).map(drop), Command::Ioctl);
        // The pipe was closed and IPC$ disconnected after the failure.
        assert_eq!(lock(&shared).tree_connect_count(), 1);
        inject(Command::Close);
        check(block_on(client.close(tree, f)).map(drop), Command::Close);
        // The handle is still open on the server.
        block_on(client.close(tree, f)).unwrap();
        // Statuses with a meaning for the operation.
        let f = block_on(client.create(tree, "f.txt", &CreateOptions::new())).unwrap().file_id;
        lock(&shared).inject(Fault::Status { command: Command::Read, status: NtStatus::END_OF_FILE });
        assert_eq!(block_on(client.read(tree, f, 0, 10)).unwrap(), b"");
        lock(&shared).inject(Fault::Status { command: Command::QueryDirectory, status: NtStatus::NO_MORE_FILES });
        assert_eq!(block_on(client.query_directory(tree, d, "*")).unwrap(), []);
        // An error status in a response with a normal body: the body is not an ERROR body.
        lock(&shared).inject(Fault::Status { command: Command::Read, status: NtStatus::SUCCESS });
        expect_kind(block_on(client.read(tree, f, 0, 10)), "Malformed");
        assert_poisoned(&mut client);

        // TREE_DISCONNECT and LOGOFF.
        let mut client = connect(&shared, config());
        let tree = block_on(client.tree_connect(SHARE)).unwrap();
        inject(Command::TreeDisconnect);
        check(block_on(client.tree_disconnect(tree)), Command::TreeDisconnect);
        assert_usable(&mut client);
        inject(Command::Logoff);
        expect_status(block_on(client.logoff()), Command::Logoff, denied);
    }
}

#[test]
fn validate_negotiate_error_statuses() {
    for dialect in [Dialect::Smb300, Dialect::Smb302] {
        // [MS-SMB2] 3.2.5.14.12: STATUS_ACCESS_DENIED terminates the connection.
        let r = run_on(
            base(),
            config().with_dialects([dialect]),
            SHARE,
            Fault::Status { command: Command::Ioctl, status: NtStatus::ACCESS_DENIED },
            At::TreeConnect,
        );
        let e = r.err(&format!("{dialect} denied"), Stage::TreeConnect, "Security");
        assert!(matches!(e, Error::Security("server refused FSCTL_VALIDATE_NEGOTIATE_INFO")), "{e:?}");
        // Servers without the FSCTL answer with a signed error; the connection continues.
        for status in [NtStatus::NOT_SUPPORTED, NtStatus::INVALID_DEVICE_REQUEST, NtStatus::FILE_CLOSED] {
            run_on(base(), config().with_dialects([dialect]), SHARE, Fault::Status { command: Command::Ioctl, status }, At::TreeConnect)
                .ok(&format!("{dialect} {status}"));
        }
        // ... but only a signed one.
        let shared = base().with_dialects(&[dialect]).into_shared();
        let transport = TestTransport::new(&shared);
        let hooks = transport.hooks.clone();
        let mut client = try_connect_with(transport, config()).unwrap();
        hooks.after(1, Fault::Status { command: Command::Ioctl, status: NtStatus::NOT_SUPPORTED });
        hooks.after(1, Fault::StripSignature);
        expect_kind(block_on(client.tree_connect(SHARE)), "Security");
        assert_poisoned(&mut client);
    }
}

#[test]
fn transport_failures() {
    for (fault, error_kind) in [(Fault::FailSend, io::ErrorKind::BrokenPipe), (Fault::FailReceive, io::ErrorKind::ConnectionReset)] {
        for dialect in [Dialect::Smb210, Dialect::Smb311] {
            for at in EVERYWHERE {
                let what = format!("{fault:?} {dialect} {at:?}");
                let e = run(dialect, fault, at).err(&what, stage_of(at), "Transport");
                assert!(matches!(&e, Error::Transport(io) if io.kind() == error_kind), "{what}: {e:?}");
            }
        }
    }
    // After the server dropped the connection.
    let shared = base().into_shared();
    let transport = TestTransport::new(&shared);
    let connection = transport.memory().connection();
    let mut client = try_connect_with(transport, config()).unwrap();
    lock(&shared).close_connection(connection);
    let e = expect_kind(block_on(client.echo()), "Transport");
    assert!(matches!(&e, Error::Transport(io) if io.kind() == io::ErrorKind::BrokenPipe), "{e:?}");
    assert_poisoned(&mut client);
}

/// A workload with multi-request operations: share enumeration with READ continuations, paged directory listing,
/// multi-chunk WRITE and READ, encrypted and signed trees.
fn busy_workload(client: &mut TestClient) -> Result<()> {
    let shares = block_on(client.list_shares())?;
    assert_eq!(shares.len(), 203);
    for share in [SHARE, "enc"] {
        let tree = block_on(client.tree_connect(share))?;
        let options = CreateOptions::new().write(true).disposition(Disposition::OverwriteIf);
        let f = block_on(client.create(tree, "big", &options))?.file_id;
        let data: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        block_on(client.write_all(tree, f, 0, &data))?;
        assert!(block_on(client.read_range(tree, f, 0, data.len()))? == data);
        block_on(client.close(tree, f))?;
        let root = block_on(client.create(tree, "", &CreateOptions::new()))?.file_id;
        assert!(block_on(client.query_directory(tree, root, "*"))?.iter().any(|e| e.name == "big"));
        block_on(client.close(tree, root))?;
        block_on(client.tree_disconnect(tree))?;
    }
    block_on(client.echo())
}

fn busy_server() -> MemoryServer {
    let mut server = base()
        .with_max_transact_size(4096)
        .with_max_read_size(256 << 10)
        .with_max_write_size(256 << 10)
        .with_reject_unencrypted_access(false);
    for i in 0..200 {
        server = server.with_share(ShareConfig::disk(format!("share{i:03}")).with_remark("x".repeat(i)));
    }
    for i in 0..100 {
        server = server.with_file(SHARE, &format!("file{i:03}"), b"");
    }
    server
}

#[test]
fn interim_responses_and_breaks_before_every_response_of_a_busy_session() {
    for dialect in [Dialect::Smb210, Dialect::Smb302, Dialect::Smb311] {
        // A clean run tells which request is which (the workload is deterministic).
        let shared = busy_server().into_shared();
        let transport = TestTransport::new(&shared);
        let wire = std::sync::Arc::clone(&transport.wire);
        let mut client = try_connect_with(transport, config().with_dialects([dialect])).unwrap();
        busy_workload(&mut client).unwrap();
        let commands: Vec<u16> = wire
            .lock()
            .unwrap()
            .sent
            .iter()
            .map(|m| if m.starts_with(b"\xFESMB") { u16::from_le_bytes([m[12], m[13]]) } else { u16::MAX })
            .collect();
        assert!(commands.len() > 40, "{dialect}: {}", commands.len());
        assert!(commands.contains(&u16::MAX) || dialect != Dialect::Smb311, "the enc share is encrypted");

        let shared = busy_server().into_shared();
        let mut transport = TestTransport::new(&shared);
        for (i, &command) in commands.iter().enumerate() {
            // The async header has no TreeId, so TREE_CONNECT responses stay synchronous (see `interim_responses`).
            // Encrypted requests are TREE_CONNECT-free here, so their command does not matter.
            if command != Command::TreeConnect.code() {
                transport = transport.with_fault_at(i, Fault::Interim((i % 3 + 1) as u8));
            }
            transport = transport.with_fault_at(i, Fault::OplockBreak);
        }
        let mut client = try_connect_with(transport, config().with_dialects([dialect])).unwrap();
        busy_workload(&mut client).unwrap_or_else(|e| panic!("{dialect}: {e}"));
        assert!(lock(&shared).pending_faults().is_empty(), "{dialect}");
    }
}
