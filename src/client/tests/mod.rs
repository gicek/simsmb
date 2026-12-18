//! Client and engine tests against a scripted server: every operation per dialect, algorithm negotiation, credits,
//! interim responses, unsolicited breaks, every rejection path, poisoning, cancel safety and the step driver.

mod server;

use super::*;
use crate::crypto::{Cipher, SigningAlgorithm};
use crate::smb2::{
    BreakNotification, HEADER_LEN, Header, HeaderFlags, HeaderId, IoctlResponse, NegotiateContext, NegotiateResponse,
    OplockBreakNotification, decode_message, encode_message,
};
use crate::{Command, Credentials, Dialect, Error, FileId, FixedEnvironment, NtStatus};
use server::{Config, Out, PASSWORD, Protect, SERVER, SESSION_ID, ScriptedTransport, Server, USER, block_on, env};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

type TestClient = Client<ScriptedTransport, FixedEnvironment>;
/// Rewrites a response message in place.
type Mutation = fn(&mut Vec<u8>);

fn config(dialects: &[Dialect]) -> ClientConfig {
    ClientConfig::new(SERVER, Credentials::new(USER, PASSWORD)).with_dialects(dialects.iter().copied())
}

fn start(cfg: Config) -> (Arc<Mutex<Server>>, ScriptedTransport) {
    let server = Arc::new(Mutex::new(Server::new(cfg)));
    let transport = ScriptedTransport::new(Arc::clone(&server));
    (server, transport)
}

fn try_connect(cfg: Config, config: ClientConfig) -> (Arc<Mutex<Server>>, crate::Result<TestClient>) {
    let (server, transport) = start(cfg);
    (server, block_on(Client::connect(config, transport, env())))
}

fn connect(cfg: Config, config: ClientConfig) -> (Arc<Mutex<Server>>, TestClient) {
    let (server, client) = try_connect(cfg, config);
    (server, client.expect("connect"))
}

fn set_hook(server: &Arc<Mutex<Server>>, hook: impl FnMut(&Header, &mut Vec<Out>) + Send + 'static) {
    server.lock().unwrap().hook = Some(Box::new(hook));
}

/// Hook that edits the first response to `command` with `edit`, before it is signed.
fn edit_once(command: Command, mut edit: impl FnMut(&mut Vec<u8>) + Send + 'static) -> impl FnMut(&Header, &mut Vec<Out>) + Send + 'static {
    let mut done = false;
    move |req, outs| {
        if req.command == command && !done {
            done = true;
            edit(&mut outs[0].plain);
        }
    }
}

fn protect_once(command: Command, protect: Protect) -> impl FnMut(&Header, &mut Vec<Out>) + Send + 'static {
    let mut done = false;
    move |req, outs| {
        if req.command == command && !done {
            done = true;
            outs[0].protect = protect;
        }
    }
}

fn assert_poisoned(client: &mut TestClient) {
    assert!(matches!(block_on(client.echo()), Err(Error::Poisoned)));
}

fn status(result: crate::Result<impl std::fmt::Debug>) -> NtStatus {
    match result {
        Err(Error::Status { status, .. }) => status,
        other => panic!("expected a status error, got {other:?}"),
    }
}

/// Every operation on one tree; returns the client for further checks.
fn exercise(client: &mut TestClient, server: &Arc<Mutex<Server>>, share: &str) {
    let tree = block_on(client.tree_connect(share)).unwrap();
    let create = CreateOptions::new().write(true).delete(true).disposition(Disposition::Create).file();
    let open = block_on(client.create(tree, "a.txt", &create)).unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    block_on(client.write_all(tree, open.file_id, 0, &data)).unwrap();
    assert_eq!(block_on(client.read_range(tree, open.file_id, 0, 300_000)).unwrap(), data);
    assert_eq!(block_on(client.read(tree, open.file_id, 199_990, 100)).unwrap(), &data[199_990..]);
    assert!(block_on(client.read(tree, open.file_id, 500_000, 10)).unwrap().is_empty(), "EOF reads empty");
    assert_eq!(block_on(client.query_info(tree, open.file_id)).unwrap().size, 200_000);
    block_on(client.set_end_of_file(tree, open.file_id, 10)).unwrap();
    block_on(client.set_basic_info(tree, open.file_id, &BasicInfo::new().with_written(crate::FileTime::from_raw(5)))).unwrap();
    block_on(client.flush(tree, open.file_id)).unwrap();
    block_on(client.rename(tree, open.file_id, "/b.txt", true)).unwrap();
    let info = block_on(client.close(tree, open.file_id)).unwrap().unwrap();
    assert_eq!(info.size, 10);
    assert_eq!(server.lock().unwrap().file("b.txt"), Some(&data[..10]));
    let missing = block_on(client.create(tree, "nope", &CreateOptions::new()));
    assert_eq!(status(missing), NtStatus::OBJECT_NAME_NOT_FOUND);
    let root = block_on(client.create(tree, "", &CreateOptions::new().directory())).unwrap();
    let names: Vec<_> = block_on(client.query_directory(tree, root.file_id, "*")).unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"b.txt".to_owned()), "{names:?}");
    block_on(client.close(tree, root.file_id)).unwrap();
    block_on(client.echo()).unwrap();
    block_on(client.tree_disconnect(tree)).unwrap();
    assert!(matches!(block_on(client.tree_disconnect(tree)), Err(Error::InvalidArgument(_))));
}

#[test]
fn every_operation_on_every_dialect() {
    for dialect in Dialect::ALL {
        let (server, mut client) = connect(Config::default(), config(&[dialect]));
        let info = client.session();
        assert_eq!(info.dialect, dialect);
        assert_eq!(info.session_id, SESSION_ID);
        let expected_signing = match dialect {
            Dialect::Smb202 | Dialect::Smb210 => SigningAlgorithm::HmacSha256,
            Dialect::Smb311 => SigningAlgorithm::AesGmac,
            _ => SigningAlgorithm::AesCmac,
        };
        assert_eq!(info.signing, expected_signing, "{dialect}");
        assert_eq!(info.cipher.is_some(), dialect.is_smb3());
        assert!(!info.encrypted);
        assert_eq!(info.large_mtu, dialect != Dialect::Smb202);
        exercise(&mut client, &server, "public");
        let shares = block_on(client.list_shares()).unwrap();
        let names: Vec<_> = shares.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["public", "secure", "IPC$"]);
        assert!(shares[2].is_ipc() && shares[2].is_special());
        // Every request after session setup was signed with a valid signature (or encrypted).
        let log = server.lock().unwrap().log.clone();
        let setup_done = log.iter().rposition(|l| l.header.command == Command::SessionSetup).unwrap();
        for entry in &log[setup_done + 1..] {
            assert!(entry.signed_ok || entry.encrypted, "{dialect} {:?} not protected", entry.header.command);
        }
        // MessageIds start at 0 and advance by the credits each request consumed.
        let mut expected = 0;
        for entry in &log {
            assert_eq!(entry.header.message_id, expected, "{dialect}");
            expected += u64::from(entry.header.credit_charge.max(1));
            if dialect == Dialect::Smb202 {
                assert_eq!(entry.header.credit_charge, 0);
            }
        }
        // 3.0 and 3.0.2 validate the negotiation on the first tree connect; 3.1.1 relies on preauth integrity.
        assert_eq!(server.lock().unwrap().vneg_request.is_some(), matches!(dialect, Dialect::Smb300 | Dialect::Smb302), "{dialect}");
        block_on(client.logoff()).unwrap();
    }
}

#[test]
fn secure_share_and_session_encryption() {
    for dialect in [Dialect::Smb300, Dialect::Smb302, Dialect::Smb311] {
        let (server, mut client) = connect(Config::default(), config(&[dialect]));
        let tree = block_on(client.tree_connect("secure")).unwrap();
        assert!(client.tree_info(tree).unwrap().encrypted);
        let before = server.lock().unwrap().log.len();
        exercise(&mut client, &server, "secure");
        let log = server.lock().unwrap().log.clone();
        // Requests on the encrypted tree were encrypted; echo (no tree) was signed.
        for entry in &log[before..] {
            let on_secure = entry.header.tree_id().is_some_and(|t| t >= 2) && entry.header.command != Command::TreeConnect;
            assert_eq!(entry.encrypted, on_secure, "{dialect} {:?}", entry.header.command);
        }
        let _ = tree;

        let cfg = Config { session_encrypt: true, ..Config::default() };
        let (server, mut client) = connect(cfg, config(&[dialect]));
        assert!(client.session().encrypted);
        exercise(&mut client, &server, "public");
        let log = server.lock().unwrap().log.clone();
        let setup_done = log.iter().rposition(|l| l.header.command == Command::SessionSetup).unwrap();
        assert!(log[setup_done + 1..].iter().all(|l| l.encrypted));
    }
}

#[test]
fn every_cipher_and_signing_algorithm() {
    for cipher in Cipher::ALL {
        let client_config = config(&[Dialect::Smb311]).with_ciphers([cipher]).with_encryption(EncryptionPolicy::Required);
        let (server, mut client) = connect(Config::default(), client_config);
        assert_eq!(client.session().cipher, Some(cipher));
        assert!(client.session().encrypted);
        exercise(&mut client, &server, "public");
    }
    for signing in ClientConfig::DEFAULT_SIGNING {
        let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]).with_signing_algorithms([signing]));
        assert_eq!(client.session().signing, signing);
        exercise(&mut client, &server, "public");
    }
    // A server without the signing context falls back to AES-CMAC, which must have been offered.
    let cfg = Config { signing: vec![], ..Config::default() };
    let (_, mut client) = connect(cfg.clone(), config(&[Dialect::Smb311]));
    assert_eq!(client.session().signing, SigningAlgorithm::AesCmac);
    block_on(client.echo()).unwrap();
    let (_, result) = try_connect(cfg, config(&[Dialect::Smb311]).with_signing_algorithms([SigningAlgorithm::AesGmac]));
    assert!(matches!(result, Err(Error::Unsupported(_))));
}

#[test]
fn encryption_required_fails_before_session_setup() {
    for dialects in [&[Dialect::Smb202, Dialect::Smb210][..], &[Dialect::Smb300]] {
        let cfg = Config { ciphers: if dialects[0].is_smb3() { vec![] } else { Config::default().ciphers }, ..Config::default() };
        let (server, result) = try_connect(cfg, config(dialects).with_encryption(EncryptionPolicy::Required));
        assert!(matches!(result, Err(Error::Unsupported(_))), "{result:?}");
        let log = &server.lock().unwrap().log;
        assert_eq!(log.len(), 1, "only NEGOTIATE was sent");
        assert_eq!(log[0].header.command, Command::Negotiate);
    }
    // A 3.0 client without AES-128-CCM in its list cannot encrypt either.
    let (_, result) = try_connect(
        Config::default(),
        config(&[Dialect::Smb300]).with_ciphers([Cipher::Aes128Gcm]).with_encryption(EncryptionPolicy::Required),
    );
    assert!(matches!(result, Err(Error::Unsupported(_))));
    // Required on a share the server does not encrypt: everything is encrypted anyway, responses too.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb302]).with_encryption(EncryptionPolicy::Required));
    exercise(&mut client, &server, "public");
    set_hook(&server, protect_once(Command::Echo, Protect::Sign));
    assert!(matches!(block_on(client.echo()), Err(Error::Security(_))));
    assert_poisoned(&mut client);
}

#[test]
fn session_encryption_flag_without_cipher_is_refused() {
    let cfg = Config { session_encrypt: true, ..Config::default() };
    let (_, result) = try_connect(cfg, config(&[Dialect::Smb311]).with_ciphers([]));
    assert!(matches!(result, Err(Error::Unsupported(_))), "{result:?}");
}

#[test]
fn credit_charge_and_limits() {
    // Large MTU: a 1 MiB read is one request charged 16 credits.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    let tree = block_on(client.tree_connect("public")).unwrap();
    server.lock().unwrap().put_file("big", &vec![7; 3 << 20]);
    let open = block_on(client.create(tree, "big", &CreateOptions::new())).unwrap();
    let before = server.lock().unwrap().log.len();
    assert_eq!(block_on(client.read(tree, open.file_id, 0, 1 << 20)).unwrap().len(), 1 << 20);
    let log = server.lock().unwrap().log.clone();
    assert_eq!(log[before].header.credit_charge, 16);
    assert!(log[before].header.credits >= 16, "asks for at least what it consumes");
    assert_eq!(client.session().max_read_size, 1 << 20);
    assert_eq!(block_on(client.read(tree, open.file_id, 0, 8 << 20)).unwrap().len(), 1 << 20, "clamped to the limit");

    // Without LARGE_MTU: 64 KiB per request, CreditCharge 1.
    let cfg = Config { large_mtu: false, ..Config::default() };
    let (server, mut client) = connect(cfg, config(&[Dialect::Smb210]));
    let tree = block_on(client.tree_connect("public")).unwrap();
    server.lock().unwrap().put_file("big", &vec![7; 200_000]);
    let open = block_on(client.create(tree, "big", &CreateOptions::new())).unwrap();
    assert_eq!(block_on(client.read(tree, open.file_id, 0, 200_000)).unwrap().len(), 65536);
    assert_eq!(block_on(client.read_range(tree, open.file_id, 0, 200_000)).unwrap().len(), 200_000);
    assert!(server.lock().unwrap().log.iter().all(|l| l.header.credit_charge <= 1));

    // A stingy server: credits stay at 1, so large reads shrink to one credit's worth.
    let cfg = Config { grant: Some(1), ..Config::default() };
    let (server, mut client) = connect(cfg, config(&[Dialect::Smb311]));
    let tree = block_on(client.tree_connect("public")).unwrap();
    server.lock().unwrap().put_file("big", &vec![7; 200_000]);
    let open = block_on(client.create(tree, "big", &CreateOptions::new())).unwrap();
    assert_eq!(block_on(client.read(tree, open.file_id, 0, 200_000)).unwrap().len(), 65536);
    assert_eq!(client.engine().credits(), 1);

    // A server that grants nothing: the client refuses to send instead of exceeding its window.
    let cfg = Config { grant: Some(0), ..Config::default() };
    let (server, result) = try_connect(cfg, config(&[Dialect::Smb311]));
    assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
    assert_eq!(server.lock().unwrap().log.len(), 2, "NEGOTIATE (1 credit granted) and one SESSION_SETUP");
}

#[test]
fn small_server_io_sizes_are_rejected() {
    let cfg = Config { max_io: 4095, ..Config::default() };
    let (_, result) = try_connect(cfg, config(&[Dialect::Smb311]));
    assert!(matches!(result, Err(Error::Malformed(_))));
}

fn interim(req: &Header, async_id: u64, credits: u16) -> Out {
    let mut h = req.clone();
    h.status = NtStatus::PENDING;
    h.flags = HeaderFlags::SERVER_TO_REDIR;
    h.id = HeaderId::Async { async_id };
    h.credits = credits;
    h.signature = [0; 16];
    Out { plain: crate::smb2::ErrorResponse::default().encode(&h).unwrap(), protect: Protect::Plain }
}

fn oplock_break(session_id: u64) -> Out {
    let mut h = Header::new(Command::OplockBreak);
    h.message_id = u64::MAX;
    h.session_id = session_id;
    let body = OplockBreakNotification { oplock_level: 0, file_id: FileId::new(1, 2) };
    Out { plain: encode_message(&h, &body).unwrap(), protect: Protect::Plain }
}

#[test]
fn interim_responses_are_consumed() {
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            outs.insert(0, interim(req, 77, 3));
            outs.insert(0, interim(req, 77, 0));
            // The final response comes in the async form.
            let mut h = Header::decode(&outs[2].plain).unwrap();
            h.id = HeaderId::Async { async_id: 77 };
            outs[2].plain = encode_message(&h, &crate::smb2::EchoResponse).unwrap();
        }
    });
    let credits = client.engine().credits();
    assert_eq!(credits, client.engine().credit_target());
    block_on(client.echo()).unwrap();
    // The interim grants refill the credit the echo consumed (up to the target); the final response adds its own.
    assert_eq!(client.engine().credits(), credits + 1, "interim credits are granted up to the target");
    block_on(client.echo()).unwrap();

    // A different AsyncId in the final response, STATUS_PENDING in a sync header, and too many interim responses.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            outs.insert(0, interim(req, 1, 1));
            let mut h = Header::decode(&outs[1].plain).unwrap();
            h.id = HeaderId::Async { async_id: 2 };
            outs[1].plain = encode_message(&h, &crate::smb2::EchoResponse).unwrap();
        }
    });
    assert!(matches!(block_on(client.echo()), Err(Error::Malformed(_))));
    assert_poisoned(&mut client);

    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            let mut out = interim(req, 1, 1);
            out.plain[16] &= !(HeaderFlags::ASYNC_COMMAND.bits() as u8);
            outs.insert(0, out);
        }
    });
    assert!(matches!(block_on(client.echo()), Err(Error::Malformed(_))));

    let limits = Limits::default().with_max_interim_responses(3);
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]).with_limits(limits));
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            for _ in 0..4 {
                outs.insert(0, interim(req, 9, 1));
            }
        }
    });
    assert!(matches!(block_on(client.echo()), Err(Error::LimitExceeded(_))));
    assert_poisoned(&mut client);
}

/// Set the CreditResponse of a response message.
fn set_credits(message: &mut [u8], credits: u16) {
    message[14..16].copy_from_slice(&credits.to_le_bytes());
}

#[test]
fn unauthenticated_interim_credits_are_capped() {
    // One credit per response: the client holds exactly one credit between requests.
    let (server, mut client) = connect(Config { grant: Some(1), ..Config::default() }, config(&[Dialect::Smb311]));
    assert_eq!(client.engine().credits(), 1);
    let target = client.engine().credit_target();
    assert!((5..1000).contains(&target), "{target}");
    // Below the target an interim grant is honoured ([MS-SMB2] 3.2.5.1.4): 0 + 3 + 1 from the final response.
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            outs.insert(0, interim(req, 7, 3));
        }
    });
    block_on(client.echo()).unwrap();
    assert_eq!(client.engine().credits(), 4);
    // Unsigned interim responses ([MS-SMB2] 3.2.5.1.3) granting 65535 credits each cannot raise the window above the
    // credit target; the final (signed) response grants nothing here.
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            set_credits(&mut outs[0].plain, 0);
            for _ in 0..60 {
                outs.insert(0, interim(req, 9, u16::MAX));
            }
        }
    });
    block_on(client.echo()).unwrap();
    assert_eq!(client.engine().credits(), target);
    // Signed final responses are still honoured as before, beyond the target too.
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            set_credits(&mut outs[0].plain, 100);
        }
    });
    block_on(client.echo()).unwrap();
    assert_eq!(client.engine().credits(), target - 1 + 100);
    // And an interim grant never takes away credits held above the target.
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            set_credits(&mut outs[0].plain, 0);
            outs.insert(0, interim(req, 3, u16::MAX));
        }
    });
    block_on(client.echo()).unwrap();
    assert_eq!(client.engine().credits(), target - 2 + 100);
}

#[test]
fn unsolicited_breaks() {
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    // Discarded: no session, and our session with a valid signature.
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            outs.insert(0, oplock_break(0));
            let mut signed = oplock_break(SESSION_ID);
            signed.protect = Protect::Sign;
            outs.insert(0, signed);
        }
    });
    block_on(client.echo()).unwrap();
    // Claims our session without a signature: rejected.
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            outs.insert(0, oplock_break(SESSION_ID));
        }
    });
    assert!(matches!(block_on(client.echo()), Err(Error::Security(_))));
    assert_poisoned(&mut client);
    // Unsolicited message that is not a break, and a malformed break.
    for edit in [|m: &mut Vec<u8>| m[12] = Command::Echo.code() as u8, |m: &mut Vec<u8>| m.truncate(HEADER_LEN + 10)] {
        let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
        set_hook(&server, move |req, outs| {
            if req.command == Command::Echo {
                let mut out = oplock_break(0);
                edit(&mut out.plain);
                outs.insert(0, out);
            }
        });
        assert!(matches!(block_on(client.echo()), Err(Error::Malformed(_))));
    }
    assert!(BreakNotification::decode(&oplock_break(0).plain).is_ok());
}

#[test]
fn rejects_unprotected_or_forged_responses() {
    for dialect in Dialect::ALL {
        for (protect, what) in [(Protect::Plain, "unsigned"), (Protect::CorruptSignature, "bad signature")] {
            let (server, mut client) = connect(Config::default(), config(&[dialect]));
            set_hook(&server, protect_once(Command::Echo, protect));
            assert!(matches!(block_on(client.echo()), Err(Error::Security(_))), "{dialect} {what}");
            assert_poisoned(&mut client);
        }
        // An unsigned error status is rejected too.
        let (server, mut client) = connect(Config::default(), config(&[dialect]));
        set_hook(&server, move |req, outs| {
            if req.command == Command::Create {
                outs[0].plain[8..12].copy_from_slice(&NtStatus::ACCESS_DENIED.0.to_le_bytes());
                outs[0].protect = Protect::Plain;
            }
        });
        let tree = block_on(client.tree_connect("public")).unwrap();
        assert!(matches!(block_on(client.create(tree, "x", &CreateOptions::new())), Err(Error::Security(_)) | Err(Error::Malformed(_))));
        assert_poisoned(&mut client);
    }
    // Unencrypted (but signed) response to an encrypted request on an encrypted share.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    let tree = block_on(client.tree_connect("secure")).unwrap();
    set_hook(&server, protect_once(Command::Create, Protect::Sign));
    assert!(matches!(block_on(client.create(tree, "", &CreateOptions::new())), Err(Error::Security(_))));
    assert_poisoned(&mut client);
    // An encrypted response is acceptable even when the request was only signed.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    set_hook(&server, protect_once(Command::Echo, Protect::Encrypt));
    block_on(client.echo()).unwrap();
    block_on(client.echo()).unwrap();
    // Tampered ciphertext (messages 0-2 are NEGOTIATE and SESSION_SETUP).
    let (_, mut transport) = start(Config { session_encrypt: true, ..Config::default() });
    transport.tamper = Some(Box::new(|i, m| {
        if i >= 3 {
            let last = m.len() - 1;
            m[last] ^= 1;
        }
    }));
    let mut tampered = block_on(Client::connect(config(&[Dialect::Smb311]), transport, env())).unwrap();
    assert!(matches!(block_on(tampered.echo()), Err(Error::Security(_))));
    assert_poisoned(&mut tampered);
}

#[test]
fn rejects_mismatched_headers() {
    let cases: [(&str, Mutation); 5] = [
        ("message id", |m| m[24] ^= 1),
        ("command", |m| m[12] = Command::Flush.code() as u8),
        ("session id", |m| m[40] ^= 1),
        ("tree id", |m| m[36] ^= 1),
        ("not a response", |m| m[16] &= !1),
    ];
    for (what, edit) in cases {
        let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
        let tree = block_on(client.tree_connect("public")).unwrap();
        set_hook(&server, edit_once(Command::Create, edit));
        let result = block_on(client.create(tree, "", &CreateOptions::new()));
        assert!(matches!(result, Err(Error::Malformed(_)) | Err(Error::Security(_))), "{what}: {result:?}");
        assert_poisoned(&mut client);
    }
}

#[test]
fn rejects_malformed_bodies() {
    let cases: [(Command, Mutation); 4] = [
        (Command::Read, |m| m.truncate(HEADER_LEN + 10)),
        (Command::Read, |m| m[HEADER_LEN + 4] = 0xFF),
        (Command::Create, |m| m[HEADER_LEN] = 0x10),
        (Command::QueryInfo, |m| m.truncate(m.len() - 1)),
    ];
    for (command, edit) in cases {
        let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
        let tree = block_on(client.tree_connect("public")).unwrap();
        server.lock().unwrap().put_file("f", b"hello");
        let open = block_on(client.create(tree, "f", &CreateOptions::new())).unwrap();
        set_hook(&server, edit_once(command, edit));
        let result = match command {
            Command::Read => block_on(client.read(tree, open.file_id, 0, 5)).map(drop),
            Command::Create => block_on(client.create(tree, "f", &CreateOptions::new())).map(drop),
            _ => block_on(client.query_info(tree, open.file_id)).map(drop),
        };
        assert!(matches!(result, Err(Error::Malformed(_))), "{command}: {result:?}");
        assert_poisoned(&mut client);
    }
    // A READ response with more data than requested.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    let tree = block_on(client.tree_connect("public")).unwrap();
    server.lock().unwrap().put_file("f", b"hello world");
    let open = block_on(client.create(tree, "f", &CreateOptions::new())).unwrap();
    set_hook(&server, |req, outs| {
        if req.command == Command::Read {
            let h = Header::decode(&outs[0].plain).unwrap();
            outs[0].plain = encode_message(&h, &crate::smb2::ReadResponse { data_remaining: 0, data: b"hello world".to_vec() }).unwrap();
        }
    });
    assert!(matches!(block_on(client.read(tree, open.file_id, 0, 5)), Err(Error::Malformed(_))));
}

#[test]
fn server_statuses_do_not_poison() {
    let (_, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    assert_eq!(status(block_on(client.tree_connect("missing"))), NtStatus::BAD_NETWORK_NAME);
    let tree = block_on(client.tree_connect("public")).unwrap();
    assert_eq!(status(block_on(client.create(tree, "missing", &CreateOptions::new()))), NtStatus::OBJECT_NAME_NOT_FOUND);
    let create = CreateOptions::new().write(true).delete(true).disposition(Disposition::Create);
    let a = block_on(client.create(tree, "a", &create)).unwrap();
    let b = block_on(client.create(tree, "b", &create)).unwrap();
    assert_eq!(status(block_on(client.create(tree, "a", &create))), NtStatus::OBJECT_NAME_COLLISION);
    assert_eq!(status(block_on(client.rename(tree, b.file_id, "a", false))), NtStatus::OBJECT_NAME_COLLISION);
    block_on(client.rename(tree, b.file_id, "a", true)).unwrap();
    block_on(client.close(tree, a.file_id)).unwrap();
    assert_eq!(status(block_on(client.close(tree, a.file_id))), NtStatus::FILE_CLOSED);
    assert!(matches!(block_on(client.create(TreeId(999), "a", &create)), Err(Error::InvalidArgument(_))));
    assert!(matches!(block_on(client.tree_connect("a\\b")), Err(Error::InvalidArgument(_))));
    block_on(client.echo()).unwrap();
}

#[test]
fn wrong_password_and_guest_sessions() {
    let wrong = ClientConfig::new(SERVER, Credentials::new(USER, "wrong")).with_dialects([Dialect::Smb311]);
    let (_, result) = try_connect(Config::default(), wrong);
    assert_eq!(status(result), NtStatus::LOGON_FAILURE);
    for dialect in [Dialect::Smb210, Dialect::Smb311] {
        let (_, result) = try_connect(Config { guest: true, ..Config::default() }, config(&[dialect]));
        assert!(matches!(result, Err(Error::Auth(_))), "{result:?}");
    }
    let anonymous = ClientConfig::new(SERVER, Credentials::new("", "")).with_dialects([Dialect::Smb311]);
    let (_, result) = try_connect(Config::default(), anonymous);
    assert!(matches!(result, Err(Error::InvalidArgument(_))), "anonymous is refused by configuration validation: {result:?}");
}

fn rewrite_negotiate(edit: impl Fn(&mut NegotiateResponse) + Send + 'static) -> impl FnMut(&Header, &mut Vec<Out>) + Send + 'static {
    move |req, outs| {
        if req.command == Command::Negotiate {
            let (h, mut body) = decode_message::<NegotiateResponse>(&outs[0].plain).unwrap();
            edit(&mut body);
            outs[0].plain = encode_message(&h, &body).unwrap();
        }
    }
}

fn connect_with_hook(hook: impl FnMut(&Header, &mut Vec<Out>) + Send + 'static, config: ClientConfig) -> crate::Result<TestClient> {
    let (server, transport) = start(Config::default());
    set_hook(&server, hook);
    block_on(Client::connect(config, transport, env()))
}

#[test]
fn rejects_negotiation_outside_the_offer() {
    let only_3x = config(&[Dialect::Smb300, Dialect::Smb302, Dialect::Smb311]);
    let result = connect_with_hook(
        rewrite_negotiate(|b| {
            b.dialect_revision = 0x0210;
            b.contexts.clear();
        }),
        only_3x.clone(),
    );
    assert!(matches!(result, Err(Error::Security(_))), "dialect not offered: {result:?}");
    let result = connect_with_hook(
        rewrite_negotiate(|b| {
            b.dialect_revision = 0x02FF;
            b.contexts.clear();
        }),
        only_3x.clone(),
    );
    assert!(matches!(result, Err(Error::Malformed(_))), "wildcard");
    let set_context = |ctx: NegotiateContext| {
        rewrite_negotiate(move |b| {
            b.contexts.retain(|c| c.context_type() != ctx.context_type());
            b.contexts.push(ctx.clone());
        })
    };
    let restricted = config(&[Dialect::Smb311]).with_ciphers([Cipher::Aes128Ccm]).with_signing_algorithms([SigningAlgorithm::AesCmac]);
    let cases = [
        (NegotiateContext::Encryption { ciphers: vec![2] }, "cipher not offered"),
        (NegotiateContext::Encryption { ciphers: vec![9] }, "unknown cipher"),
        (NegotiateContext::Encryption { ciphers: vec![1, 1] }, "two ciphers"),
        (NegotiateContext::Signing { algorithms: vec![2] }, "signing not offered"),
        (NegotiateContext::Signing { algorithms: vec![1, 1] }, "two signing algorithms"),
        (NegotiateContext::PreauthIntegrity { hash_algorithms: vec![2], salt: vec![] }, "unknown hash"),
        (NegotiateContext::PreauthIntegrity { hash_algorithms: vec![1, 1], salt: vec![] }, "two hashes"),
        (NegotiateContext::Other { context_type: 3, data: vec![1, 0, 0, 0, 0, 0, 0, 0, 1, 0] }, "compression not offered"),
    ];
    for (ctx, what) in cases {
        let result = connect_with_hook(set_context(ctx), restricted.clone());
        assert!(matches!(result, Err(Error::Security(_)) | Err(Error::Malformed(_))), "{what}: {result:?}");
    }
    let result = connect_with_hook(rewrite_negotiate(|b| b.contexts.retain(|c| c.context_type() != 1)), restricted.clone());
    assert!(matches!(result, Err(Error::Malformed(_))), "missing preauth context");
    // Cipher 0 means no encryption; fine unless encryption is required.
    let none = || set_context(NegotiateContext::Encryption { ciphers: vec![0] });
    assert_eq!(connect_with_hook(none(), restricted.clone()).unwrap().session().cipher, None);
    assert!(matches!(connect_with_hook(none(), restricted.with_encryption(EncryptionPolicy::Required)), Err(Error::Unsupported(_))));
}

#[test]
fn preauth_integrity_detects_tampering() {
    // Changing the NEGOTIATE response in flight (here: its salt) changes the client's preauth hash, so the keys
    // differ and the server's final SESSION_SETUP signature does not verify.
    let (_, mut transport) = start(Config::default());
    transport.tamper = Some(Box::new(|i, m| {
        if i == 0 {
            let pos = m.windows(32).position(|w| w == [7; 32]).unwrap();
            m[pos] ^= 1;
        }
    }));
    let result = block_on(Client::connect(config(&[Dialect::Smb311]), transport, env()));
    assert!(matches!(result, Err(Error::Security(_))), "{result:?}");
}

#[test]
fn validate_negotiate() {
    // Downgrade from 3.0.2 to 3.0 by rewriting the dialect in flight: VALIDATE_NEGOTIATE_INFO reports the truth.
    for (tamper, dialects) in [
        (&(|m: &mut Vec<u8>| m[HEADER_LEN + 4] = 0x00) as &(dyn Fn(&mut Vec<u8>) + Sync), &[Dialect::Smb300, Dialect::Smb302][..]),
        (&|m: &mut Vec<u8>| m[HEADER_LEN + 24] &= !0x40, &[Dialect::Smb302]),
    ] {
        let (_, mut transport) = start(Config::default());
        transport.tamper = Some(Box::new(move |i, m| {
            if i == 0 {
                tamper(m);
            }
        }));
        let mut client = block_on(Client::connect(config(dialects), transport, env())).unwrap();
        assert!(matches!(block_on(client.tree_connect("public")), Err(Error::Security(_))));
        assert_poisoned(&mut client);
    }
    // The request carries exactly our NEGOTIATE parameters.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb210, Dialect::Smb300]));
    block_on(client.tree_connect("public")).unwrap();
    let vneg = server.lock().unwrap().vneg_request.clone().unwrap();
    assert_eq!(vneg.dialects, [0x0210, 0x0300]);
    assert_eq!(vneg.security_mode.bits(), 2);
    // Sent once per connection.
    block_on(client.tree_connect("public")).unwrap();
    let count = server.lock().unwrap().log.iter().filter(|l| l.header.command == Command::Ioctl).count();
    assert_eq!(count, 1);
    // A downgrade to 2.1 when 3.0 was offered is validated as well.
    let (server, mut client) =
        connect(Config { dialects: vec![Dialect::Smb210], ..Config::default() }, config(&[Dialect::Smb210, Dialect::Smb300]));
    block_on(client.tree_connect("public")).unwrap();
    assert!(server.lock().unwrap().vneg_request.is_some());
    // Error statuses: ACCESS_DENIED terminates; other signed errors are accepted ([MS-SMB2] 3.2.5.14.12).
    for (status, ok) in [(NtStatus::ACCESS_DENIED, false), (NtStatus::NOT_SUPPORTED, true), (NtStatus::INVALID_DEVICE_REQUEST, true)] {
        let (_, mut client) = connect(Config { vneg_status: Some(status), ..Config::default() }, config(&[Dialect::Smb300]));
        assert_eq!(block_on(client.tree_connect("public")).is_ok(), ok, "{status}");
    }
    // ... but not unsigned ones.
    let (server, mut client) =
        connect(Config { vneg_status: Some(NtStatus::NOT_SUPPORTED), ..Config::default() }, config(&[Dialect::Smb300]));
    set_hook(&server, protect_once(Command::Ioctl, Protect::Plain));
    assert!(matches!(block_on(client.tree_connect("public")), Err(Error::Security(_))));
    // A reply whose content differs from the NEGOTIATE response.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb300]));
    set_hook(&server, |req, outs| {
        if req.command == Command::Ioctl {
            let (h, mut body) = decode_message::<IoctlResponse>(&outs[0].plain).unwrap();
            body.output[4] ^= 1;
            outs[0].plain = encode_message(&h, &body).unwrap();
        }
    });
    assert!(matches!(block_on(client.tree_connect("public")), Err(Error::Security(_))));
}

#[test]
fn failed_validate_negotiate_poisons() {
    // The TREE_CONNECT response grants no credits, so FSCTL_VALIDATE_NEGOTIATE_INFO cannot be sent. A later tree
    // connect must not succeed without validation ([MS-SMB2] 3.2.5.5): the client is poisoned.
    let (server, mut client) = connect(Config { grant: Some(1), ..Config::default() }, config(&[Dialect::Smb300]));
    set_hook(&server, edit_once(Command::TreeConnect, |m| set_credits(m, 0)));
    assert!(matches!(block_on(client.tree_connect("public")), Err(Error::LimitExceeded(_))));
    assert!(matches!(block_on(client.tree_connect("public")), Err(Error::Poisoned)));
    assert!(server.lock().unwrap().vneg_request.is_none());
    // A signed error status other than STATUS_ACCESS_DENIED still completes validation and leaves the client usable.
    let (_, mut client) = connect(Config { vneg_status: Some(NtStatus::NOT_SUPPORTED), ..Config::default() }, config(&[Dialect::Smb300]));
    block_on(client.tree_connect("public")).unwrap();
    block_on(client.echo()).unwrap();
}

#[test]
fn duplicate_tree_id_is_malformed() {
    // A second TREE_CONNECT answered with the TreeId of the connected unencrypted share would otherwise replace
    // that tree's TreeConnect.EncryptData.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    let public = block_on(client.tree_connect("public")).unwrap();
    let mut seen = 0;
    set_hook(&server, move |req, outs| {
        if req.command == Command::TreeConnect {
            seen += 1;
            if seen == 1 {
                outs[0].plain[36..40].copy_from_slice(&public.0.to_le_bytes());
            }
        }
    });
    assert!(matches!(block_on(client.tree_connect("secure")), Err(Error::Malformed(_))));
    assert_poisoned(&mut client);
    // Distinct TreeIds, and a TreeId reused after its tree was disconnected, are fine.
    let (_, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    let a = block_on(client.tree_connect("public")).unwrap();
    let b = block_on(client.tree_connect("public")).unwrap();
    assert_ne!(a, b);
    block_on(client.tree_disconnect(a)).unwrap();
    block_on(client.echo()).unwrap();
}

#[test]
fn create_granting_an_oplock_is_malformed() {
    // [MS-SMB2] 3.3.5.9: never a higher oplock level than requested; we request SMB2_OPLOCK_LEVEL_NONE.
    for level in [0x01u8, 0x08, 0x09, 0xFF] {
        let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
        let tree = block_on(client.tree_connect("public")).unwrap();
        server.lock().unwrap().put_file("f", b"x");
        set_hook(&server, edit_once(Command::Create, move |m| m[HEADER_LEN + 2] = level));
        assert!(matches!(block_on(client.create(tree, "f", &CreateOptions::new())), Err(Error::Malformed(_))), "{level:#x}");
        assert_poisoned(&mut client);
    }
}

#[test]
fn transport_errors_poison() {
    let (_, mut transport) = start(Config::default());
    transport.fail_send = Some(3);
    let mut client = block_on(Client::connect(config(&[Dialect::Smb311]), transport, env())).unwrap();
    assert!(matches!(block_on(client.echo()), Err(Error::Transport(_))));
    assert_poisoned(&mut client);
    // A closed connection while waiting for a response.
    let (server, mut client) = connect(Config::default(), config(&[Dialect::Smb311]));
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            outs.clear();
        }
    });
    assert!(matches!(block_on(client.echo()), Err(Error::Transport(_))));
    assert_poisoned(&mut client);
}

#[test]
fn dropped_request_poisons() {
    let (_, transport) = start(Config::default());
    let hold = Arc::clone(&transport.hold);
    let mut client = block_on(Client::connect(config(&[Dialect::Smb311]), transport, env())).unwrap();
    hold.store(true, Ordering::SeqCst);
    {
        let mut echo = std::pin::pin!(client.echo());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(echo.as_mut().poll(&mut cx).is_pending());
    }
    hold.store(false, Ordering::SeqCst);
    assert_poisoned(&mut client);
    assert!(matches!(block_on(client.tree_connect("public")), Err(Error::Poisoned)));
}

#[test]
fn driver_runs_a_workflow() {
    let server = Arc::new(Mutex::new(Server::new(Config::default())));
    let mut driver = Driver::new(|transport| async move {
        let mut client = Client::connect(config(&[Dialect::Smb311]), transport, env()).await?;
        let shares = client.list_shares().await?;
        client.logoff().await?;
        Ok::<_, Error>(shares)
    });
    assert!(matches!(driver.advance(Some(vec![1])), Err(Error::InvalidArgument(_))), "message before start");

    let mut driver = Driver::new(|transport| async move {
        let mut client = Client::connect(config(&[Dialect::Smb311]), transport, env()).await?;
        let shares = client.list_shares().await?;
        client.logoff().await?;
        Ok::<_, Error>(shares)
    });
    let mut pending = std::collections::VecDeque::new();
    let mut step = driver.advance(None).unwrap();
    let mut sends = 0;
    let shares = loop {
        step = match step {
            Step::Send(message) => {
                sends += 1;
                pending.extend(server.lock().unwrap().handle(&message).unwrap());
                driver.advance(pending.pop_front()).unwrap()
            }
            Step::Receive => driver.advance(pending.pop_front()).unwrap(),
            Step::Done(result) => break result.unwrap(),
        };
    };
    assert_eq!(shares.len(), 3);
    assert!(sends > 8);
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument(_))), "after Done");

    // No message after Send.
    let mut driver = Driver::new(|transport| Client::connect(config(&[Dialect::Smb311]), transport, env()));
    assert!(matches!(driver.advance(None).unwrap(), Step::Send(_)));
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument(_))));
    assert!(matches!(driver.advance(Some(vec![])), Err(Error::InvalidArgument(_))), "unusable after misuse");

    // A workflow waiting on something else.
    let mut driver = Driver::new(|_transport| std::future::pending::<()>());
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument(_))));

    // Two sends without a receive fail inside the workflow.
    let mut driver = Driver::new(|mut transport| async move {
        transport.send(vec![1]).await?;
        transport.send(vec![2]).await
    });
    assert!(matches!(driver.advance(None), Err(Error::InvalidArgument(_))));

    // Interim responses surface as Step::Receive.
    let server = Arc::new(Mutex::new(Server::new(Config::default())));
    set_hook(&server, |req, outs| {
        if req.command == Command::Echo {
            outs.insert(0, interim(req, 5, 1));
        }
    });
    let mut driver = Driver::new(|transport| async move {
        let mut client = Client::connect(config(&[Dialect::Smb311]), transport, env()).await?;
        client.echo().await
    });
    let mut pending = std::collections::VecDeque::new();
    let mut step = driver.advance(None).unwrap();
    let mut receives = 0;
    loop {
        step = match step {
            Step::Send(message) => {
                pending.extend(server.lock().unwrap().handle(&message).unwrap());
                driver.advance(pending.pop_front()).unwrap()
            }
            Step::Receive => {
                receives += 1;
                driver.advance(pending.pop_front()).unwrap()
            }
            Step::Done(result) => break result.unwrap(),
        };
    }
    assert_eq!(receives, 1);
}

#[test]
fn directory_listing_pages_and_limits() {
    let (server, mut client) =
        connect(Config::default(), config(&[Dialect::Smb311]).with_limits(Limits::default().with_max_transact_bytes(4096)));
    let tree = block_on(client.tree_connect("public")).unwrap();
    {
        let mut s = server.lock().unwrap();
        s.put_dir("d");
        for i in 0..300 {
            s.put_file(&format!("d\\file-{i:04}-é𝄞"), b"");
        }
    }
    let dir = block_on(client.create(tree, "d", &CreateOptions::new().directory())).unwrap();
    let entries = block_on(client.query_directory(tree, dir.file_id, "")).unwrap();
    // `.` and `..` are dropped.
    assert_eq!(entries.len(), 300);
    assert!(!entries.iter().any(crate::smb2::DirectoryEntry::is_dot_or_dot_dot));
    assert!(entries.iter().any(|e| e.name == "file-0299-é𝄞"));
    let pages = server.lock().unwrap().log.iter().filter(|l| l.header.command == Command::QueryDirectory).count();
    assert!(pages > 5, "{pages} pages");
    // Too many entries: an error, but the connection stays usable.
    let (server, mut client) =
        connect(Config::default(), config(&[Dialect::Smb311]).with_limits(Limits::default().with_max_directory_entries(100)));
    let tree = block_on(client.tree_connect("public")).unwrap();
    for i in 0..300 {
        server.lock().unwrap().put_file(&format!("f{i}"), b"");
    }
    let dir = block_on(client.create(tree, "", &CreateOptions::new().directory())).unwrap();
    assert!(matches!(block_on(client.query_directory(tree, dir.file_id, "*")), Err(Error::LimitExceeded(_))));
    block_on(client.echo()).unwrap();
    // An empty page with STATUS_SUCCESS would loop forever: rejected.
    set_hook(&server, |req, outs| {
        if req.command == Command::QueryDirectory {
            let h = Header::decode(&outs[0].plain).unwrap();
            outs[0].plain = encode_message(&h, &crate::smb2::QueryDirectoryResponse { output: vec![] }).unwrap();
        }
    });
    assert!(matches!(block_on(client.query_directory(tree, dir.file_id, "*")), Err(Error::Malformed(_))));
}

#[test]
fn share_enumeration_limits() {
    let (_, mut client) = connect(Config::default(), config(&[Dialect::Smb311]).with_limits(Limits::default().with_max_shares(2)));
    assert!(matches!(block_on(client.list_shares()), Err(Error::LimitExceeded(_))));
    // The pipe was closed and IPC$ disconnected: the client is still usable.
    block_on(client.echo()).unwrap();
    assert!(block_on(client.list_shares()).is_err());
}

#[test]
fn debug_output_has_no_secrets() {
    let (_, client) = connect(Config::default(), config(&[Dialect::Smb311]));
    let text = format!("{client:?} {:?}", config(&[Dialect::Smb311]));
    assert!(!text.contains(PASSWORD));
    assert!(text.contains("<redacted>"));
}
