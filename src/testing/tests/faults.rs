//! Each fault hook produces exactly the intended malformed output, once.

use super::*;
use crate::testing::{Fault, NegotiateTamper};

fn echo_raw(c: &mut Client) -> Vec<Vec<u8>> {
    let msg = c.build(&EchoRequest);
    c.send_raw(&msg)
}

/// The signature field and SIGNED flag of a plaintext response.
fn signature(msg: &[u8]) -> (bool, [u8; 16]) {
    (msg[16] & 0x08 != 0, msg[48..64].try_into().unwrap())
}

#[test]
fn corrupt_signature() {
    let mut c = connect(Dialect::Smb311);
    let good = echo_raw(&mut c).remove(0);
    c.server.inject(Fault::CorruptSignature);
    let bad = echo_raw(&mut c).remove(0);
    let (signed, sig) = signature(&bad);
    assert!(signed);
    assert_ne!(sig, signature(&good).1.map(|_| 0));
    let keys = c.keys.as_ref().unwrap();
    assert!(crypto::verify(c.signing, keys.signing_key(), &bad, Role::Server, false).is_err());
    let mut repaired = bad.clone();
    repaired[50] ^= 0x5A;
    repaired[60] ^= 0x01;
    crypto::verify(c.signing, keys.signing_key(), &repaired, Role::Server, false).unwrap();
    assert!(c.server.pending_faults().is_empty());
    {
        let out = echo_raw(&mut c);
        c.open(&out[0])
    };
}

#[test]
fn signature_faults_wait_for_a_signed_response() {
    let mut c = Client::new(server());
    c.server.inject(Fault::StripSignature);
    c.negotiate(&[Dialect::Smb311]);
    assert_eq!(c.server.pending_faults(), [Fault::StripSignature]);
    assert_eq!(c.call(&EchoRequest).status(), NtStatus::SUCCESS);
    assert_eq!(c.server.pending_faults(), [Fault::StripSignature], "unsigned responses leave it queued");
}

#[test]
fn strip_signature() {
    let mut c = connect(Dialect::Smb302);
    c.server.inject(Fault::StripSignature);
    let out = echo_raw(&mut c).remove(0);
    assert_eq!(signature(&out), (false, [0; 16]));
    let h = Header::decode(&out).unwrap();
    assert_eq!((h.command, h.status), (Command::Echo, NtStatus::SUCCESS));
}

#[test]
fn unencrypted() {
    let mut c = connect_with(server(), Dialect::Smb311, "secure");
    c.server.inject(Fault::Unencrypted);
    let out = echo_raw(&mut c).remove(0);
    assert!(out.starts_with(&[0xFE, b'S', b'M', b'B']), "plaintext");
    let resp = c.open(&out);
    assert!(!resp.encrypted && resp.header.flags.contains(HeaderFlags::SIGNED));
    assert!(c.call(&EchoRequest).encrypted, "one-shot");
}

#[test]
fn message_id() {
    let mut c = connect(Dialect::Smb311);
    c.server.inject(Fault::MessageId(999));
    let resp = {
        let out = echo_raw(&mut c);
        c.open(&out[0])
    };
    assert_eq!(resp.header.message_id, 999, "re-signed: open() verified the signature");
    assert_eq!(c.call(&EchoRequest).header.message_id, c.next_mid - 1);
}

#[test]
fn interim_responses() {
    let mut c = connect(Dialect::Smb311);
    let mid = c.next_mid;
    c.server.inject(Fault::Interim(2));
    let out = echo_raw(&mut c);
    assert_eq!(out.len(), 3);
    let msgs: Vec<Resp> = out.iter().map(|m| c.open(m)).collect();
    let async_id = msgs[0].header.async_id().unwrap();
    for (i, r) in msgs.iter().enumerate() {
        assert_eq!(r.header.message_id, mid);
        assert_eq!(r.header.async_id(), Some(async_id));
        assert!(r.header.flags.contains(HeaderFlags::ASYNC_COMMAND));
        assert_eq!(r.status(), if i < 2 { NtStatus::PENDING } else { NtStatus::SUCCESS });
    }
    assert!(msgs[0].header.credits > 0);
    assert_eq!((msgs[1].header.credits, msgs[2].header.credits), (0, 0));
    let _: EchoResponse = msgs[2].body();
}

#[test]
fn oplock_break() {
    let mut c = connect_with(server(), Dialect::Smb210, "share");
    c.server.inject(Fault::OplockBreak);
    let out = echo_raw(&mut c);
    assert_eq!(out.len(), 2);
    let (h, note) = decode_message::<OplockBreakNotification>(&out[0]).unwrap();
    assert_eq!((h.command, h.message_id, h.session_id), (Command::OplockBreak, u64::MAX, 0));
    assert_eq!(note.oplock_level, 0);
    assert_eq!(c.open(&out[1]).header.command, Command::Echo);
}

#[test]
fn truncate() {
    let mut c = connect(Dialect::Smb311);
    c.server.inject(Fault::Truncate(10));
    assert_eq!(echo_raw(&mut c)[0].len(), 10);
    let mut c = connect_with(server(), Dialect::Smb311, "secure");
    c.server.inject(Fault::Truncate(70));
    let out = echo_raw(&mut c).remove(0);
    assert_eq!(out.len(), 70);
    assert!(out.starts_with(&crypto::TRANSFORM_PROTOCOL_ID), "truncated after encryption");
}

#[test]
fn negotiate_tampering() {
    let tamper = |t: NegotiateTamper| {
        let mut c = Client::new(server());
        c.server.inject(Fault::Negotiate(t));
        let req = c.negotiate_request(&[Dialect::Smb302, Dialect::Smb311]);
        let msg = c.plain(&req);
        let out = c.send_raw(&msg);
        let (h, body) = decode_message::<NegotiateResponse>(&out[0]).unwrap();
        assert_eq!(h.status, NtStatus::SUCCESS);
        assert!(c.server.pending_faults().is_empty());
        body
    };
    assert_eq!(tamper(NegotiateTamper::Dialect(Dialect::Smb300)).dialect_revision, 0x0300);
    assert_eq!(tamper(NegotiateTamper::SecurityMode(0)).security_mode, SecurityMode::empty());
    assert_eq!(tamper(NegotiateTamper::Capabilities(0)).capabilities, Capabilities::empty());
    let body = tamper(NegotiateTamper::Cipher(0x7777));
    assert!(body.contexts.iter().any(|c| matches!(c, NegotiateContext::Encryption { ciphers } if ciphers == &[0x7777])));
    let body = tamper(NegotiateTamper::SigningAlgorithm(9));
    assert!(body.contexts.iter().any(|c| matches!(c, NegotiateContext::Signing { algorithms } if algorithms == &[9])));
    let body = tamper(NegotiateTamper::DropContext(1));
    assert!(!body.contexts.iter().any(|c| matches!(c, NegotiateContext::PreauthIntegrity { .. })));
    assert!(body.contexts.iter().any(|c| matches!(c, NegotiateContext::Encryption { .. })));
}

#[test]
fn negotiate_tamper_does_not_change_the_server_view() {
    // The server hashes and keeps the untampered response, so a client that trusts the tampered value fails later.
    let mut c = Client::new(server());
    c.server.inject(Fault::Negotiate(NegotiateTamper::SigningAlgorithm(0)));
    c.negotiate(&[Dialect::Smb311]);
    assert_eq!(c.signing, SigningAlgorithm::HmacSha256);
    assert_eq!(c.server.negotiated(c.conn).unwrap().signing, SigningAlgorithm::AesGmac);
}

#[test]
fn status_for_command() {
    let mut c = connect(Dialect::Smb311);
    c.server.inject(Fault::Status { command: Command::Read, status: NtStatus::NETWORK_NAME_DELETED });
    assert_eq!(c.call(&EchoRequest).status(), NtStatus::SUCCESS, "other commands are untouched");
    let f = c.open_file("hello.txt");
    assert_eq!(c.read(f, 0, 5), Err(NtStatus::NETWORK_NAME_DELETED));
    assert_eq!(c.read(f, 0, 5).unwrap(), b"hello");
    // Applies to SESSION_SETUP too, before authentication.
    let mut c = Client::new(server());
    c.negotiate(&[Dialect::Smb311]);
    c.server.inject(Fault::Status { command: Command::SessionSetup, status: NtStatus::ACCESS_DENIED });
    assert_eq!(c.session_setup(USER, PASSWORD), Err(NtStatus::ACCESS_DENIED));
}

#[test]
fn zero_credits() {
    let mut c = connect(Dialect::Smb311);
    c.server.inject(Fault::ZeroCredits);
    assert_eq!(c.call(&EchoRequest).header.credits, 0);
    assert!(c.call(&EchoRequest).header.credits > 0);
}

#[test]
fn oversize_length() {
    let mut c = connect(Dialect::Smb311);
    let f = c.open_file("hello.txt");
    c.server.inject(Fault::OversizeLength);
    let req = ReadRequest { padding: 0x50, flags: 0, length: 5, offset: 0, file_id: f, minimum_count: 0, remaining_bytes: 0 };
    let resp = c.call(&req);
    assert_eq!(resp.status(), NtStatus::SUCCESS);
    assert!(decode_body::<ReadResponse>(&resp.bytes).is_err(), "DataLength exceeds the message");
    // Error responses: ByteCount.
    c.server.inject(Fault::OversizeLength);
    let resp = c.call(&ReadRequest { offset: 100, ..req });
    assert_eq!(resp.status(), NtStatus::END_OF_FILE);
    assert!(ErrorResponse::decode(&resp.bytes).is_err());
}

#[test]
fn faults_on_the_wire_reach_the_transport() {
    let shared = server().into_shared();
    let mut t = MemoryServer::connect(&shared);
    shared.lock().unwrap().inject(Fault::FailSend);
    let msg =
        encode_message(&Header::new(Command::Negotiate), &Client::new(MemoryServer::new()).negotiate_request(&[Dialect::Smb311])).unwrap();
    assert_eq!(t.send_now(&msg).unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(t.receive_now().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    t.send_now(&msg).unwrap();
    shared.lock().unwrap().inject(Fault::FailReceive);
    assert_eq!(t.receive_now().unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
    let resp = t.receive_now().unwrap();
    assert_eq!(Header::decode(&resp).unwrap().command, Command::Negotiate);
}
