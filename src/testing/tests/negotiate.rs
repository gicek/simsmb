//! NEGOTIATE ([MS-SMB2] 3.3.5.4) and connection-state rules.

use super::*;

#[test]
fn selects_each_dialect_and_the_greatest_common_one() {
    for d in Dialect::ALL {
        let mut c = Client::new(server());
        let r: NegotiateResponse = c.negotiate(&[d]).ok().unwrap();
        assert_eq!(r.dialect_revision, d.revision());
        assert!(r.security_mode.contains(SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED));
        assert_eq!(r.server_guid, *b"simsmb-memserver");
        assert!(!r.security_buffer.is_empty(), "NegTokenInit2 hint");
        assert_eq!(r.capabilities.contains(Capabilities::LARGE_MTU), d != Dialect::Smb202);
        assert_eq!(r.capabilities.contains(Capabilities::ENCRYPTION), matches!(d, Dialect::Smb300 | Dialect::Smb302));
        assert_eq!(r.contexts.is_empty(), d != Dialect::Smb311);
        assert_eq!(r.max_read_size, if d == Dialect::Smb202 { 65536 } else { 1 << 20 });
        assert_eq!(c.server.negotiated(c.conn).unwrap().dialect, d);
    }
    let mut c = Client::new(server().with_dialects(&[Dialect::Smb210, Dialect::Smb302]));
    let r: NegotiateResponse = c.negotiate(&Dialect::ALL).ok().unwrap();
    assert_eq!(r.dialect_revision, 0x0302);
    let mut c = Client::new(server().with_dialects(&[Dialect::Smb311]));
    assert_eq!(c.negotiate(&[Dialect::Smb210, Dialect::Smb300]).status(), NtStatus::NOT_SUPPORTED);
}

#[test]
fn smb311_contexts_follow_server_preference() {
    let mut c = Client::new(server().with_ciphers(&[Cipher::Aes256Ccm, Cipher::Aes128Gcm]));
    c.offer_ciphers = vec![1, 2, 3];
    c.offer_signing = vec![0, 1, 2];
    let r: NegotiateResponse = c.negotiate(&[Dialect::Smb311]).ok().unwrap();
    assert_eq!(r.contexts.len(), 3);
    assert!(
        matches!(&r.contexts[0], NegotiateContext::PreauthIntegrity { hash_algorithms, salt } if hash_algorithms == &[1] && salt.len() == 32)
    );
    assert_eq!(r.contexts[1], NegotiateContext::Encryption { ciphers: vec![3] });
    assert_eq!(r.contexts[2], NegotiateContext::Signing { algorithms: vec![2] }, "server prefers GMAC");

    // No common cipher: cipher 0 is still sent. No common signing algorithm: AES-CMAC.
    let mut c = Client::new(server().with_ciphers(&[Cipher::Aes256Gcm]).with_signing_algorithms(&[SigningAlgorithm::AesGmac]));
    c.offer_ciphers = vec![1];
    c.offer_signing = vec![0];
    let r: NegotiateResponse = c.negotiate(&[Dialect::Smb311]).ok().unwrap();
    assert_eq!(r.contexts[1], NegotiateContext::Encryption { ciphers: vec![0] });
    assert_eq!(r.contexts[2], NegotiateContext::Signing { algorithms: vec![1] });
    assert_eq!(c.server.negotiated(c.conn).unwrap().cipher, None);

    // Contexts the client did not send are not answered; an empty server list ignores the context.
    let mut c = Client::new(server().with_ciphers(&[]).with_signing_algorithms(&[]));
    let r: NegotiateResponse = c.negotiate(&[Dialect::Smb311]).ok().unwrap();
    assert_eq!(r.contexts.len(), 1);
    let neg = c.server.last_negotiated().unwrap();
    assert_eq!((neg.cipher, neg.signing), (None, SigningAlgorithm::AesCmac));
}

#[test]
fn smb311_context_errors() {
    let base = Client::new(server()).negotiate_request(&[Dialect::Smb311]);
    // Missing preauth context.
    let mut req = base.clone();
    req.contexts.remove(0);
    assert_eq!(Client::new(server()).negotiate_with(req).status(), NtStatus::INVALID_PARAMETER);
    // No SHA-512.
    let mut req = base.clone();
    req.contexts[0] = NegotiateContext::PreauthIntegrity { hash_algorithms: vec![2], salt: vec![] };
    assert_eq!(Client::new(server()).negotiate_with(req).status(), NtStatus(0xC05D_0000));
    // Duplicate contexts are rejected by the codec: STATUS_INVALID_PARAMETER.
    let mut req = base.clone();
    req.contexts.push(NegotiateContext::Encryption { ciphers: vec![1] });
    assert_eq!(Client::new(server()).negotiate_with(req).status(), NtStatus::INVALID_PARAMETER);
    // Unknown contexts and NETNAME are ignored.
    let mut req = base;
    req.contexts.push(NegotiateContext::NetName("srv".into()));
    req.contexts.push(NegotiateContext::Other { context_type: 0x100, data: vec![1, 2, 3] });
    assert_eq!(Client::new(server()).negotiate_with(req).status(), NtStatus::SUCCESS);
}

#[test]
fn smb30_encryption_capability_needs_client_support_and_ccm() {
    let mut c = Client::new(server());
    c.capabilities = Capabilities::LARGE_MTU;
    let r: NegotiateResponse = c.negotiate(&[Dialect::Smb300]).ok().unwrap();
    assert!(!r.capabilities.contains(Capabilities::ENCRYPTION));
    let mut c = Client::new(server().with_ciphers(&[Cipher::Aes128Gcm]));
    let r: NegotiateResponse = c.negotiate(&[Dialect::Smb302]).ok().unwrap();
    assert!(!r.capabilities.contains(Capabilities::ENCRYPTION));
}

#[test]
fn signing_not_required_and_no_large_mtu() {
    let mut c = Client::new(server().with_signing_required(false).with_large_mtu(false).with_max_read_size(1 << 22));
    let r: NegotiateResponse = c.negotiate(&[Dialect::Smb311]).ok().unwrap();
    assert!(!r.security_mode.contains(SecurityMode::SIGNING_REQUIRED));
    assert!(!r.capabilities.contains(Capabilities::LARGE_MTU));
    assert_eq!(r.max_read_size, 65536);
}

#[test]
fn connection_state_rules() {
    // A second NEGOTIATE disconnects without a reply.
    let mut c = Client::new(server());
    c.negotiate(&[Dialect::Smb311]);
    let msg = c.plain(&c.negotiate_request(&[Dialect::Smb311]));
    assert!(c.send_raw(&msg).is_empty());
    assert!(!c.connected());
    assert!(c.send_raw(&msg).is_empty(), "a dead connection stays silent");

    // Anything before NEGOTIATE disconnects.
    let mut c = Client::new(server());
    let msg = c.plain(&EchoRequest);
    assert!(c.send_raw(&msg).is_empty());
    assert!(!c.connected());

    // A signed NEGOTIATE is STATUS_INVALID_PARAMETER.
    let mut c = Client::new(server());
    let mut msg = c.plain(&c.negotiate_request(&[Dialect::Smb210]));
    msg[16] |= 0x08;
    let resp = c.roundtrip(&msg);
    assert_eq!(resp.status(), NtStatus::INVALID_PARAMETER);
    assert!(c.connected());

    // SMB1 and garbage disconnect.
    for bytes in [&b"\xFFSMBr\0\0\0\0"[..], b"junk", b""] {
        let mut c = Client::new(server());
        assert!(c.send_raw(bytes).is_empty());
        assert!(!c.connected());
    }
}

#[test]
fn echo_works_without_a_session() {
    let mut c = Client::new(server());
    c.negotiate(&[Dialect::Smb210]);
    let resp = c.call(&EchoRequest);
    assert_eq!(resp.status(), NtStatus::SUCCESS);
    assert!(resp.header.credits >= 1);
}
