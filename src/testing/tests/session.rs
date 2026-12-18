//! SESSION_SETUP, signing, encryption, VALIDATE_NEGOTIATE_INFO, tree connects and credits.

use super::*;

const CIPHERS: [Cipher; 4] = [Cipher::Aes128Ccm, Cipher::Aes128Gcm, Cipher::Aes256Ccm, Cipher::Aes256Gcm];
const SIGNING: [SigningAlgorithm; 3] = [SigningAlgorithm::HmacSha256, SigningAlgorithm::AesCmac, SigningAlgorithm::AesGmac];

/// Echo, write and read a file: proves signing/encryption works in both directions.
fn exercise(c: &mut Client) {
    let id = c.open_file("probe.txt");
    assert_eq!(c.write(id, 0, b"probe").unwrap(), 5);
    assert_eq!(c.read(id, 0, 100).unwrap(), b"probe");
    c.close(id).unwrap();
    assert_eq!(c.call(&EchoRequest).status(), NtStatus::SUCCESS);
}

#[test]
fn every_dialect_authenticates_and_signs() {
    for d in Dialect::ALL {
        let mut c = connect(d);
        assert!(c.sign && !c.encrypt);
        exercise(&mut c);
        assert_eq!(c.server.file("share", "probe.txt").unwrap(), b"probe");
        assert_eq!(c.server.session_count(), 1);
    }
}

#[test]
fn smb311_every_cipher_and_signing_algorithm() {
    for cipher in CIPHERS {
        for alg in SIGNING {
            let srv = server().with_ciphers(&[cipher]).with_signing_algorithms(&[alg]).with_encrypt_data(true);
            let mut c = connect_with(srv, Dialect::Smb311, "share");
            assert_eq!((c.cipher, c.signing), (Some(cipher), alg));
            assert!(c.encrypt, "session encryption");
            assert!(c.session_flags.contains(SessionFlags::ENCRYPT_DATA));
            exercise(&mut c);
            assert!(c.server.session_encrypted(c.conn));
        }
    }
}

#[test]
fn smb3_encryption_with_ccm_on_30_and_302() {
    for d in [Dialect::Smb300, Dialect::Smb302] {
        let mut c = connect_with(server().with_encrypt_data(true), d, "share");
        assert_eq!(c.cipher, Some(Cipher::Aes128Ccm));
        assert!(c.encrypt);
        exercise(&mut c);
        // An unencrypted (but signed) request on an encrypted session is refused.
        c.encrypt = false;
        assert_eq!(c.call(&EchoRequest).status(), NtStatus::SUCCESS, "ECHO needs no session");
        let resp = c.call(&FlushRequest { file_id: FileId::ANY });
        assert_eq!(resp.status(), NtStatus::ACCESS_DENIED);
        assert!(resp.encrypted, "responses on an encrypted session are encrypted");
    }
}

#[test]
fn global_encryption_rejects_clients_that_cannot_encrypt() {
    for d in [Dialect::Smb202, Dialect::Smb210] {
        let mut c = Client::new(server().with_encrypt_data(true));
        c.negotiate(&[d]);
        assert_eq!(c.session_setup(USER, PASSWORD), Err(NtStatus::ACCESS_DENIED));
    }
    // 3.x without the encryption capability, and 3.1.1 without a common cipher.
    let mut c = Client::new(server().with_encrypt_data(true));
    c.capabilities = Capabilities::LARGE_MTU;
    c.negotiate(&[Dialect::Smb302]);
    assert_eq!(c.session_setup(USER, PASSWORD), Err(NtStatus::ACCESS_DENIED));
    let mut c = Client::new(server().with_encrypt_data(true).with_ciphers(&[Cipher::Aes256Gcm]));
    c.offer_ciphers = vec![1];
    c.negotiate(&[Dialect::Smb311]);
    assert_eq!(c.session_setup(USER, PASSWORD), Err(NtStatus::ACCESS_DENIED));
    // Without RejectUnencryptedAccess a 2.1 client gets an unencrypted session.
    let srv = server().with_encrypt_data(true).with_reject_unencrypted_access(false);
    let mut c = connect_with(srv, Dialect::Smb210, "share");
    assert!(!c.encrypt);
    exercise(&mut c);
}

#[test]
fn encrypted_share() {
    // 3.x: the share flag turns on encryption for the tree only.
    for d in [Dialect::Smb300, Dialect::Smb311] {
        let mut c = connect_with(server(), d, "secure");
        assert!(c.encrypt);
        let tree = c.tree_id;
        exercise(&mut c);
        c.encrypt = false;
        assert_eq!(c.call(&FlushRequest { file_id: FileId::ANY }).status(), NtStatus::ACCESS_DENIED);
        // Another, unencrypted tree on the same session still works in plain text.
        c.tree_connect("share").unwrap();
        assert!(!c.encrypt);
        exercise(&mut c);
        c.tree_id = tree;
        c.encrypt = true;
        assert_eq!(c.call(&TreeDisconnectRequest).status(), NtStatus::SUCCESS);
    }
    for d in [Dialect::Smb202, Dialect::Smb210] {
        let mut c = connect_with(server(), d, "share");
        assert_eq!(c.tree_connect("secure").unwrap_err(), NtStatus::ACCESS_DENIED);
    }
}

#[test]
fn logon_failures() {
    for d in [Dialect::Smb210, Dialect::Smb311] {
        let mut c = Client::new(server());
        c.negotiate(&[d]);
        assert_eq!(c.session_setup(USER, "wrong"), Err(NtStatus::LOGON_FAILURE));
        assert_eq!(c.server.session_count(), 0, "failed session is removed");
        assert_eq!(c.session_setup("mallory", PASSWORD), Err(NtStatus::LOGON_FAILURE));
        assert!(c.connected());
        c.session_setup(USER, PASSWORD).unwrap();
        // User names match case-insensitively.
        let mut c = Client::new(server());
        c.negotiate(&[d]);
        c.session_setup("ALICE", PASSWORD).unwrap();
    }
}

#[test]
fn ntlm_options() {
    for (kx, ts) in [(false, true), (true, false), (false, false)] {
        let srv = server().with_ntlm_key_exchange(kx).with_ntlm_timestamp(ts).with_dns_names("mem.test", "memsrv.mem.test");
        let mut c = connect_with(srv, Dialect::Smb311, "share");
        exercise(&mut c);
    }
}

#[test]
fn session_setup_protocol_errors() {
    let mut c = Client::new(server());
    c.negotiate(&[Dialect::Smb311]);
    // Garbage token.
    let req = SessionSetupRequest {
        flags: 0,
        security_mode: 1,
        capabilities: Capabilities::empty(),
        previous_session_id: 0,
        security_buffer: vec![1, 2, 3],
    };
    assert_eq!(c.call(&req).status(), NtStatus::INVALID_PARAMETER);
    // Binding is not supported.
    let req = SessionSetupRequest { flags: SESSION_FLAG_BINDING, ..req };
    assert_eq!(c.call(&req).status(), NtStatus::REQUEST_NOT_ACCEPTED);
    // Unknown session id.
    c.session_id = 0x1234;
    let req = SessionSetupRequest { flags: 0, ..req };
    assert_eq!(c.call(&req).status(), NtStatus::USER_SESSION_DELETED);
    // Re-authentication of a valid session is refused.
    c.session_id = 0;
    c.session_setup(USER, PASSWORD).unwrap();
    let resp = c.call(&SessionSetupRequest { flags: 0, ..req });
    assert_eq!(resp.status(), NtStatus::REQUEST_NOT_ACCEPTED);
}

#[test]
fn requests_need_a_valid_session() {
    let mut c = Client::new(server());
    c.negotiate(&[Dialect::Smb311]);
    let resp = c.call(&TreeConnectRequest { flags: 0, path: "\\\\MEMSRV\\share".into() });
    assert_eq!(resp.status(), NtStatus::USER_SESSION_DELETED);
    // A session in progress cannot be used yet.
    let mut auth = Authenticator::new(Credentials::new(USER, PASSWORD), "MEMSRV");
    let req = SessionSetupRequest {
        flags: 0,
        security_mode: 1,
        capabilities: Capabilities::empty(),
        previous_session_id: 0,
        security_buffer: auth.start(&[]).unwrap(),
    };
    let first = c.call(&req);
    c.session_id = first.header.session_id;
    let resp = c.call(&TreeConnectRequest { flags: 0, path: "\\\\MEMSRV\\share".into() });
    assert_eq!(resp.status(), NtStatus::ACCESS_DENIED);
}

#[test]
fn signature_enforcement() {
    let mut c = connect(Dialect::Smb302);
    // Unsigned request on a signing-required session.
    c.sign = false;
    assert_eq!(c.call(&FlushRequest { file_id: FileId::ANY }).status(), NtStatus::ACCESS_DENIED);
    // Corrupted signature.
    c.sign = true;
    let mut msg = c.build(&EchoRequest);
    msg[60] ^= 1;
    let resp = c.roundtrip(&msg);
    assert_eq!(resp.status(), NtStatus::ACCESS_DENIED);
    // Body tampering after signing.
    let mut msg = c.build(&FlushRequest { file_id: FileId::ANY });
    msg[70] ^= 1;
    assert_eq!(c.roundtrip(&msg).status(), NtStatus::ACCESS_DENIED);
    // Signed with an unknown session.
    let sid = c.session_id;
    c.session_id = sid + 1;
    let msg = c.plain(&EchoRequest);
    let mut msg = msg;
    msg[16] |= 0x08;
    assert_eq!(c.roundtrip(&msg).status(), NtStatus::USER_SESSION_DELETED);
    c.session_id = sid;
    assert!(c.connected());
    exercise(&mut c);
}

#[test]
fn optional_signing_follows_the_client() {
    let srv = server().with_signing_required(false);
    let mut c = Client::new(srv);
    c.negotiate(&[Dialect::Smb311]);
    c.session_setup(USER, PASSWORD).unwrap();
    // Unsigned requests are accepted and answered unsigned.
    c.sign = false;
    let resp = c.call(&TreeConnectRequest { flags: 0, path: "\\\\x\\share".into() });
    assert_eq!(resp.status(), NtStatus::SUCCESS);
    assert!(!resp.header.flags.contains(HeaderFlags::SIGNED));
    // Signed requests get signed responses.
    c.sign = true;
    let resp = c.call(&EchoRequest);
    assert!(resp.header.flags.contains(HeaderFlags::SIGNED));
    // A client that requires signing gets a signing-required session.
    let mut c = Client::new(server().with_signing_required(false));
    c.security_mode = SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED;
    c.negotiate(&[Dialect::Smb210]);
    c.session_setup(USER, PASSWORD).unwrap();
    c.sign = false;
    assert_eq!(c.call(&TreeConnectRequest { flags: 0, path: "\\\\x\\share".into() }).status(), NtStatus::ACCESS_DENIED);
}

#[test]
fn encryption_failures_disconnect() {
    let mut c = connect_with(server().with_encrypt_data(true), Dialect::Smb311, "share");
    let mut msg = c.build(&EchoRequest);
    let last = msg.len() - 1;
    msg[last] ^= 1;
    assert!(c.send_raw(&msg).is_empty());
    assert!(!c.connected());
    // Unknown session id in the transform header.
    let mut c = connect_with(server().with_encrypt_data(true), Dialect::Smb311, "share");
    let mut msg = c.build(&EchoRequest);
    msg[44] ^= 1;
    assert!(c.send_raw(&msg).is_empty());
    assert!(!c.connected());
    // Encrypted request whose header names another session: STATUS_ACCESS_DENIED.
    let mut c = connect_with(server().with_encrypt_data(true), Dialect::Smb311, "share");
    let plain = c.plain(&EchoRequest);
    let mut plain2 = plain.clone();
    plain2[40..48].copy_from_slice(&7u64.to_le_bytes());
    let msg = c.protect(plain2);
    let resp = c.roundtrip(&msg);
    assert_eq!(resp.status(), NtStatus::ACCESS_DENIED);
}

#[test]
fn logoff_and_previous_session() {
    let mut c = connect(Dialect::Smb311);
    let id = c.open_file("x");
    let resp = c.call(&LogoffRequest);
    assert_eq!(resp.status(), NtStatus::SUCCESS);
    assert!(resp.header.flags.contains(HeaderFlags::SIGNED), "LOGOFF response is signed with the old session");
    assert_eq!((c.server.session_count(), c.server.open_handle_count(), c.server.tree_connect_count()), (0, 0, 0));
    c.keys = None;
    c.sign = false;
    assert_eq!(c.call(&CloseRequest { flags: 0, file_id: id }).status(), NtStatus::USER_SESSION_DELETED);
}

#[test]
fn previous_session_id_logs_off_the_old_session() {
    let mut a = connect(Dialect::Smb311);
    let old = a.session_id;
    a.session_id = 0;
    a.keys = None;
    a.sign = false;
    let mut auth = Authenticator::new(Credentials::new(USER, PASSWORD).with_domain("MEMDOM"), "MEMSRV");
    let req = SessionSetupRequest {
        flags: 0,
        security_mode: 1,
        capabilities: Capabilities::empty(),
        previous_session_id: old,
        security_buffer: auth.start(&[]).unwrap(),
    };
    let first = a.call(&req);
    a.session_id = first.header.session_id;
    let last = auth.step(&first.body::<SessionSetupResponse>().security_buffer, &mut a.env).unwrap();
    let msg = a.plain(&SessionSetupRequest { security_buffer: last.token, ..req });
    let out = a.send_raw(&msg);
    assert_eq!(Header::decode(&out[0]).unwrap().status, NtStatus::SUCCESS);
    assert_eq!(a.server.session_count(), 1, "old session is gone");
}

#[test]
fn global_client_table_rejects_a_second_dialect() {
    let mut c = connect(Dialect::Smb302);
    let conn2 = c.server.open_connection();
    let first = c.conn;
    c.conn = conn2;
    c.next_mid = 0;
    c.keys = None;
    c.sign = false;
    c.session_id = 0;
    c.negotiate(&[Dialect::Smb210]);
    assert_eq!(c.session_setup(USER, PASSWORD), Err(NtStatus::USER_SESSION_DELETED));
    // Once every connection of the client is closed, its entry goes too.
    c.server.close_connection(first);
    c.server.close_connection(conn2);
    c.conn = c.server.open_connection();
    c.next_mid = 0;
    c.session_id = 0;
    c.negotiate(&[Dialect::Smb210]);
    c.session_setup(USER, PASSWORD).unwrap();
}

#[test]
fn validate_negotiate_info() {
    for d in [Dialect::Smb202, Dialect::Smb210, Dialect::Smb300, Dialect::Smb302] {
        let mut c = connect_with(server(), d, "IPC$");
        let info = |c: &Client| ValidateNegotiateInfoRequest {
            capabilities: c.capabilities,
            guid: c.client_guid,
            security_mode: c.security_mode,
            dialects: c.dialects_offered.clone(),
        };
        let resp = c.ioctl(FSCTL_VALIDATE_NEGOTIATE_INFO, FileId::ANY, info(&c).encode().unwrap(), 24);
        let body: IoctlResponse = resp.ok().unwrap();
        assert_eq!(body.file_id, FileId::ANY);
        let v = ValidateNegotiateInfoResponse::decode(&body.output).unwrap();
        assert_eq!(v.dialect, d.revision());
        assert_eq!(v.guid, *b"simsmb-memserver");
        assert!(v.security_mode.contains(SecurityMode::SIGNING_REQUIRED));
        assert_eq!(v.capabilities.contains(Capabilities::ENCRYPTION), d.is_smb3());

        type Mutation = fn(&mut ValidateNegotiateInfoRequest);
        let mutations: [Mutation; 5] = [
            |i| i.capabilities = Capabilities::empty(),
            |i| i.guid[0] ^= 1,
            |i| i.security_mode = SecurityMode::SIGNING_REQUIRED,
            |i| i.dialects.push(0x0311),
            |i| i.dialects = vec![0x0202],
        ];
        for m in mutations {
            let mut c = connect_with(server(), d, "IPC$");
            let mut i = info(&c);
            m(&mut i);
            let msg = c.build(&IoctlRequest {
                ctl_code: FSCTL_VALIDATE_NEGOTIATE_INFO,
                file_id: FileId::ANY,
                input: i.encode().unwrap(),
                max_input_response: 0,
                max_output_response: 24,
                flags: IOCTL_IS_FSCTL,
            });
            if d == Dialect::Smb202 && i.dialects == [0x0202] {
                continue; // still a valid description of this connection
            }
            assert!(c.send_raw(&msg).is_empty(), "{d:?}: mismatch terminates the connection");
            assert!(!c.connected());
        }
        // MaxOutputResponse too small.
        let mut c = connect_with(server(), d, "IPC$");
        let msg = c.build(&IoctlRequest {
            ctl_code: FSCTL_VALIDATE_NEGOTIATE_INFO,
            file_id: FileId::ANY,
            input: info(&c).encode().unwrap(),
            max_input_response: 0,
            max_output_response: 23,
            flags: IOCTL_IS_FSCTL,
        });
        assert!(c.send_raw(&msg).is_empty());
    }
    // 3.1.1 never validates.
    let mut c = connect_with(server(), Dialect::Smb311, "IPC$");
    let input = ValidateNegotiateInfoRequest {
        capabilities: c.capabilities,
        guid: c.client_guid,
        security_mode: c.security_mode,
        dialects: vec![0x311],
    };
    let msg = c.build(&IoctlRequest {
        ctl_code: FSCTL_VALIDATE_NEGOTIATE_INFO,
        file_id: FileId::ANY,
        input: input.encode().unwrap(),
        max_input_response: 0,
        max_output_response: 24,
        flags: IOCTL_IS_FSCTL,
    });
    assert!(c.send_raw(&msg).is_empty());
}

#[test]
fn tree_connect_rules() {
    let mut c = connect(Dialect::Smb311);
    for path in ["\\\\MEMSRV\\nope", "MEMSRV\\share", "\\\\MEMSRV", "\\\\MEMSRV\\", "\\\\MEMSRV\\share\\sub", ""] {
        let resp = c.call(&TreeConnectRequest { flags: 0, path: path.into() });
        assert_eq!(resp.status(), NtStatus::BAD_NETWORK_NAME, "{path:?}");
    }
    let ipc = c.tree_connect("ipc$").unwrap();
    assert_eq!(ipc.share_type, ShareType::Pipe);
    let disk = c.tree_connect("SHARE").unwrap();
    assert_eq!((disk.share_type, disk.maximal_access), (ShareType::Disk, 0x001F_01FF));
    let ro = c.tree_connect("readonly").unwrap();
    assert_eq!(ro.maximal_access & access::FILE_WRITE_DATA, 0);
    assert_eq!(c.server.tree_connect_count(), 4);
    assert_eq!(c.call(&TreeDisconnectRequest).status(), NtStatus::SUCCESS);
    assert_eq!(c.call(&TreeDisconnectRequest).status(), NtStatus::NETWORK_NAME_DELETED);
    c.tree_id = 0xDEAD;
    assert_eq!(c.call(&FlushRequest { file_id: FileId::ANY }).status(), NtStatus::NETWORK_NAME_DELETED);
}

#[test]
fn credit_window() {
    let mut c = connect(Dialect::Smb311);
    // Granted credits extend the window: many requests in flight are fine.
    for _ in 0..200 {
        assert_eq!(c.call(&EchoRequest).status(), NtStatus::SUCCESS);
    }
    // Replaying a used MessageId disconnects.
    c.next_mid -= 1;
    let msg = c.build(&EchoRequest);
    assert!(c.send_raw(&msg).is_empty());
    assert!(!c.connected());

    // A MessageId beyond the granted window disconnects.
    let mut c = connect(Dialect::Smb210);
    c.next_mid += 10_000;
    let msg = c.build(&EchoRequest);
    assert!(c.send_raw(&msg).is_empty());
    assert!(!c.connected());

    // Requests may arrive out of order within the window.
    let mut c = connect(Dialect::Smb311);
    let a = c.build(&EchoRequest);
    let b = c.build(&EchoRequest);
    assert_eq!(c.roundtrip(&b).status(), NtStatus::SUCCESS);
    assert_eq!(c.roundtrip(&a).status(), NtStatus::SUCCESS);

    // MessageId 0xFFFFFFFFFFFFFFFF is never valid.
    let mut c = connect(Dialect::Smb311);
    c.next_mid = u64::MAX;
    let msg = c.build(&EchoRequest);
    assert!(c.send_raw(&msg).is_empty());
}

#[test]
fn credit_charge_and_payload() {
    let mut c = connect(Dialect::Smb311);
    let id = c.open_file("big.bin");
    // 128 KiB write with CreditCharge 1: STATUS_INVALID_PARAMETER.
    c.credit_charge = Some(1);
    assert_eq!(c.write(id, 0, &vec![1; 131_072]), Err(NtStatus::INVALID_PARAMETER));
    c.credit_charge = Some(0);
    assert_eq!(c.write(id, 0, &vec![1; 131_072]), Err(NtStatus::INVALID_PARAMETER));
    c.credit_charge = Some(2);
    assert_eq!(c.write(id, 0, &vec![1; 131_072]), Ok(131_072));
    assert_eq!(c.read(id, 0, 131_072).unwrap().len(), 131_072);
    c.credit_charge = Some(1);
    assert_eq!(c.read(id, 0, 65_537), Err(NtStatus::INVALID_PARAMETER));
    // A charge of 2 consumes two MessageIds: reusing the second one disconnects.
    c.credit_charge = Some(2);
    c.read(id, 0, 10).unwrap();
    c.next_mid -= 1;
    c.credit_charge = Some(1);
    let msg = c.build(&EchoRequest);
    assert!(c.send_raw(&msg).is_empty());

    // Without multi-credit support, CreditCharge is ignored and messages above 68 KiB disconnect.
    let mut c = connect_with(server().with_large_mtu(false), Dialect::Smb311, "share");
    let id = c.open_file("small.bin");
    c.credit_charge = Some(0);
    assert_eq!(c.write(id, 0, &[1; 1000]), Ok(1000));
    assert_eq!(c.write(id, 0, &vec![1; 65_537]), Err(NtStatus::INVALID_PARAMETER), "above MaxWriteSize");
    let msg = c.build(&WriteRequest { offset: 0, file_id: id, remaining_bytes: 0, flags: 0, data: vec![0; 70_000] });
    assert!(c.send_raw(&msg).is_empty());
}

#[test]
fn credit_policies() {
    let mut c = Client::new(server().with_credit_policy(super::super::CreditPolicy::Fixed { grant: 3, max_outstanding: 5 }));
    let r = c.negotiate(&[Dialect::Smb311]);
    assert_eq!(r.header.credits, 3);
    let r = c.call(&EchoRequest);
    assert_eq!(r.header.credits, 3, "window had 2, room for 3");
    let r = c.call(&EchoRequest);
    assert_eq!(r.header.credits, 1, "capped by max_outstanding");
    let mut c = Client::new(server());
    let r = c.negotiate(&[Dialect::Smb311]);
    assert_eq!(r.header.credits, 64, "as requested");
}
