//! Deterministic mutation testing: the server must never panic, whatever the bytes.

use super::*;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut XorShift, mut msg: Vec<u8>) -> Vec<u8> {
    for _ in 0..=rng.below(4) {
        match rng.below(6) {
            0 if !msg.is_empty() => {
                let i = rng.below(msg.len());
                msg[i] ^= 1 << rng.below(8);
            }
            1 if !msg.is_empty() => {
                let i = rng.below(msg.len());
                msg[i] = rng.next() as u8;
            }
            2 => msg.truncate(rng.below(msg.len() + 1)),
            3 => msg.extend((0..rng.below(64)).map(|_| rng.next() as u8)),
            // Length and offset fields are the interesting ones: overwrite 16 or 32 bits with an extreme value.
            4 if msg.len() > 68 => {
                let i = 64 + rng.below(msg.len() - 66);
                let v = [0u16, 0xFFFF, 0x8000, 0x40, 0x7FFF][rng.below(5)];
                msg[i..i + 2].copy_from_slice(&v.to_le_bytes());
            }
            _ if msg.len() > 64 => {
                let i = rng.below(64);
                msg[i] = [0, 0xFF, 1, 0x80][rng.below(4)];
            }
            _ => {}
        }
    }
    msg
}

/// Valid plaintext requests of every command, encoded for the client's current state.
fn corpus(c: &mut Client, file: FileId) -> Vec<Vec<u8>> {
    let read = ReadRequest { padding: 0x50, flags: 0, length: 5, offset: 0, file_id: file, minimum_count: 0, remaining_bytes: 0 };
    let query = QueryInfoRequest {
        info_type: info_type::FILE,
        file_info_class: 0x12,
        output_buffer_length: 4096,
        additional_information: 0,
        flags: 0,
        file_id: file,
        input: Vec::new(),
    };
    let dir = QueryDirectoryRequest {
        file_information_class: 0x25,
        flags: 1,
        file_index: 0,
        file_id: file,
        pattern: "*".into(),
        output_buffer_length: 4096,
    };
    vec![
        c.plain(&c.negotiate_request(&[Dialect::Smb202, Dialect::Smb311])),
        c.plain(&SessionSetupRequest {
            flags: 0,
            security_mode: 1,
            capabilities: Capabilities::DFS,
            previous_session_id: 0,
            security_buffer: vec![0x60, 3, 1, 2, 3],
        }),
        c.plain(&TreeConnectRequest { flags: 0, path: "\\\\MEMSRV\\share".into() }),
        c.plain(&Client::create_req("fuzz.txt", access::GENERIC_ALL, disposition::OPEN_IF, 0)),
        c.plain(&read),
        c.plain(&WriteRequest { offset: 3, file_id: file, remaining_bytes: 0, flags: 0, data: b"abc".to_vec() }),
        c.plain(&query),
        c.plain(&dir),
        c.plain(&SetInfoRequest::for_class(file, &FileRenameInformation { replace_if_exists: true, file_name: "x\\y".into() }).unwrap()),
        c.plain(&IoctlRequest {
            ctl_code: FSCTL_PIPE_TRANSCEIVE,
            file_id: file,
            input: vec![5, 0, 0, 3],
            max_input_response: 0,
            max_output_response: 100,
            flags: 1,
        }),
        c.plain(&CloseRequest { flags: 1, file_id: file }),
        c.plain(&FlushRequest { file_id: file }),
        c.plain(&EchoRequest),
        c.plain(&LogoffRequest),
        c.plain(&TreeDisconnectRequest),
    ]
}

fn fuzz(dialect: Dialect, share: &str, encrypt: bool, seed: u64, rounds: usize) {
    let mut rng = XorShift(seed);
    let mut c = connect_with(server().with_encrypt_data(encrypt), dialect, share);
    let file = c.open_file(if share == "IPC$" { "srvsvc" } else { "hello.txt" });
    let corpus = corpus(&mut c, file);
    for round in 0..rounds {
        if !c.connected() {
            c = connect_with(server().with_encrypt_data(encrypt), dialect, share);
        }
        let mut msg = corpus[rng.below(corpus.len())].clone();
        // Keep MessageIds plausible so mutations reach the command handlers.
        msg[24..32].copy_from_slice(&c.next_mid.to_le_bytes());
        msg[40..48].copy_from_slice(&c.session_id.to_le_bytes());
        c.next_mid += 1;
        let mut msg = mutate(&mut rng, msg);
        if rng.below(3) > 0 {
            if c.encrypt && !msg.is_empty() {
                msg = c.protect(msg);
            } else if let Some(keys) = &c.keys {
                // Sign what can be signed; a mutated header may not be.
                let _ = crypto::sign(c.signing, keys.signing_key(), &mut msg, Role::Client, false);
            }
        }
        let out = c.send_raw(&msg);
        for m in &out {
            assert!(m.len() >= 64 || m.starts_with(&crypto::TRANSFORM_PROTOCOL_ID), "round {round}: short response");
        }
    }
}

#[test]
fn mutated_requests_never_panic() {
    fuzz(Dialect::Smb202, "share", false, 0x9E37_79B9_7F4A_7C15, 3000);
    fuzz(Dialect::Smb311, "share", false, 0xDEAD_BEEF_CAFE_F00D, 3000);
    fuzz(Dialect::Smb311, "IPC$", false, 7, 1500);
    fuzz(Dialect::Smb311, "share", true, 0x1234_5678, 2000);
}

#[test]
fn random_garbage_never_panics() {
    let mut rng = XorShift(0xA5A5_A5A5);
    let mut server = server();
    for _ in 0..2000 {
        let conn = server.open_connection();
        let len = rng.below(300);
        let mut msg: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        match rng.below(3) {
            0 if msg.len() >= 4 => msg[..4].copy_from_slice(b"\xFESMB"),
            1 if msg.len() >= 4 => msg[..4].copy_from_slice(b"\xFDSMB"),
            _ => {}
        }
        server.handle(conn, &msg);
        server.handle(conn, &msg);
        server.close_connection(conn);
    }
    assert_eq!(server.connection_count(), 0);
}
