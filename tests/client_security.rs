//! Client ↔ `MemoryServer`: signing, encryption policy, algorithm negotiation and authentication.

#[path = "common/memory.rs"]
mod memory;

use memory::*;
use simsmb::testing::{MemoryServer, ShareConfig};
use simsmb::*;
use std::sync::{Arc, Mutex};

const TRANSFORM: &[u8] = b"\xFDSMB";
const PLAIN: &[u8] = b"\xFESMB";
const SIGNED: u32 = 0x0000_0008;
const SESSION_FLAG_ENCRYPT_DATA: u16 = 0x0004;

/// Dialect, client ciphers, server ciphers, negotiated cipher.
type CipherCase = (Dialect, Vec<Cipher>, Vec<Cipher>, Option<Cipher>);
/// Client and server signing preferences and the outcome (or the error kind).
type SigningCase = (Vec<SigningAlgorithm>, Vec<SigningAlgorithm>, Result<SigningAlgorithm, &'static str>);

fn flags(m: &[u8]) -> u32 {
    u32::from_le_bytes(m[16..20].try_into().unwrap())
}

fn command(m: &[u8]) -> u16 {
    u16::from_le_bytes([m[12], m[13]])
}

fn tree_id(m: &[u8]) -> u32 {
    u32::from_le_bytes(m[36..40].try_into().unwrap())
}

/// How a message travelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protection {
    Plain,
    Signed,
    Encrypted,
}

fn protection(m: &[u8]) -> Protection {
    if m.starts_with(TRANSFORM) {
        Protection::Encrypted
    } else {
        assert!(m.starts_with(PLAIN));
        if flags(m) & SIGNED != 0 { Protection::Signed } else { Protection::Plain }
    }
}

/// Connect with a recording transport.
fn connect_logged(server: &Shared, config: ClientConfig) -> (Result<TestClient>, Arc<Mutex<Wire>>) {
    let transport = TestTransport::new(server);
    let wire = Arc::clone(&transport.wire);
    (try_connect_with(transport, config), wire)
}

/// A short workflow touching every kind of request: tree connect, create, write, read, query, list, close.
fn workload(client: &mut TestClient, share: &str) {
    let tree = block_on(client.tree_connect(share)).unwrap_or_else(|e| panic!("tree connect {share}: {e}"));
    let options = CreateOptions::new().write(true).disposition(Disposition::OverwriteIf);
    let f = block_on(client.create(tree, "w.bin", &options)).unwrap().file_id;
    block_on(client.write_all(tree, f, 0, &[0x5A; 70_000])).unwrap();
    assert_eq!(block_on(client.read_range(tree, f, 0, 80_000)).unwrap(), [0x5A; 70_000]);
    block_on(client.query_info(tree, f)).unwrap();
    block_on(client.close(tree, f)).unwrap();
    let root = block_on(client.create(tree, "", &CreateOptions::new())).unwrap().file_id;
    block_on(client.query_directory(tree, root, "*")).unwrap();
    block_on(client.close(tree, root)).unwrap();
    block_on(client.echo()).unwrap();
}

#[test]
fn every_message_after_session_setup_is_signed_or_encrypted() {
    for dialect in Dialect::ALL {
        for server_requires in [true, false] {
            let what = format!("{dialect} server requires signing: {server_requires}");
            let server = server().with_signing_required(server_requires).into_shared();
            let (client, wire) = connect_logged(&server, config().with_dialects([dialect]));
            let mut client = client.unwrap_or_else(|e| panic!("{what}: {e}"));
            workload(&mut client, SHARE);
            block_on(client.list_shares()).unwrap();
            block_on(client.logoff()).unwrap();
            let wire = wire.lock().unwrap();
            // NEGOTIATE and both SESSION_SETUP requests are unsigned; the final SESSION_SETUP response is signed.
            for m in &wire.sent[..3] {
                assert_eq!(protection(m), Protection::Plain, "{what}");
            }
            assert_eq!(protection(&wire.received[0]), Protection::Plain, "{what}");
            assert_eq!(protection(&wire.received[1]), Protection::Plain, "{what}");
            assert_eq!(protection(&wire.received[2]), Protection::Signed, "{what}");
            for m in wire.sent[3..].iter().chain(&wire.received[3..]) {
                assert_eq!(protection(m), Protection::Signed, "{what}: command {}", command(m));
            }
            assert!(wire.sent.len() > 20, "{what}");
        }
    }
}

#[test]
fn encryption_required_with_every_dialect() {
    // (client dialects, client ciphers, server ciphers, outcome: Some(cipher) or None = Unsupported)
    let all = ClientConfig::DEFAULT_CIPHERS.to_vec();
    let cases: Vec<CipherCase> = vec![
        (Dialect::Smb202, all.clone(), all.clone(), None),
        (Dialect::Smb210, all.clone(), all.clone(), None),
        (Dialect::Smb300, all.clone(), all.clone(), Some(Cipher::Aes128Ccm)),
        (Dialect::Smb302, all.clone(), all.clone(), Some(Cipher::Aes128Ccm)),
        (Dialect::Smb311, all.clone(), all.clone(), Some(Cipher::Aes128Gcm)),
        // 3.0 / 3.0.2 only know AES-128-CCM.
        (Dialect::Smb300, vec![Cipher::Aes128Gcm, Cipher::Aes256Gcm], all.clone(), None),
        (Dialect::Smb302, all.clone(), vec![Cipher::Aes128Gcm], None),
        (Dialect::Smb311, all.clone(), vec![], None),
        (Dialect::Smb311, vec![Cipher::Aes256Ccm], vec![Cipher::Aes128Gcm], None),
        (Dialect::Smb311, vec![], all.clone(), None),
        (Dialect::Smb311, vec![Cipher::Aes256Ccm], all.clone(), Some(Cipher::Aes256Ccm)),
    ];
    for (dialect, client_ciphers, server_ciphers, outcome) in cases {
        let what = format!("{dialect} client {client_ciphers:?} server {server_ciphers:?}");
        let server = server().with_ciphers(&server_ciphers).into_shared();
        let config = config().with_dialects([dialect]).with_ciphers(client_ciphers).with_encryption(EncryptionPolicy::Required);
        let (client, wire) = connect_logged(&server, config);
        match outcome {
            None => {
                let e = expect_kind(client, "Unsupported");
                assert!(
                    matches!(e, Error::Unsupported("encryption required but the negotiated dialect or server cannot encrypt")),
                    "{what}: {e:?}"
                );
                // Fails right after NEGOTIATE: no SESSION_SETUP (no authentication token) was sent.
                assert_eq!(wire.lock().unwrap().sent.len(), 1, "{what}");
                assert_eq!(lock(&server).session_count(), 0, "{what}");
            }
            Some(cipher) => {
                let mut client = client.unwrap_or_else(|e| panic!("{what}: {e}"));
                let s = client.session();
                assert_eq!((s.cipher, s.encrypted), (Some(cipher), true), "{what}");
                workload(&mut client, SHARE);
                let tree = block_on(client.tree_connect(SHARE)).unwrap();
                assert!(client.tree_info(tree).unwrap().encrypted, "{what}");
                let wire = wire.lock().unwrap();
                for m in wire.sent[3..].iter().chain(&wire.received[3..]) {
                    assert_eq!(protection(m), Protection::Encrypted, "{what}");
                }
            }
        }
    }
}

#[test]
fn server_session_encryption() {
    for dialect in Dialect::ALL {
        for (client_ciphers, reject) in [
            (ClientConfig::DEFAULT_CIPHERS.to_vec(), true),
            (vec![Cipher::Aes256Gcm], true),
            (ClientConfig::DEFAULT_CIPHERS.to_vec(), false),
        ] {
            let what = format!("{dialect} {client_ciphers:?} reject {reject}");
            let server = server().with_encrypt_data(true).with_reject_unencrypted_access(reject).into_shared();
            let transport = TestTransport::new(&server);
            let connection = transport.memory().connection();
            let wire = Arc::clone(&transport.wire);
            let config = config().with_dialects([dialect]).with_ciphers(client_ciphers.clone());
            let can_encrypt = dialect == Dialect::Smb311 || (dialect.is_smb3() && client_ciphers.contains(&Cipher::Aes128Ccm));
            let result = try_connect_with(transport, config);
            if reject && !can_encrypt {
                // [MS-SMB2] 3.3.5.5 steps 1-2: the server refuses the session before authenticating.
                expect_status(result, Command::SessionSetup, NtStatus::ACCESS_DENIED);
                assert_eq!(wire.lock().unwrap().sent.len(), 2, "{what}");
                assert_eq!(lock(&server).session_count(), 0, "{what}");
                continue;
            }
            let mut client = result.unwrap_or_else(|e| panic!("{what}: {e}"));
            // [MS-SMB2] 3.3.5.5.3 step 10: EncryptData only with RejectUnencryptedAccess.
            let encrypted = reject && can_encrypt;
            assert_eq!(client.session().encrypted, encrypted, "{what}");
            assert_eq!(lock(&server).session_encrypted(connection), encrypted, "{what}");
            let setup = wire.lock().unwrap().received[2].clone();
            let session_flags = u16::from_le_bytes([setup[66], setup[67]]);
            assert_eq!(session_flags & SESSION_FLAG_ENCRYPT_DATA != 0, encrypted, "{what}");
            workload(&mut client, SHARE);
            let expected = if encrypted { Protection::Encrypted } else { Protection::Signed };
            let wire = wire.lock().unwrap();
            for m in wire.sent[3..].iter().chain(&wire.received[3..]) {
                assert_eq!(protection(m), expected, "{what}");
            }
        }
    }
}

#[test]
fn per_share_encryption() {
    for dialect in Dialect::ALL {
        for (client_ciphers, reject) in [
            (ClientConfig::DEFAULT_CIPHERS.to_vec(), true),
            (ClientConfig::DEFAULT_CIPHERS.to_vec(), false),
            (vec![Cipher::Aes128Gcm], true),
            (vec![Cipher::Aes128Gcm], false),
        ] {
            let what = format!("{dialect} {client_ciphers:?} reject {reject}");
            let server =
                server().with_share(ShareConfig::disk("enc").with_encryption(true)).with_reject_unencrypted_access(reject).into_shared();
            let config = config().with_dialects([dialect]).with_ciphers(client_ciphers.clone());
            let (client, wire) = connect_logged(&server, config);
            let mut client = client.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(!client.session().encrypted, "{what}");
            let can_encrypt = dialect == Dialect::Smb311 || (dialect.is_smb3() && client_ciphers.contains(&Cipher::Aes128Ccm));
            let plain = block_on(client.tree_connect(SHARE)).unwrap();
            let before = wire.lock().unwrap().sent.len();
            let tree = block_on(client.tree_connect("enc"));
            if reject && !can_encrypt {
                expect_status(tree, Command::TreeConnect, NtStatus::ACCESS_DENIED);
                assert_usable(&mut client);
                continue;
            }
            let tree = tree.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(client.tree_info(tree).unwrap().encrypted, can_encrypt, "{what}");
            assert!(!client.tree_info(plain).unwrap().encrypted, "{what}");
            {
                // The TREE_CONNECT exchange itself is signed ([MS-SMB2] 3.2.4.1.8, 3.3.4.1.4).
                let wire = wire.lock().unwrap();
                assert_eq!(protection(&wire.sent[before]), Protection::Signed, "{what}");
                assert_eq!(protection(&wire.received[before]), Protection::Signed, "{what}");
            }
            let mark = wire.lock().unwrap().sent.len();
            for t in [tree, plain] {
                let f = block_on(client.create(t, "x", &CreateOptions::new().write(true).disposition(Disposition::OverwriteIf))).unwrap();
                block_on(client.write_all(t, f.file_id, 0, b"secret")).unwrap();
                block_on(client.close(t, f.file_id)).unwrap();
            }
            block_on(client.echo()).unwrap();
            let wire = wire.lock().unwrap();
            let expected_enc = if can_encrypt { Protection::Encrypted } else { Protection::Signed };
            for (request, response) in wire.sent[mark..].iter().zip(&wire.received[mark..]) {
                let expected = if !request.starts_with(TRANSFORM) && (tree_id(request) == plain.get() || command(request) == 13) {
                    Protection::Signed
                } else {
                    expected_enc
                };
                assert_eq!((protection(request), protection(response)), (expected, expected), "{what}");
            }
            let encrypted = wire.sent[mark..].iter().filter(|m| m.starts_with(TRANSFORM)).count();
            assert_eq!(encrypted, if can_encrypt { 3 } else { 0 }, "{what}");
        }
    }
}

#[test]
fn cipher_negotiation_with_partial_or_no_overlap() {
    use Cipher::*;
    let server_default = vec![Aes128Gcm, Aes128Ccm, Aes256Gcm, Aes256Ccm];
    // (dialect, client ciphers, server ciphers, negotiated cipher). The server picks its most preferred cipher among
    // the client's ([MS-SMB2] 3.3.5.4: implementation-specific).
    let cases: Vec<CipherCase> = vec![
        (Dialect::Smb311, vec![Aes256Gcm, Aes128Ccm], server_default.clone(), Some(Aes128Ccm)),
        (Dialect::Smb311, vec![Aes256Ccm], server_default.clone(), Some(Aes256Ccm)),
        (Dialect::Smb311, vec![Aes256Gcm, Aes256Ccm], vec![Aes256Ccm, Aes256Gcm], Some(Aes256Ccm)),
        (Dialect::Smb311, vec![Aes128Gcm], vec![Aes256Gcm], None),
        (Dialect::Smb311, vec![], server_default.clone(), None),
        (Dialect::Smb311, server_default.clone(), vec![], None),
        (Dialect::Smb302, vec![Aes128Gcm], server_default.clone(), None),
        (Dialect::Smb302, vec![Aes256Gcm, Aes128Ccm], server_default.clone(), Some(Aes128Ccm)),
        (Dialect::Smb300, server_default.clone(), vec![Aes128Gcm], None),
    ];
    for (dialect, client_ciphers, server_ciphers, expected) in cases {
        let what = format!("{dialect} client {client_ciphers:?} server {server_ciphers:?}");
        let server = server()
            .with_ciphers(&server_ciphers)
            .with_share(ShareConfig::disk("enc").with_encryption(true))
            .with_reject_unencrypted_access(false)
            .into_shared();
        let mut client = connect(&server, config().with_dialects([dialect]).with_ciphers(client_ciphers));
        assert_eq!(client.session().cipher, expected, "{what}");
        assert_eq!(lock(&server).last_negotiated().unwrap().cipher, expected, "{what}");
        workload(&mut client, "enc");
        let tree = block_on(client.tree_connect("enc")).unwrap();
        assert_eq!(client.tree_info(tree).unwrap().encrypted, expected.is_some(), "{what}");
    }
}

#[test]
fn signing_algorithm_negotiation() {
    use SigningAlgorithm::*;
    // (client preference, server preference, outcome). Without overlap the server selects AES-CMAC ([MS-SMB2]
    // 3.3.5.4), which the client must refuse if it did not offer it.
    let cases: Vec<SigningCase> = vec![
        (vec![HmacSha256, AesCmac], vec![AesGmac, AesCmac, HmacSha256], Ok(AesCmac)),
        (vec![AesGmac], vec![AesCmac, AesGmac], Ok(AesGmac)),
        (vec![HmacSha256], vec![HmacSha256], Ok(HmacSha256)),
        (vec![HmacSha256], vec![AesGmac, AesCmac], Err("Security")),
        (vec![HmacSha256, AesGmac], vec![AesCmac], Err("Security")),
        (vec![AesCmac], vec![HmacSha256], Ok(AesCmac)),
        // A server that ignores SMB2_SIGNING_CAPABILITIES uses AES-CMAC ([MS-SMB2] 3.1.4.1).
        (vec![AesCmac, AesGmac], vec![], Ok(AesCmac)),
        (vec![AesGmac], vec![], Err("Unsupported")),
    ];
    for (client_algs, server_algs, outcome) in cases {
        let what = format!("client {client_algs:?} server {server_algs:?}");
        let server = server().with_signing_algorithms(&server_algs).into_shared();
        let (client, wire) = connect_logged(&server, config().with_signing_algorithms(client_algs));
        match outcome {
            Ok(algorithm) => {
                let mut client = client.unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(client.session().signing, algorithm, "{what}");
                assert_eq!(lock(&server).last_negotiated().unwrap().signing, algorithm, "{what}");
                workload(&mut client, SHARE);
            }
            Err(kind) => {
                expect_kind(client, kind);
                assert_eq!(wire.lock().unwrap().sent.len(), 1, "{what}: rejected before SESSION_SETUP");
            }
        }
    }
    // The fixed algorithms of the older dialects.
    for (dialect, algorithm) in
        [(Dialect::Smb202, HmacSha256), (Dialect::Smb210, HmacSha256), (Dialect::Smb300, AesCmac), (Dialect::Smb302, AesCmac)]
    {
        let server = server().into_shared();
        let client = connect(&server, config().with_dialects([dialect]).with_signing_algorithms([AesGmac]));
        assert_eq!(client.session().signing, algorithm, "{dialect}");
    }
}

#[test]
fn ntlm_with_and_without_key_exchange_and_timestamp() {
    for dialect in [Dialect::Smb202, Dialect::Smb302, Dialect::Smb311] {
        for key_exchange in [true, false] {
            for timestamp in [true, false] {
                let what = format!("{dialect} key exchange {key_exchange} timestamp {timestamp}");
                let server = server().with_ntlm_key_exchange(key_exchange).with_ntlm_timestamp(timestamp).into_shared();
                let mut client = try_connect(&server, config().with_dialects([dialect])).unwrap_or_else(|e| panic!("{what}: {e}"));
                workload(&mut client, SHARE);
                // Wrong passwords are still refused in every mode.
                let bad = ClientConfig::new("mem", Credentials::new(USER, "wrong")).with_dialects([dialect]);
                expect_status(try_connect(&server, bad), Command::SessionSetup, NtStatus::LOGON_FAILURE);
            }
        }
    }
}

#[test]
fn bad_credentials() {
    let server = MemoryServer::new()
        .with_user(Credentials::new("alice", "pw"))
        .with_user(Credentials::new("bob", "secret").with_domain("CORP"))
        .with_share(ShareConfig::disk(SHARE))
        .into_shared();
    let refused = [
        Credentials::new("alice", "wrong"),
        Credentials::new("alice", ""),
        Credentials::new("alice", "PW"),
        Credentials::new("mallory", "pw"),
        Credentials::new("bob", "secret").with_domain("OTHER"),
        Credentials::new("bob", "wrong").with_domain("CORP"),
    ];
    for credentials in refused {
        let what = format!("{credentials:?}");
        let (result, wire) = connect_logged(&server, ClientConfig::new("mem", credentials));
        expect_status(result, Command::SessionSetup, NtStatus::LOGON_FAILURE);
        assert_eq!(wire.lock().unwrap().sent.len(), 3, "{what}");
        assert_eq!(lock(&server).session_count(), 0, "{what}");
    }
    // Anonymous (empty user name) is refused by configuration validation, before anything is sent.
    let (result, wire) = connect_logged(&server, ClientConfig::new("mem", Credentials::new("", "pw")));
    expect_kind(result, "InvalidArgument");
    assert_eq!(wire.lock().unwrap().sent.len(), 0);
    for credentials in [
        Credentials::new("ALICE", "pw"),
        Credentials::new("alice", "pw").with_domain("ANY"),
        Credentials::new("Bob", "secret").with_domain("CORP"),
    ] {
        let mut client =
            try_connect(&server, ClientConfig::new("mem", credentials.clone())).unwrap_or_else(|e| panic!("{credentials:?}: {e}"));
        workload(&mut client, SHARE);
    }
    // The password never appears in errors or debug output.
    let (result, _) = connect_logged(&server, ClientConfig::new("mem", Credentials::new("alice", "hunter2-secret")));
    let e = result.unwrap_err();
    assert!(!format!("{e} {e:?}").contains("hunter2"));
    assert!(!format!("{:?}", ClientConfig::new("mem", Credentials::new("alice", "hunter2-secret"))).contains("hunter2"));
}

#[test]
fn unicode_credentials() {
    let user = "Jürgen-Ωμέγα";
    let password = "pässwörd 🔑 密码";
    let domain = "ДОМЕН";
    let server = MemoryServer::new()
        .with_user(Credentials::new(user, password).with_domain(domain))
        .with_user(Credentials::new("𝔘𝔰𝔢𝔯", "x"))
        .with_share(ShareConfig::disk(SHARE))
        .into_shared();
    for dialect in [Dialect::Smb210, Dialect::Smb311] {
        for client_user in [user, "JÜRGEN-ΩΜΈΓΑ", "jürgen-ωμέγα"] {
            let config = ClientConfig::new("mem", Credentials::new(client_user, password).with_domain(domain)).with_dialects([dialect]);
            let mut client = try_connect(&server, config).unwrap_or_else(|e| panic!("{client_user} {dialect}: {e}"));
            workload(&mut client, SHARE);
        }
        let config = ClientConfig::new("mem", Credentials::new("𝔘𝔰𝔢𝔯", "x")).with_dialects([dialect]);
        try_connect(&server, config).unwrap_or_else(|e| panic!("non-BMP user {dialect}: {e}"));
        for wrong in ["pässwörd 🔑 密", "PÄSSWÖRD 🔑 密码"] {
            let config = ClientConfig::new("mem", Credentials::new(user, wrong).with_domain(domain)).with_dialects([dialect]);
            expect_status(try_connect(&server, config), Command::SessionSetup, NtStatus::LOGON_FAILURE);
        }
    }
}
