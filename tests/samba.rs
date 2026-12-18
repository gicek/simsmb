//! Live interoperability tests against a real Samba server. Run them with `scripts/samba-test.sh`, which starts two
//! throw-away `smbd` instances and sets the `SIMSMB_SAMBA_*` variables; without those variables every test is
//! skipped with a message.
//!
//! Port `SIMSMB_SAMBA_PORT`: signing mandatory, shares `public` and `secure` (`smb encrypt = required`).
//! Port `SIMSMB_SAMBA_ENCRYPTED_PORT`: signing mandatory and encryption required for every session.

mod common;

use common::TcpTransport;
use simsmb::{
    Cipher, Client, ClientConfig, CreateAction, CreateOptions, Credentials, Dialect, Disposition, EncryptionPolicy, Error, FileId, Limits,
    NtStatus, SigningAlgorithm, SystemEnvironment, TreeId,
};
use std::path::PathBuf;

type LiveClient = Client<TcpTransport, SystemEnvironment>;

#[derive(Clone, Debug)]
struct Env {
    host: String,
    port: u16,
    encrypted_port: u16,
    user: String,
    password: String,
    domain: String,
    public_dir: PathBuf,
}

fn env() -> Option<Env> {
    let var = |name: &str| std::env::var(name).ok();
    let env = Env {
        host: var("SIMSMB_SAMBA_HOST")?,
        port: var("SIMSMB_SAMBA_PORT")?.parse().ok()?,
        encrypted_port: var("SIMSMB_SAMBA_ENCRYPTED_PORT")?.parse().ok()?,
        user: var("SIMSMB_SAMBA_USER")?,
        password: var("SIMSMB_SAMBA_PASSWORD")?,
        domain: var("SIMSMB_SAMBA_DOMAIN")?,
        public_dir: var("SIMSMB_SAMBA_PUBLIC_DIR")?.into(),
    };
    Some(env)
}

macro_rules! require_env {
    () => {
        match env() {
            Some(env) => env,
            None => {
                eprintln!("skipping: SIMSMB_SAMBA_* not set; run scripts/samba-test.sh");
                return;
            }
        }
    };
}

impl Env {
    fn config(&self, dialects: &[Dialect]) -> ClientConfig {
        let credentials = Credentials::new(&self.user, &self.password).with_domain(&self.domain);
        let limits = Limits::default().with_max_read_bytes(8 << 20).with_max_write_bytes(8 << 20).with_max_message_bytes(9 << 20);
        ClientConfig::new(&self.host, credentials).with_dialects(dialects.iter().copied()).with_limits(limits)
    }

    async fn try_connect_to(&self, port: u16, config: ClientConfig) -> simsmb::Result<LiveClient> {
        let transport = TcpTransport::connect(&format!("{}:{port}", self.host)).await?;
        Client::connect(config, transport, SystemEnvironment).await
    }

    async fn connect(&self, config: ClientConfig) -> LiveClient {
        self.try_connect_to(self.port, config).await.expect("connect")
    }
}

fn status<T: std::fmt::Debug>(result: simsmb::Result<T>) -> NtStatus {
    match result {
        Err(Error::Status { status, .. }) => status,
        other => panic!("expected an error status, got {other:?}"),
    }
}

fn expected_signing(dialect: Dialect, gmac: bool) -> SigningAlgorithm {
    match dialect {
        Dialect::Smb202 | Dialect::Smb210 => SigningAlgorithm::HmacSha256,
        // The client offers AES-GMAC first, so 3.1.1 lands on it whenever the server implements it.
        Dialect::Smb311 if gmac => SigningAlgorithm::AesGmac,
        _ => SigningAlgorithm::AesCmac,
    }
}

/// Whether the server signs with AES-GMAC. Samba up to 4.24 does; 4.25 dropped it (it reused nonces across session
/// binds) and answers a GMAC-only offer without a signing context, which means AES-CMAC: not offered, so the client
/// must refuse. Anything else is a failure.
async fn server_signs_with_gmac(env: &Env) -> bool {
    let config = env.config(&[Dialect::Smb311]).with_signing_algorithms([SigningAlgorithm::AesGmac]);
    match env.try_connect_to(env.port, config).await {
        Ok(client) => {
            assert_eq!(client.session().signing, SigningAlgorithm::AesGmac);
            true
        }
        Err(Error::Unsupported(_)) => false,
        Err(error) => panic!("GMAC-only connect: {error:?}"),
    }
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

async fn write_file(client: &mut LiveClient, tree: TreeId, path: &str, data: &[u8]) -> FileId {
    let options = CreateOptions::new().write(true).delete(true).disposition(Disposition::OverwriteIf).file();
    let open = client.create(tree, path, &options).await.expect("create");
    client.write_all(tree, open.file_id, 0, data).await.expect("write");
    open.file_id
}

async fn read_file(client: &mut LiveClient, tree: TreeId, path: &str) -> Vec<u8> {
    let open = client.create(tree, path, &CreateOptions::new().file()).await.expect("open");
    let data = client.read_range(tree, open.file_id, 0, open.info.size as usize + 1).await.expect("read");
    client.close(tree, open.file_id).await.expect("close");
    data
}

async fn list(client: &mut LiveClient, tree: TreeId, dir: &str) -> Vec<String> {
    let open = client.create(tree, dir, &CreateOptions::new().directory()).await.expect("open dir");
    let entries = client.query_directory(tree, open.file_id, "*").await.expect("list");
    client.close(tree, open.file_id).await.expect("close dir");
    let mut names: Vec<_> = entries.into_iter().filter(|e| !e.is_dot_or_dot_dot()).map(|e| e.name).collect();
    names.sort();
    names
}

async fn remove(client: &mut LiveClient, tree: TreeId, path: &str) {
    let open = client.create(tree, path, &CreateOptions::new().read(false).delete(true)).await.expect("open for delete");
    client.delete(tree, open.file_id).await.expect("delete");
    client.close(tree, open.file_id).await.expect("close deleted");
}

/// Write then read back `len` bytes on `share`.
async fn round_trip(client: &mut LiveClient, share: &str, name: &str, len: usize) {
    let tree = client.tree_connect(share).await.expect("tree connect");
    let data = pattern(len, len as u32);
    let file = write_file(client, tree, name, &data).await;
    client.close(tree, file).await.expect("close");
    assert_eq!(read_file(client, tree, name).await, data);
    remove(client, tree, name).await;
    client.tree_disconnect(tree).await.expect("tree disconnect");
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn every_dialect_end_to_end() {
    let env = require_env!();
    let gmac = server_signs_with_gmac(&env).await;
    for dialect in Dialect::ALL {
        let tag = format!("d{:04x}", dialect.revision());
        let mut client = env.connect(env.config(&[dialect])).await;
        let session = client.session();
        assert_eq!(session.dialect, dialect);
        assert_eq!(session.signing, expected_signing(dialect, gmac), "{dialect}");
        assert_eq!(
            session.cipher,
            dialect.is_smb3().then_some(if dialect == Dialect::Smb311 { Cipher::Aes128Gcm } else { Cipher::Aes128Ccm })
        );
        assert!(!session.encrypted);
        assert_eq!(session.large_mtu, dialect != Dialect::Smb202);

        // Shares: exactly public, secure and IPC$.
        let mut shares = client.list_shares().await.expect("list shares");
        shares.sort_by(|a, b| a.name.cmp(&b.name));
        let names: Vec<_> = shares.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["IPC$", "public", "secure"], "{dialect}");
        assert!(shares[0].is_ipc() && shares[0].is_special());
        assert!(shares[0].remark.starts_with("IPC Service"), "{:?}", shares[0].remark);
        assert!(shares[1].is_disk() && !shares[1].is_special());
        assert_eq!(shares[1].remark, "simsmb public share");
        assert!(shares[2].is_disk());
        assert_eq!(shares[2].remark, "simsmb encrypted share");

        let tree = client.tree_connect("public").await.expect("tree connect");
        let info = client.tree_info(tree).unwrap();
        assert_eq!(info.share_type, simsmb::ShareType::Disk);
        assert!(!info.encrypted);

        // A directory with files whose names exercise UTF-16, including surrogate pairs.
        let dir_options = CreateOptions::new().disposition(Disposition::Create).directory();
        let dir = client.create(tree, &tag, &dir_options).await.expect("mkdir");
        assert_eq!(dir.create_action, CreateAction::Created);
        assert!(dir.info.is_directory());
        client.close(tree, dir.file_id).await.unwrap();
        assert_eq!(status(client.create(tree, &tag, &dir_options).await), NtStatus::OBJECT_NAME_COLLISION);

        let names = ["plain.txt", "ünïcödé-文件.txt", "music-𝄞-😀.bin"];
        for (i, name) in names.iter().enumerate() {
            let path = format!("{tag}/{name}");
            let data = pattern(1000 + i * 4099, i as u32);
            let file = write_file(&mut client, tree, &path, &data).await;
            let stat = client.query_info(tree, file).await.expect("stat");
            assert_eq!(stat.size, data.len() as u64);
            assert!(!stat.is_directory());
            client.flush(tree, file).await.expect("flush");
            let closed = client.close(tree, file).await.expect("close").expect("postquery attributes");
            assert_eq!(closed.size, data.len() as u64);
            assert_eq!(read_file(&mut client, tree, &path).await, data);
            // The bytes really are on the server's disk under the same name.
            assert_eq!(std::fs::read(env.public_dir.join(&tag).join(name)).expect("file on disk"), data, "{name}");
        }
        let mut sorted = names.map(String::from).to_vec();
        sorted.sort();
        assert_eq!(list(&mut client, tree, &tag).await, sorted);

        // Rename: refused onto an existing name without replace, allowed with replace.
        let from = format!("{tag}/plain.txt");
        let open = client.create(tree, &from, &CreateOptions::new().delete(true)).await.unwrap();
        let taken = format!("{tag}/{}", names[1]);
        assert_eq!(status(client.rename(tree, open.file_id, &taken, false).await), NtStatus::OBJECT_NAME_COLLISION);
        client.rename(tree, open.file_id, &format!("{tag}/renamed.txt"), false).await.expect("rename");
        client.close(tree, open.file_id).await.unwrap();
        assert!(env.public_dir.join(&tag).join("renamed.txt").exists());
        assert!(!env.public_dir.join(&tag).join("plain.txt").exists());
        let open = client.create(tree, &format!("{tag}/renamed.txt"), &CreateOptions::new().delete(true)).await.unwrap();
        client.rename(tree, open.file_id, &taken, true).await.expect("rename with replace");
        client.close(tree, open.file_id).await.unwrap();
        assert_eq!(std::fs::read(env.public_dir.join(&tag).join(names[1])).unwrap(), pattern(1000, 0));

        // Truncate and extend.
        let open = client.create(tree, &taken, &CreateOptions::new().write(true)).await.unwrap();
        client.set_end_of_file(tree, open.file_id, 10).await.expect("truncate");
        assert_eq!(client.query_info(tree, open.file_id).await.unwrap().size, 10);
        client.set_end_of_file(tree, open.file_id, 20).await.expect("extend");
        client.close(tree, open.file_id).await.unwrap();
        let on_disk = std::fs::read(env.public_dir.join(&tag).join(names[1])).unwrap();
        assert_eq!(&on_disk[..10], &pattern(1000, 0)[..10]);
        assert_eq!(&on_disk[10..], &[0; 10]);

        // 5 MiB in one go (multi-credit READ/WRITE on 2.1 and later).
        let big = pattern(5 << 20, 5);
        let big_path = format!("{tag}/big.bin");
        let file = write_file(&mut client, tree, &big_path, &big).await;
        client.close(tree, file).await.unwrap();
        assert_eq!(read_file(&mut client, tree, &big_path).await, big);
        assert_eq!(std::fs::read(env.public_dir.join(&tag).join("big.bin")).unwrap(), big);

        // Errors that leave the connection usable.
        assert_eq!(status(client.create(tree, &format!("{tag}/missing"), &CreateOptions::new()).await), NtStatus::OBJECT_NAME_NOT_FOUND);
        assert_eq!(status(client.create(tree, &format!("{tag}/no/such"), &CreateOptions::new()).await), NtStatus::OBJECT_PATH_NOT_FOUND);
        assert_eq!(status(client.tree_connect("missing").await), NtStatus::BAD_NETWORK_NAME);
        let dir_open = client.create(tree, &tag, &CreateOptions::new().read(false).delete(true).directory()).await.unwrap();
        assert_eq!(status(client.delete(tree, dir_open.file_id).await), NtStatus::DIRECTORY_NOT_EMPTY);
        client.close(tree, dir_open.file_id).await.unwrap();
        client.echo().await.expect("echo");

        // Delete files and the directory.
        for name in ["big.bin", names[1], names[2]] {
            remove(&mut client, tree, &format!("{tag}/{name}")).await;
        }
        assert!(list(&mut client, tree, &tag).await.is_empty());
        remove(&mut client, tree, &tag).await;
        assert!(!env.public_dir.join(&tag).exists());

        client.tree_disconnect(tree).await.expect("tree disconnect");
        client.logoff().await.expect("logoff");
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn large_directory_listing() {
    let env = require_env!();
    for dialect in Dialect::ALL {
        let mut client = env.connect(env.config(&[dialect])).await;
        let tree = client.tree_connect("public").await.unwrap();
        let tag = format!("many-{:04x}", dialect.revision());
        std::fs::create_dir(env.public_dir.join(&tag)).unwrap();
        let expected: Vec<String> = (0..1500).map(|i| format!("entry-{i:05}-{}", "x".repeat(i % 40))).collect();
        for name in &expected {
            std::fs::write(env.public_dir.join(&tag).join(name), b"").unwrap();
        }
        let mut sorted = expected.clone();
        sorted.sort();
        assert_eq!(list(&mut client, tree, &tag).await, sorted, "{dialect}");
        // One handle, several patterns: SMB2_REOPEN makes the server adopt each new pattern ([MS-SMB2] 3.3.5.18).
        let dir = client.create(tree, &tag, &CreateOptions::new().directory()).await.unwrap().file_id;
        for (pattern, count) in [("*", 1500), ("entry-0000?-*", 10), ("entry-01499-*", 1), ("nothing*", 0), ("*", 1500)] {
            let entries = client.query_directory(tree, dir, pattern).await.unwrap();
            assert_eq!(entries.len(), count, "{dialect} {pattern}");
            assert!(!entries.iter().any(|e| e.is_dot_or_dot_dot()), "{dialect}: `.` and `..` are dropped");
        }
        client.close(tree, dir).await.unwrap();
        std::fs::remove_dir_all(env.public_dir.join(&tag)).unwrap();
        client.logoff().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn authentication_failures() {
    let env = require_env!();
    for dialect in [Dialect::Smb202, Dialect::Smb311] {
        let mut config = env.config(&[dialect]);
        config = ClientConfig::new(&env.host, Credentials::new(&env.user, "wrong password").with_domain(&env.domain))
            .with_dialects(config.dialects().iter().copied());
        let result = env.try_connect_to(env.port, config).await;
        assert!(
            matches!(result, Err(Error::Status { status: NtStatus::LOGON_FAILURE, .. }) | Err(Error::Auth(_))),
            "{dialect}: {result:?}"
        );
        let config = ClientConfig::new(&env.host, Credentials::new("no-such-user", "x")).with_dialects([dialect]);
        assert!(env.try_connect_to(env.port, config).await.is_err());
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn secure_share_requires_encryption() {
    let env = require_env!();
    for dialect in [Dialect::Smb300, Dialect::Smb302, Dialect::Smb311] {
        let mut client = env.connect(env.config(&[dialect])).await;
        assert!(!client.session().encrypted);
        let tree = client.tree_connect("secure").await.expect("tree connect secure");
        assert!(client.tree_info(tree).unwrap().encrypted, "{dialect}");
        client.tree_disconnect(tree).await.unwrap();
        round_trip(&mut client, "secure", "enc.bin", 300_000).await;
        client.logoff().await.unwrap();
    }
    for dialect in [Dialect::Smb202, Dialect::Smb210] {
        let mut client = env.connect(env.config(&[dialect])).await;
        let result = client.tree_connect("secure").await;
        assert!(result.is_err(), "{dialect}: 2.x cannot use an encrypted share");
        client.echo().await.expect("still usable");
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn every_cipher() {
    let env = require_env!();
    for cipher in [Cipher::Aes128Ccm, Cipher::Aes128Gcm, Cipher::Aes256Ccm, Cipher::Aes256Gcm] {
        let config = env.config(&[Dialect::Smb311]).with_ciphers([cipher]).with_encryption(EncryptionPolicy::Required);
        let mut client = env.connect(config).await;
        assert_eq!(client.session().cipher, Some(cipher));
        assert!(client.session().encrypted);
        round_trip(&mut client, "public", &format!("cipher-{cipher:?}.bin"), 2 << 20).await;
        round_trip(&mut client, "secure", &format!("cipher-{cipher:?}.bin"), 100_000).await;
        client.logoff().await.unwrap();
    }
    for dialect in [Dialect::Smb300, Dialect::Smb302] {
        let config = env.config(&[dialect]).with_ciphers([Cipher::Aes128Ccm]).with_encryption(EncryptionPolicy::Required);
        let mut client = env.connect(config).await;
        assert_eq!(client.session().cipher, Some(Cipher::Aes128Ccm));
        round_trip(&mut client, "public", "cipher-3.0.bin", 2 << 20).await;
        client.logoff().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn every_signing_algorithm() {
    let env = require_env!();
    let gmac = server_signs_with_gmac(&env).await;
    for algorithm in [SigningAlgorithm::AesGmac, SigningAlgorithm::AesCmac, SigningAlgorithm::HmacSha256] {
        let config = env.config(&[Dialect::Smb311]).with_signing_algorithms([algorithm]);
        let result = env.try_connect_to(env.port, config).await;
        if algorithm == SigningAlgorithm::AesGmac && !gmac {
            assert!(matches!(result, Err(Error::Unsupported(_))), "{result:?}");
            continue;
        }
        let mut client = result.expect("connect");
        assert_eq!(client.session().signing, algorithm);
        round_trip(&mut client, "public", &format!("sign-{algorithm:?}.bin"), 300_000).await;
        client.logoff().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn encryption_required_server() {
    let env = require_env!();
    for dialect in [Dialect::Smb300, Dialect::Smb302, Dialect::Smb311] {
        let mut client = env.try_connect_to(env.encrypted_port, env.config(&[dialect])).await.expect("connect");
        assert!(client.session().encrypted, "{dialect}");
        let shares = client.list_shares().await.expect("list shares");
        assert_eq!(shares.len(), 3);
        round_trip(&mut client, "public", "on-encrypted-server.bin", 1 << 20).await;
        client.echo().await.unwrap();
        client.logoff().await.unwrap();
    }
    for dialect in [Dialect::Smb202, Dialect::Smb210] {
        let result = env.try_connect_to(env.encrypted_port, env.config(&[dialect])).await;
        match result {
            Err(Error::Status { .. } | Error::Unsupported(_) | Error::Auth(_)) => {}
            Ok(mut client) => {
                // Samba may accept the session and refuse every tree instead.
                assert!(client.tree_connect("public").await.is_err(), "{dialect}");
            }
            Err(e) => panic!("{dialect}: unexpected error {e:?}"),
        }
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn encryption_policy() {
    let env = require_env!();
    for dialect in [Dialect::Smb300, Dialect::Smb302, Dialect::Smb311] {
        let config = env.config(&[dialect]).with_encryption(EncryptionPolicy::Required);
        let mut client = env.connect(config).await;
        assert!(client.session().encrypted);
        let tree = client.tree_connect("public").await.unwrap();
        assert!(client.tree_info(tree).unwrap().encrypted);
        client.tree_disconnect(tree).await.unwrap();
        round_trip(&mut client, "public", "required.bin", 500_000).await;
        client.logoff().await.unwrap();
    }
    for dialect in [Dialect::Smb202, Dialect::Smb210] {
        let config = env.config(&[dialect]).with_encryption(EncryptionPolicy::Required);
        let result = env.try_connect_to(env.port, config).await;
        assert!(matches!(result, Err(Error::Unsupported(_))), "{dialect}: {result:?}");
    }
}

#[tokio::test]
#[ignore = "needs a live Samba server (scripts/samba-test.sh)"]
async fn default_offer_negotiates_311() {
    let env = require_env!();
    let config = ClientConfig::new(&env.host, Credentials::new(&env.user, &env.password).with_domain(&env.domain));
    let mut client = env.connect(config).await;
    assert_eq!(client.session().dialect, Dialect::Smb311);
    round_trip(&mut client, "public", "default.bin", 10).await;
    // Offering 3.0 and 3.0.2 together negotiates 3.0.2 and validates the negotiation.
    let mut client = env.connect(env.config(&[Dialect::Smb210, Dialect::Smb300, Dialect::Smb302])).await;
    assert_eq!(client.session().dialect, Dialect::Smb302);
    round_trip(&mut client, "public", "vneg.bin", 10).await;
    client.logoff().await.unwrap();
}
