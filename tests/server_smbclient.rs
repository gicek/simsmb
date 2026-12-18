//! Interoperability of `simsmb::testing::MemoryServer` with Samba's `smbclient`.
//!
//! The server is exposed on a localhost TCP port (direct TCP framing, [MS-SMB2] 2.1) and `smbclient` is driven
//! against it. Ignored by default; run with
//! `cargo test --all-features --test server_smbclient -- --ignored --test-threads=1`.
//! Each test is skipped (passes with a note) when `smbclient` is not installed. Set `SIMSMB_SMBCLIENT` to use a
//! different binary and `SIMSMB_SMBCLIENT_DEBUG=10` to pass `-d 10` and print its output.

#![allow(missing_docs)]

use simsmb::framing::{FrameDecoder, MAX_FRAME_LEN, frame};
use simsmb::testing::{Cipher, Credentials, MemoryServer, ShareConfig, SigningAlgorithm};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const USER: &str = "alice";
const PASSWORD: &str = "Secret#1";

fn smbclient() -> Option<PathBuf> {
    let path = std::env::var_os("SIMSMB_SMBCLIENT").map_or_else(|| PathBuf::from("/opt/homebrew/bin/smbclient"), PathBuf::from);
    if path.exists() {
        return Some(path);
    }
    let found = Command::new("smbclient").arg("--version").output().is_ok_and(|o| o.status.success());
    found.then(|| PathBuf::from("smbclient"))
}

/// Deterministic test data (xorshift).
fn data(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

fn base_server() -> MemoryServer {
    MemoryServer::new()
        .with_user(Credentials::new(USER, PASSWORD).with_domain("MEMDOM"))
        .with_share(ShareConfig::disk("share").with_remark("simsmb test share"))
        .with_share(ShareConfig::disk("secure").with_encryption(true))
        .with_file("share", "hello.txt", b"hello from simsmb\n")
        .with_file("share", "dir/big.bin", &data(3 << 20, 1))
}

/// A running server: a TCP listener on 127.0.0.1 feeding each connection through a `MemoryTransport`.
struct Running {
    port: u16,
    shared: Arc<Mutex<MemoryServer>>,
    _runtime: tokio::runtime::Runtime,
}

impl Running {
    fn start(server: MemoryServer) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let shared = server.into_shared();
        let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_shared = shared.clone();
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, accept_shared.clone()));
            }
        });
        Self { port, shared, _runtime: runtime }
    }

    fn server(&self) -> std::sync::MutexGuard<'_, MemoryServer> {
        self.shared.lock().unwrap()
    }
}

async fn serve(mut stream: TcpStream, shared: Arc<Mutex<MemoryServer>>) {
    let mut transport = MemoryServer::connect(&shared);
    let mut decoder = FrameDecoder::new(MAX_FRAME_LEN);
    let mut buf = vec![0; 1 << 16];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        decoder.extend(&buf[..n]);
        while let Ok(Some(message)) = decoder.next_message() {
            if transport.send_now(&message).is_err() {
                return;
            }
            loop {
                match transport.receive_now() {
                    Ok(response) => {
                        if stream.write_all(&frame(&response).unwrap()).await.is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => return,
                }
            }
        }
    }
}

/// One `smbclient` invocation.
struct Run<'a> {
    running: &'a Running,
    share: String,
    password: String,
    options: Vec<String>,
    cwd: Option<&'a Path>,
}

impl<'a> Run<'a> {
    fn new(running: &'a Running, share: &str) -> Self {
        Self { running, share: share.into(), password: PASSWORD.into(), options: Vec::new(), cwd: None }
    }

    fn option(mut self, option: &str) -> Self {
        self.options.push(format!("--option={option}"));
        self
    }

    fn protocol(self, protocol: &str) -> Self {
        self.option(&format!("client min protocol={protocol}")).option(&format!("client max protocol={protocol}"))
    }

    fn command(&self, args: &[String]) -> Output {
        let bin = smbclient().unwrap();
        let mut cmd = Command::new(bin);
        cmd.arg("-s").arg("/dev/null").arg("-p").arg(self.running.port.to_string());
        cmd.arg("--use-kerberos=off").arg("-U").arg(format!("MEMDOM\\{USER}%{}", self.password));
        cmd.args(&self.options).args(args);
        let debug = std::env::var("SIMSMB_SMBCLIENT_DEBUG").ok();
        if let Some(level) = &debug {
            cmd.arg("-d").arg(level);
        }
        if let Some(dir) = self.cwd {
            cmd.current_dir(dir);
        }
        let out = cmd.output().expect("run smbclient");
        if debug.is_some() || !out.status.success() {
            eprintln!("--- smbclient {args:?} {:?}: {}", self.options, out.status);
            eprintln!("{}", String::from_utf8_lossy(&out.stdout));
            eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        }
        out
    }

    /// Run `commands` against the share.
    fn run(&self, commands: &str) -> Output {
        self.command(&[format!("//127.0.0.1/{}", self.share), "-c".into(), commands.into()])
    }

    fn list_shares(&self) -> Output {
        self.command(&["-L".into(), "//127.0.0.1".into()])
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

macro_rules! require_smbclient {
    () => {
        if smbclient().is_none() {
            eprintln!("smbclient not found; skipping");
            return;
        }
    };
}

/// A fresh local directory. The counter keeps tests that run in parallel with the same name apart.
fn temp_dir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("simsmb-smbclient-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// put/get/ls/mkdir/rename/rm/rmdir with byte-exact comparison, on one protocol (and extra options).
fn file_round_trip(protocol: &str, extra: &[&str], share: &str) {
    let running = Running::start(base_server());
    let dir = temp_dir(&format!("{protocol}-{share}-{}", extra.len()));
    let upload = data(2 * 1024 * 1024 + 12345, 7);
    std::fs::write(dir.join("up.bin"), &upload).unwrap();
    std::fs::write(dir.join("small.txt"), b"small file\n").unwrap();
    let mut run = Run::new(&running, share).protocol(protocol);
    for o in extra {
        run = run.option(o);
    }
    run.cwd = Some(&dir);
    let out = run.run(
        "mkdir newdir; put up.bin newdir\\up.bin; put small.txt small.txt; get newdir\\up.bin down.bin; \
         rename small.txt renamed.txt; ls; ls newdir\\*",
    );
    assert!(out.status.success(), "{protocol} {extra:?}: smbclient failed");
    let text = stdout(&out);
    assert!(text.contains("renamed.txt") && text.contains("up.bin"), "listing: {text}");
    assert!(!text.contains("NT_STATUS_"), "unexpected error status: {text}");
    assert_eq!(running.server().file(share, "newdir/up.bin").as_deref(), Some(&upload[..]), "uploaded bytes");
    assert_eq!(std::fs::read(dir.join("down.bin")).unwrap(), upload, "downloaded bytes");
    assert_eq!(running.server().file(share, "renamed.txt").as_deref(), Some(&b"small file\n"[..]));
    assert!(running.server().file(share, "small.txt").is_none());
    if share == "share" {
        let out = run.run("get dir\\big.bin big.bin; get hello.txt hello.txt");
        assert!(out.status.success());
        assert_eq!(std::fs::read(dir.join("big.bin")).unwrap(), data(3 << 20, 1));
        assert_eq!(std::fs::read(dir.join("hello.txt")).unwrap(), b"hello from simsmb\n");
    }
    let out = run.run("rm renamed.txt; rm newdir\\up.bin; rmdir newdir");
    assert!(out.status.success() && !stdout(&out).contains("NT_STATUS_"), "{}", stdout(&out));
    assert!(running.server().file(share, "renamed.txt").is_none());
    assert!(!running.server().is_directory(share, "newdir"));
    assert_eq!(running.server().open_handle_count(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "drives the external smbclient binary"]
fn list_shares() {
    require_smbclient!();
    let running = Running::start(base_server());
    for protocol in ["SMB2_02", "SMB3_11"] {
        let out = Run::new(&running, "").protocol(protocol).list_shares();
        assert!(out.status.success(), "{protocol}");
        let text = stdout(&out);
        for line in ["share", "simsmb test share", "secure", "IPC$"] {
            assert!(text.contains(line), "{protocol}: {line} missing from {text}");
        }
    }
}

#[test]
#[ignore = "drives the external smbclient binary"]
fn every_protocol() {
    require_smbclient!();
    for protocol in ["SMB2_02", "SMB2_10", "SMB3_00", "SMB3_02", "SMB3_11"] {
        file_round_trip(protocol, &[], "share");
    }
}

#[test]
#[ignore = "drives the external smbclient binary"]
fn every_cipher_with_required_encryption() {
    require_smbclient!();
    for cipher in ["AES-128-GCM", "AES-128-CCM", "AES-256-GCM", "AES-256-CCM"] {
        let algorithms = format!("client smb3 encryption algorithms={cipher}");
        file_round_trip("SMB3_11", &["client smb encrypt=required", &algorithms], "share");
    }
    for protocol in ["SMB3_00", "SMB3_02"] {
        file_round_trip(protocol, &["client smb encrypt=required"], "share");
    }
}

#[test]
#[ignore = "drives the external smbclient binary"]
fn server_cipher_preference_is_used() {
    require_smbclient!();
    for cipher in [Cipher::Aes128Ccm, Cipher::Aes256Gcm, Cipher::Aes256Ccm, Cipher::Aes128Gcm] {
        let running = Running::start(base_server().with_ciphers(&[cipher]));
        let out = Run::new(&running, "share").protocol("SMB3_11").option("client smb encrypt=required").run("ls");
        assert!(out.status.success(), "{cipher:?}");
        assert_eq!(running.server().last_negotiated().unwrap().cipher, Some(cipher));
    }
}

#[test]
#[ignore = "drives the external smbclient binary"]
fn every_signing_algorithm() {
    require_smbclient!();
    for (name, algorithm) in [
        ("HMAC-SHA256", SigningAlgorithm::HmacSha256),
        ("AES-128-CMAC", SigningAlgorithm::AesCmac),
        ("AES-128-GMAC", SigningAlgorithm::AesGmac),
    ] {
        let running = Running::start(base_server());
        let out = Run::new(&running, "share")
            .protocol("SMB3_11")
            .option("client signing=required")
            .option(&format!("client smb3 signing algorithms={name}"))
            .run("ls; get hello.txt -");
        if stdout(&out).contains("Ignoring invalid value") {
            eprintln!("this smbclient build does not support {name}; skipped");
            continue;
        }
        assert!(out.status.success(), "{name}");
        assert!(stdout(&out).contains("hello from simsmb"), "{name}");
        assert_eq!(running.server().last_negotiated().unwrap().signing, algorithm, "{name}");
    }
    file_round_trip("SMB3_11", &["client signing=required", "client smb3 signing algorithms=AES-128-CMAC"], "share");
}

#[test]
#[ignore = "drives the external smbclient binary"]
fn encrypted_share_and_global_encryption() {
    require_smbclient!();
    // Per-share encryption: a client offering encryption follows SMB2_SHAREFLAG_ENCRYPT_DATA.
    file_round_trip("SMB3_11", &["client smb encrypt=desired"], "secure");
    file_round_trip("SMB3_00", &["client smb encrypt=desired"], "secure");
    // smbclient's default settings offer encryption over SMB 3.1.1 and follow SMB2_SHAREFLAG_ENCRYPT_DATA from the
    // signed, unencrypted TREE_CONNECT response ([MS-SMB2] 3.3.4.1.4). (Clients that cannot encrypt are refused per
    // 3.3.5.7; `tests/client_security.rs` covers that.)
    file_round_trip("SMB3_11", &[], "secure");
    // 2.x cannot reach an encrypted share.
    let running = Running::start(base_server());
    let out = Run::new(&running, "secure").protocol("SMB2_10").run("ls");
    assert!(!out.status.success());
    assert!(stdout(&out).contains("NT_STATUS_ACCESS_DENIED"), "{}", stdout(&out));
    // Global encryption: every SMB 3.x session is encrypted, 2.x sessions are refused.
    let running = Running::start(base_server().with_encrypt_data(true));
    let out = Run::new(&running, "share").protocol("SMB3_11").run("get hello.txt -");
    assert!(out.status.success() && stdout(&out).contains("hello from simsmb"));
    let out = Run::new(&running, "share").protocol("SMB2_10").run("ls");
    assert!(!out.status.success());
    assert!(stdout(&out).contains("NT_STATUS_ACCESS_DENIED"), "{}", stdout(&out));
}

#[test]
#[ignore = "drives the external smbclient binary"]
fn wrong_password_is_a_logon_failure() {
    require_smbclient!();
    let running = Running::start(base_server());
    for protocol in ["SMB2_02", "SMB3_11"] {
        let mut run = Run::new(&running, "share").protocol(protocol);
        run.password = "wrong".into();
        let out = run.run("ls");
        assert!(!out.status.success());
        assert!(stdout(&out).contains("NT_STATUS_LOGON_FAILURE"), "{protocol}: {}", stdout(&out));
    }
    let out = Run::new(&running, "missing").protocol("SMB3_11").run("ls");
    assert!(stdout(&out).contains("NT_STATUS_BAD_NETWORK_NAME"), "{}", stdout(&out));
}
