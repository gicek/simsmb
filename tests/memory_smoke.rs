//! First end-to-end check: the client against the in-memory server.
use simsmb::testing::{MemoryServer, ShareConfig};
use simsmb::*;
use std::time::{Duration, SystemTime};

fn env() -> FixedEnvironment {
    FixedEnvironment::new(7, SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}

/// 3.0 and 3.0.2 only know AES-128-CCM; 2.x cannot encrypt.
fn can_encrypt(dialect: Dialect, cipher: Cipher) -> bool {
    dialect == Dialect::Smb311 || (dialect.is_smb3() && cipher == Cipher::Aes128Ccm)
}

#[tokio::test]
async fn round_trip_every_dialect_cipher_and_signing() {
    for dialect in Dialect::ALL {
        for cipher in [Cipher::Aes128Ccm, Cipher::Aes128Gcm, Cipher::Aes256Ccm, Cipher::Aes256Gcm] {
            for signing in [SigningAlgorithm::AesGmac, SigningAlgorithm::AesCmac, SigningAlgorithm::HmacSha256] {
                let server = MemoryServer::new()
                    .with_user(Credentials::new("alice", "pw").with_domain("DOM"))
                    .with_share(ShareConfig::disk("data"))
                    .with_share(ShareConfig::disk("secret").with_encryption(true))
                    .into_shared();
                let transport = MemoryServer::connect(&server);
                let config = ClientConfig::new("mem", Credentials::new("alice", "pw").with_domain("DOM"))
                    .with_dialects([dialect])
                    .with_ciphers([cipher])
                    .with_signing_algorithms([signing]);
                let what = format!("{dialect} {cipher:?} {signing:?}");
                let mut client = match Client::connect(config, transport, env()).await {
                    Ok(c) => c,
                    Err(e) => panic!("{what}: connect: {e}"),
                };
                let s = client.session();
                assert_eq!(s.dialect, dialect, "{what}");
                let expected_signing = match dialect {
                    Dialect::Smb311 => signing,
                    d if d.is_smb3() => SigningAlgorithm::AesCmac,
                    _ => SigningAlgorithm::HmacSha256,
                };
                assert_eq!(s.signing, expected_signing, "{what}");
                assert_eq!(s.cipher, can_encrypt(dialect, cipher).then_some(cipher), "{what}");
                let shares: Vec<_> =
                    client.list_shares().await.unwrap_or_else(|e| panic!("{what}: shares {e}")).into_iter().map(|s| s.name).collect();
                assert!(shares.contains(&"data".to_string()) && shares.contains(&"secret".to_string()), "{what}: {shares:?}");
                for share in ["data", "secret"] {
                    let tree = match client.tree_connect(share).await {
                        Ok(t) => t,
                        Err(e) if share == "secret" && !can_encrypt(dialect, cipher) => {
                            assert_eq!(e.status(), Some(NtStatus::ACCESS_DENIED), "{what}");
                            continue;
                        }
                        Err(e) => panic!("{what} {share}: tree {e}"),
                    };
                    let opts = CreateOptions::new().read(true).write(true).file().disposition(Disposition::OverwriteIf);
                    let open = client.create(tree, "dir-less file.bin", &opts).await.unwrap_or_else(|e| panic!("{what}: create {e}"));
                    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
                    client.write_all(tree, open.file_id, 0, &data).await.unwrap_or_else(|e| panic!("{what}: write {e}"));
                    let back = client.read_range(tree, open.file_id, 0, data.len()).await.unwrap_or_else(|e| panic!("{what}: read {e}"));
                    assert!(back == data, "{what}: data mismatch");
                    client.close(tree, open.file_id).await.unwrap();
                    assert_eq!(server.lock().unwrap().file(share, "dir-less file.bin").as_deref(), Some(&data[..]), "{what}");
                    client.tree_disconnect(tree).await.unwrap();
                }
                client.logoff().await.unwrap_or_else(|e| panic!("{what}: logoff {e}"));
            }
        }
    }
}
