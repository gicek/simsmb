//! Tests for the crypto module. Vector data and its provenance are in `vectors.rs`; primitive vectors are inline
//! with their source.

use super::keys::kdf;
use super::signing::{SMB2_FLAGS_SIGNED, SMB2_HEADER_SIZE, aes_cmac, aes_gmac, hmac_sha256_128};
use super::transform::{TRANSFORM_FLAGS_ENCRYPTED, open_with, seal_with};
use super::vectors::{self, Handshake};
use super::*;
use crate::{Dialect, Error, FixedEnvironment};
use std::collections::HashSet;
use std::time::SystemTime;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn flip(buf: &[u8], bit: usize) -> Vec<u8> {
    let mut out = buf.to_vec();
    out[bit / 8] ^= 1 << (bit % 8);
    out
}

const HANDSHAKES: [&Handshake; 9] = [
    &vectors::SMB311_GCM_SESSION,
    &vectors::SMB311_CCM_SESSION,
    &vectors::SMB311_MULTICHANNEL_MASTER,
    &vectors::SMB311_MULTICHANNEL_BINDING,
    &vectors::SMB311_PREAUTH_CCM,
    &vectors::SMB311_PREAUTH_ONLY,
    &vectors::SMB300_MULTICHANNEL_MASTER,
    &vectors::SMB300_MULTICHANNEL_SECOND,
    &vectors::SMB300_ENCRYPTION_SESSION,
];

const ALGORITHMS: [SigningAlgorithm; 3] = [SigningAlgorithm::HmacSha256, SigningAlgorithm::AesCmac, SigningAlgorithm::AesGmac];

// ---------------------------------------------------------------------------------------------------------------
// Primitive sanity checks: the RustCrypto wiring against standard vectors.
// ---------------------------------------------------------------------------------------------------------------

/// RFC 4231 test cases 1, 2 and 7 (HMAC-SHA-256), https://www.rfc-editor.org/rfc/rfc4231.txt, first 16 bytes.
#[test]
fn rfc4231_hmac_sha256() {
    let cases = [
        ("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b".to_owned(), b"Hi There".to_vec(), "b0344c61d8db38535ca8afceaf0bf12b"),
        ("4a656665".to_owned(), b"what do ya want for nothing?".to_vec(), "5bdcc146bf60754e6a042426089575c7"),
        (
            "aa".repeat(131),
            concat!(
                "This is a test using a larger than block-size key and a larger than block-size data. ",
                "The key needs to be hashed before being used by the HMAC algorithm."
            )
            .as_bytes()
            .to_vec(),
            "9b09ffa71b942fcb27635fbcd5b0e944",
        ),
    ];
    for (key, data, mac) in cases {
        let (a, b) = data.split_at(5);
        assert_eq!(hmac_sha256_128(&hex(&key), &[a, b]).unwrap(), arr::<16>(mac));
    }
}

/// RFC 4493 section 4 examples 1-4 (AES-CMAC, identical to NIST SP 800-38B appendix D.1),
/// https://www.rfc-editor.org/rfc/rfc4493.txt
#[test]
fn rfc4493_aes_cmac() {
    let key = arr::<16>("2b7e151628aed2a6abf7158809cf4f3c");
    let m = hex(concat!(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
    ));
    let cases = [
        (0, "bb1d6929e95937287fa37d129b756746"),
        (16, "070a16b46b4d4144f79bdd9dd04a287c"),
        (40, "dfa66747de9ae63030ca32611497c827"),
        (64, "51f0bebf7e3b9d92fc49741779363cfe"),
    ];
    for (len, mac) in cases {
        assert_eq!(aes_cmac(&key, &[&m[..len]]), arr::<16>(mac), "len {len}");
        let (a, b) = m[..len].split_at(len / 3);
        assert_eq!(aes_cmac(&key, &[a, &[], b]), arr::<16>(mac), "split, len {len}");
    }
}

/// NIST CAVP gcmEncryptExtIV128.rsp, [Keylen = 128] [IVlen = 96] [PTlen = 0] [AADlen = 384] [Taglen = 128], Count 0
/// (GMAC: empty plaintext), from
/// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
#[test]
fn nist_cavp_gmac() {
    let tag = aes_gmac(
        &arr("99e3e8793e686e571d8285c564f75e2b"),
        &arr("c2dd0ab868da6aa8ad9c0d23"),
        &hex("b668e42d4e444ca8b23cfdd95a9fedd5178aa521144890b093733cf5cf22526c5917ee476541809ac6867a8c399309fc"),
    );
    assert_eq!(tag.unwrap(), arr::<16>("3f4fba100eaf1f34b0baadaae9995d85"));
}

struct AeadVector {
    key: &'static str,
    nonce: &'static str,
    aad: &'static str,
    plaintext: &'static str,
    /// Ciphertext followed by the 16-byte tag.
    sealed: &'static str,
}

fn check_aead<A: aes_gcm::aead::AeadInOut + aes_gcm::aead::AeadCore<TagSize = aes_gcm::aead::consts::U16> + aes_gcm::aead::KeyInit>(
    v: &AeadVector,
) {
    let (key, nonce, aad, sealed) = (hex(v.key), hex(v.nonce), hex(v.aad), hex(v.sealed));
    let mut buf = hex(v.plaintext);
    let tag = seal_with::<A>(&key, &nonce, &aad, &mut buf).unwrap();
    assert_eq!([buf.as_slice(), &tag].concat(), sealed);
    open_with::<A>(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, hex(v.plaintext));
    let mut bad = tag;
    bad[15] ^= 1;
    assert!(matches!(open_with::<A>(&key, &nonce, &aad, &mut buf, &bad), Err(Error::Security(_))));
}

/// NIST CAVP gcmEncryptExtIV{128,256}.rsp, [IVlen = 96] [Taglen = 128], Count 0 of [PTlen = 408] [AADlen = 720]
/// (128-bit key) and [PTlen = 408] [AADlen = 384] (256-bit key), from
/// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
#[test]
fn nist_cavp_gcm() {
    check_aead::<aes_gcm::Aes128Gcm>(&AeadVector {
        key: "2c1f21cf0f6fb3661943155c3e3d8492",
        nonce: "23cb5ff362e22426984d1907",
        aad: concat!(
            "5d3624879d35e46849953e45a32a624d6a6c536ed9857c613b572b0333e701557a713e3f010ecdf9a6bd6c9e3e44b06520",
            "8645aff4aabee611b391528514170084ccf587177f4488f33cfb5e979e42b6e1cfc0a60238982a7aec"
        ),
        plaintext: "42f758836986954db44bf37c6ef5e4ac0adaf38f27252a1b82d02ea949c8a1a2dbc0d68b5615ba7c1220ff6510e259f06655d8",
        sealed: concat!(
            "81824f0e0d523db30d3da369fdc0d60894c7a0a20646dd015073ad2732bd989b14a222b6ad57af43e1895df9dca2a5344a62cc",
            "57a3ee28136e94c74838997ae9823f3a"
        ),
    });
    check_aead::<aes_gcm::Aes256Gcm>(&AeadVector {
        key: "463b412911767d57a0b33969e674ffe7845d313b88c6fe312f3d724be68e1fca",
        nonce: "611ce6f9a6880750de7da6cb",
        aad: "0a682fbc6192e1b47a5e0868787ffdafe5a50cead3575849990cdd2ea9b3597749403efb4a56684f0c6bde352d4aeec5",
        plaintext: "e7d1dcf668e2876861940e012fe52a98dacbd78ab63c08842cc9801ea581682ad54af0c34d0d7f6f59e8ee0bf4900e0fd85042",
        sealed: concat!(
            "8886e196010cb3849d9c1a182abe1eeab0a5f3ca423c3669a4a8703c0f146e8e956fb122e0d721b869d2b6fcd4216d7d4d3758",
            "2469cecd70fd98fec9264f71df1aee9a"
        ),
    });
}

/// NIST CAVP VNT128.rsp / VNT256.rsp (Alen = 32, Plen = 24, Tlen = 16), [Nlen = 11] Count 40, from
/// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/ccmtestvectors.zip
/// The 32-byte associated data and 11-byte nonce match the SMB transform layout.
#[test]
fn nist_cavp_ccm() {
    type Ccm128 = ccm::Ccm<aes::Aes128, ccm::consts::U16, ccm::consts::U11>;
    type Ccm256 = ccm::Ccm<aes::Aes256, ccm::consts::U16, ccm::consts::U11>;
    check_aead::<Ccm128>(&AeadVector {
        key: "e6ab9e70a4fb51b01c2e262233e64c0d",
        nonce: "74e689eb5af9441dd690a6",
        aad: "42f6518ee0fbe42f28e13b4bb2eb60517b37c9744394d9143393a879c3e107c7",
        plaintext: "ba15916733550d7aa82b2f6b117cd3f54c83ddc16cd0288a",
        sealed: "dcc151443288f35d39ed8fae6f0ce1d1eb656f4f7fd65c0b16f322ce85d7c54e71ac560fd4da9651",
    });
    check_aead::<Ccm256>(&AeadVector {
        key: "97bc7482a87ba005475dfa3448f59d4b3f9c4c969d08b39b1b21ef965c0f5125",
        nonce: "0bcf78103ec52d6df28887",
        aad: "049c10f0cb37ae08eae2d0766563b7c5a8454f841c2061a4f71a0a2158ae6ce5",
        plaintext: "b99bf4dc781795fc4d3a8467b06e1665d4e543657f23129f",
        sealed: "0d3891fa0caac1f7ebe41b480920ffd34d4155064c24f3b17a483163dd8f228d1f20cd4f86cf38fd",
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Published Microsoft vectors (see vectors.rs for sources).
// ---------------------------------------------------------------------------------------------------------------

fn preauth_of(h: &Handshake) -> Option<PreauthHash> {
    (h.dialect == Dialect::Smb311).then(|| {
        let mut hash = PreauthHash::new();
        assert_eq!(hash.as_bytes(), &[0; 64]);
        for (i, (message, after)) in h.preauth.iter().enumerate() {
            hash.update(&hex(message));
            assert_eq!(hash.as_bytes().as_slice(), hex(after), "{} preauth step {i}", h.name);
        }
        hash
    })
}

#[test]
fn published_preauth_hashes_and_session_keys() {
    for h in HANDSHAKES {
        assert_eq!(h.preauth.len(), if h.dialect == Dialect::Smb311 { 5 } else { 0 }, "{}", h.name);
        let preauth = preauth_of(h);
        let keys = SessionKeys::derive(h.dialect, &hex(h.session_key), preauth.as_ref(), h.cipher).unwrap();
        assert_eq!(keys.signing_key(), &arr::<16>(h.signing_key), "{} signing key", h.name);
        if let Some(app) = h.application_key {
            assert_eq!(keys.application_key(), Some(&arr::<16>(app)), "{} application key", h.name);
        }
        let cipher = h.cipher;
        let c2s = h.encryption_key.map(|k| CipherKey::new(cipher.unwrap(), &hex(k)).unwrap());
        let s2c = h.decryption_key.map(|k| CipherKey::new(cipher.unwrap(), &hex(k)).unwrap());
        if c2s.is_some() {
            assert_eq!(keys.sealing_key(Role::Client), c2s.as_ref(), "{} client encryption key", h.name);
            assert_eq!(keys.opening_key(Role::Server), c2s.as_ref(), "{} server decryption key", h.name);
            assert_eq!(keys.sealing_key(Role::Server), s2c.as_ref(), "{} server encryption key", h.name);
            assert_eq!(keys.opening_key(Role::Client), s2c.as_ref(), "{} client decryption key", h.name);
        }
    }
}

#[test]
fn smb302_derives_like_smb300() {
    let h = &vectors::SMB300_ENCRYPTION_SESSION;
    let a = SessionKeys::derive(Dialect::Smb300, &hex(h.session_key), None, h.cipher).unwrap();
    let b = SessionKeys::derive(Dialect::Smb302, &hex(h.session_key), None, h.cipher).unwrap();
    assert_eq!(a.signing_key(), b.signing_key());
    assert_eq!(a.application_key(), b.application_key());
    assert_eq!(a.sealing_key(Role::Client), b.sealing_key(Role::Client));
    assert_eq!(a.sealing_key(Role::Server), b.sealing_key(Role::Server));
}

#[test]
fn published_signatures_verify_and_resist_tampering() {
    let mut count = 0;
    for h in HANDSHAKES {
        for (message, key) in h.signed {
            let (message, key) = (hex(message), arr::<16>(key));
            verify(SigningAlgorithm::AesCmac, &key, &message, Role::Server, false).unwrap();
            // Re-signing the message reproduces it byte for byte.
            let mut resigned = message.clone();
            resigned[48..64].fill(0);
            sign(SigningAlgorithm::AesCmac, &key, &mut resigned, Role::Server, false).unwrap();
            assert_eq!(resigned, message, "{}", h.name);
            for bit in 0..message.len() * 8 {
                let tampered = flip(&message, bit);
                assert!(verify(SigningAlgorithm::AesCmac, &key, &tampered, Role::Server, false).is_err(), "{} bit {bit}", h.name);
            }
            let mut wrong_key = key;
            wrong_key[0] ^= 0x80;
            assert!(verify(SigningAlgorithm::AesCmac, &wrong_key, &message, Role::Server, false).is_err());
            assert!(verify(SigningAlgorithm::HmacSha256, &key, &message, Role::Server, false).is_err());
            assert!(verify(SigningAlgorithm::AesGmac, &key, &message, Role::Server, false).is_err());
            count += 1;
        }
    }
    assert_eq!(count, 7);
}

#[test]
fn published_transforms_encrypt_and_decrypt() {
    assert_eq!(vectors::TRANSFORMS.len(), 14);
    for t in vectors::TRANSFORMS {
        let key = CipherKey::new(t.cipher, &hex(t.key)).unwrap();
        let (plaintext, transform) = (hex(t.plaintext), hex(t.transform));
        let header = TransformHeader::decode(&transform).unwrap();
        assert_eq!(header.encode().as_slice(), &transform[..TRANSFORM_HEADER_SIZE], "{}", t.name);
        assert_eq!(header.flags, TRANSFORM_FLAGS_ENCRYPTED);
        assert_eq!(header.original_message_size as usize, plaintext.len());
        assert_eq!(encrypt(&key, &header.nonce, header.session_id, &plaintext).unwrap(), transform, "{}", t.name);
        assert_eq!(decrypt(&key, &transform, header.session_id).unwrap(), plaintext, "{}", t.name);
    }
}

/// The transform vectors' keys are the session keys derived from the same traces.
#[test]
fn published_transform_keys_are_the_derived_session_keys() {
    let sessions = [
        ("E311_GCM", &vectors::SMB311_GCM_SESSION),
        ("E311_CCM", &vectors::SMB311_CCM_SESSION),
        ("E30", &vectors::SMB300_ENCRYPTION_SESSION),
    ];
    for (prefix, h) in sessions {
        let keys = SessionKeys::derive(h.dialect, &hex(h.session_key), preauth_of(h).as_ref(), h.cipher).unwrap();
        let ts: Vec<_> = vectors::TRANSFORMS.iter().filter(|t| t.name.starts_with(&format!("{prefix} "))).collect();
        assert_eq!(ts.len(), 4);
        for t in ts {
            let sender = if t.name.ends_with("enc") { Role::Client } else { Role::Server };
            assert_eq!(keys.sealing_key(sender).unwrap().as_bytes(), hex(t.key), "{}", t.name);
            assert_eq!(keys.opening_key(sender.peer()).unwrap().as_bytes(), hex(t.key), "{}", t.name);
        }
    }
}

#[test]
fn published_transforms_resist_tampering() {
    for t in vectors::TRANSFORMS {
        let key = CipherKey::new(t.cipher, &hex(t.key)).unwrap();
        let transform = hex(t.transform);
        let sid = TransformHeader::decode(&transform).unwrap().session_id;
        // Every single-bit change anywhere (ProtocolId, Signature, Nonce, size, Reserved, Flags, SessionId,
        // ciphertext) is rejected.
        for bit in 0..transform.len() * 8 {
            assert!(decrypt(&key, &flip(&transform, bit), sid).is_err(), "{} bit {bit}", t.name);
        }
        // Every truncation, and trailing garbage.
        for len in 0..transform.len() {
            assert!(decrypt(&key, &transform[..len], sid).is_err(), "{} truncated to {len}", t.name);
        }
        assert!(decrypt(&key, &[transform.as_slice(), &[0]].concat(), sid).is_err());
        // Wrong session, key, or cipher.
        assert!(matches!(decrypt(&key, &transform, sid ^ 1), Err(Error::Security(_))));
        let mut wrong = hex(t.key);
        wrong[0] ^= 1;
        assert!(matches!(decrypt(&CipherKey::new(t.cipher, &wrong).unwrap(), &transform, sid), Err(Error::Security(_))));
        for other in Cipher::ALL.into_iter().filter(|&c| c != t.cipher && c.key_len() == t.cipher.key_len()) {
            assert!(decrypt(&CipherKey::new(other, &hex(t.key)).unwrap(), &transform, sid).is_err());
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Independently computed expectations (see vectors.rs).
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn independent_aes256_session_keys() {
    let preauth = preauth_of(&vectors::SMB311_GCM_SESSION).unwrap();
    for v in [&vectors::SMB311_AES256_KEYS, &vectors::SMB311_AES256_KEYS_FULL] {
        for cipher in [Cipher::Aes256Ccm, Cipher::Aes256Gcm] {
            let keys = SessionKeys::derive(Dialect::Smb311, &hex(v.session_key), Some(&preauth), Some(cipher)).unwrap();
            assert_eq!(keys.signing_key(), &arr::<16>(v.signing));
            assert_eq!(keys.application_key(), Some(&arr::<16>(v.application)));
            assert_eq!(keys.sealing_key(Role::Client), Some(&CipherKey::new(cipher, &hex(v.encryption_256)).unwrap()));
            assert_eq!(keys.sealing_key(Role::Server), Some(&CipherKey::new(cipher, &hex(v.decryption_256)).unwrap()));
        }
    }
    // A 32-byte session key with a 128-bit cipher uses only its first 16 bytes ([MS-SMB2] 3.2.5.3.1).
    let h = &vectors::SMB311_GCM_SESSION;
    let full = hex(vectors::SMB311_AES256_KEYS_FULL.session_key);
    assert_eq!(&full[..16], hex(h.session_key));
    let keys = SessionKeys::derive(Dialect::Smb311, &full, Some(&preauth), Some(Cipher::Aes128Gcm)).unwrap();
    assert_eq!(keys.sealing_key(Role::Client).unwrap().as_bytes(), hex(h.encryption_key.unwrap()));
}

#[test]
fn independent_signatures() {
    use vectors::signing as v;
    let session_key = arr::<16>(vectors::SMB311_GCM_SESSION.session_key);
    let signing_key = arr::<16>(vectors::SMB311_GCM_SESSION.signing_key);
    let cases = [
        (SigningAlgorithm::HmacSha256, session_key, v::REQUEST, Role::Client, false, v::HMAC_REQUEST),
        (SigningAlgorithm::HmacSha256, session_key, v::RESPONSE, Role::Server, false, v::HMAC_RESPONSE),
        (SigningAlgorithm::AesCmac, signing_key, v::REQUEST, Role::Client, false, v::CMAC_REQUEST),
        (SigningAlgorithm::AesGmac, signing_key, v::REQUEST, Role::Client, false, v::GMAC_REQUEST),
        (SigningAlgorithm::AesGmac, signing_key, v::RESPONSE, Role::Server, false, v::GMAC_RESPONSE),
        (SigningAlgorithm::AesGmac, signing_key, v::CANCEL, Role::Client, true, v::GMAC_CANCEL),
    ];
    for (alg, key, message, role, cancel, signature) in cases {
        let mut message = hex(message);
        sign(alg, &key, &mut message, role, cancel).unwrap();
        assert_eq!(message[48..64], hex(signature), "{alg:?} {role:?}");
        assert_ne!(u32::from_le_bytes(message[16..20].try_into().unwrap()) & SMB2_FLAGS_SIGNED, 0);
        verify(alg, &key, &message, role, cancel).unwrap();
        if alg == SigningAlgorithm::AesGmac {
            // The role and CANCEL bits are part of the GMAC nonce.
            assert!(verify(alg, &key, &message, role.peer(), cancel).is_err());
            assert!(verify(alg, &key, &message, role, !cancel).is_err());
            assert!(verify(alg, &key, &message, role.peer(), !cancel).is_err());
        }
    }
}

#[test]
fn independent_aes256_transforms_match_derived_keys() {
    let keys = SessionKeys::derive(
        Dialect::Smb311,
        &hex(vectors::SMB311_AES256_KEYS.session_key),
        preauth_of(&vectors::SMB311_GCM_SESSION).as_ref(),
        Some(Cipher::Aes256Gcm),
    )
    .unwrap();
    for t in vectors::TRANSFORMS.iter().filter(|t| t.cipher.key_len() == 32) {
        assert_eq!(keys.sealing_key(Role::Client).unwrap().as_bytes(), hex(t.key), "{}", t.name);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Round trips, argument validation and malformed input.
// ---------------------------------------------------------------------------------------------------------------

fn sample_message(command: u16, message_id: u64, body_len: usize) -> Vec<u8> {
    let mut m = vec![0; SMB2_HEADER_SIZE + body_len];
    m[..4].copy_from_slice(&[0xFE, b'S', b'M', b'B']);
    m[4] = 64;
    m[12..14].copy_from_slice(&command.to_le_bytes());
    m[24..32].copy_from_slice(&message_id.to_le_bytes());
    m[40..48].copy_from_slice(&0x0000_1000_0000_0025u64.to_le_bytes());
    for (i, b) in m[SMB2_HEADER_SIZE..].iter_mut().enumerate() {
        *b = i as u8;
    }
    m
}

#[test]
fn sign_verify_round_trip_every_algorithm_role_and_cancel() {
    let key = arr::<16>("000102030405060708090a0b0c0d0e0f");
    for alg in ALGORITHMS {
        for role in [Role::Client, Role::Server] {
            for cancel in [false, true] {
                for body_len in [0, 1, 4, 100] {
                    let original = sample_message(if cancel { 12 } else { 9 }, 7, body_len);
                    let mut m = original.clone();
                    sign(alg, &key, &mut m, role, cancel).unwrap();
                    verify(alg, &key, &m, role, cancel).unwrap();
                    // Only the flag and the signature changed.
                    assert_eq!(m[..16], original[..16]);
                    assert_eq!(m[20..48], original[20..48]);
                    assert_eq!(m[64..], original[64..]);
                    for bit in 0..m.len() * 8 {
                        assert!(verify(alg, &key, &flip(&m, bit), role, cancel).is_err(), "{alg:?} {role:?} {cancel} bit {bit}");
                    }
                    if alg == SigningAlgorithm::AesGmac {
                        assert!(verify(alg, &key, &m, role.peer(), cancel).is_err());
                        assert!(verify(alg, &key, &m, role, !cancel).is_err());
                    }
                    for other in ALGORITHMS.into_iter().filter(|&a| a != alg) {
                        assert!(verify(other, &key, &m, role, cancel).is_err());
                    }
                    // Signing is idempotent: an existing signature is ignored.
                    let mut again = m.clone();
                    sign(alg, &key, &mut again, role, cancel).unwrap();
                    assert_eq!(again, m);
                }
            }
        }
    }
}

#[test]
fn verify_rejects_short_unsigned_and_foreign_messages() {
    let key = [7; 16];
    let mut m = sample_message(9, 1, 8);
    sign(SigningAlgorithm::AesCmac, &key, &mut m, Role::Server, false).unwrap();
    for alg in ALGORITHMS {
        for len in 0..SMB2_HEADER_SIZE {
            assert!(matches!(verify(alg, &key, &m[..len], Role::Server, false), Err(Error::Security(_))), "len {len}");
            let mut short = m[..len].to_vec();
            assert!(matches!(sign(alg, &key, &mut short, Role::Server, false), Err(Error::InvalidArgument(_))));
        }
        for len in SMB2_HEADER_SIZE..m.len() {
            assert!(verify(alg, &key, &m[..len], Role::Server, false).is_err(), "truncated to {len}");
        }
    }
    // Signed with the flag cleared afterwards: rejected even though the MAC would match without the flag.
    let mut unsigned = sample_message(9, 1, 8);
    sign(SigningAlgorithm::HmacSha256, &key, &mut unsigned, Role::Client, false).unwrap();
    unsigned[16] &= !0x08;
    assert!(matches!(
        verify(SigningAlgorithm::HmacSha256, &key, &unsigned, Role::Client, false),
        Err(Error::Security("message is not signed"))
    ));
    // A transform header is not an SMB2 header.
    let mut transform = m.clone();
    transform[0] = 0xFD;
    assert!(verify(SigningAlgorithm::AesCmac, &key, &transform, Role::Server, false).is_err());
    assert!(sign(SigningAlgorithm::AesCmac, &key, &mut transform, Role::Server, false).is_err());
}

#[test]
fn encrypt_decrypt_round_trip_every_cipher_and_direction() {
    let mut env = FixedEnvironment::new(42, SystemTime::UNIX_EPOCH);
    let session_key = hex("00112233445566778899aabbccddeeff");
    let mut preauth = PreauthHash::new();
    preauth.update(b"negotiate");
    for cipher in Cipher::ALL {
        let keys = SessionKeys::derive(Dialect::Smb311, &session_key, Some(&preauth), Some(cipher)).unwrap();
        // The client's encryption key is the server's decryption key and vice versa; the directions differ.
        assert_eq!(keys.sealing_key(Role::Client), keys.opening_key(Role::Server));
        assert_eq!(keys.sealing_key(Role::Server), keys.opening_key(Role::Client));
        assert_ne!(keys.sealing_key(Role::Client), keys.sealing_key(Role::Server));
        assert_eq!(keys.sealing_key(Role::Client).unwrap().as_bytes().len(), cipher.key_len());
        for sender in [Role::Client, Role::Server] {
            let mut nonces = NonceSequence::new(cipher, &mut env).unwrap();
            let seal = keys.sealing_key(sender).unwrap();
            let open = keys.opening_key(sender.peer()).unwrap();
            for body_len in [0, 1, 15, 16, 17, 1000] {
                let plaintext = sample_message(8, 3, body_len);
                let nonce = nonces.next().unwrap();
                let transform = encrypt(seal, &nonce, 0x1000_0000_0025, &plaintext).unwrap();
                assert_eq!(transform.len(), TRANSFORM_HEADER_SIZE + plaintext.len());
                assert_ne!(&transform[TRANSFORM_HEADER_SIZE..], plaintext.as_slice());
                assert_eq!(&transform[20..36], &nonce);
                assert_eq!(decrypt(open, &transform, 0x1000_0000_0025).unwrap(), plaintext);
                // The sender's own receive key cannot open it.
                assert!(matches!(decrypt(keys.opening_key(sender).unwrap(), &transform, 0x1000_0000_0025), Err(Error::Security(_))));
            }
        }
    }
}

#[test]
fn transform_header_checks() {
    let key = CipherKey::new(Cipher::Aes128Gcm, &[9; 16]).unwrap();
    let plaintext = sample_message(8, 1, 10);
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0, 0];
    let good = encrypt(&key, &nonce, 5, &plaintext).unwrap();
    let reencode = |f: &dyn Fn(&mut TransformHeader)| {
        let mut h = TransformHeader::decode(&good).unwrap();
        f(&mut h);
        [h.encode().as_slice(), &good[TRANSFORM_HEADER_SIZE..]].concat()
    };
    assert!(matches!(decrypt(&key, &reencode(&|h| h.original_message_size += 1), 5), Err(Error::Malformed(_))));
    assert!(matches!(decrypt(&key, &reencode(&|h| h.original_message_size -= 1), 5), Err(Error::Malformed(_))));
    assert!(matches!(decrypt(&key, &reencode(&|h| h.flags = 0), 5), Err(Error::Malformed(_))));
    assert!(matches!(decrypt(&key, &reencode(&|h| h.flags = 2), 5), Err(Error::Malformed(_))));
    assert!(matches!(decrypt(&key, &reencode(&|h| h.session_id = 6), 5), Err(Error::Security(_))));
    assert!(matches!(decrypt(&key, &reencode(&|h| h.session_id = 6), 6), Err(Error::Security(_))));
    assert!(matches!(decrypt(&key, &reencode(&|h| h.nonce[12] = 1), 5), Err(Error::Security(_))));
    let mut wrong_protocol = good.clone();
    wrong_protocol[0] = 0xFE;
    assert!(matches!(decrypt(&key, &wrong_protocol, 5), Err(Error::Malformed(_))));
    // Reserved is ignored by the codec but authenticated as part of the AAD.
    let mut reserved = good.clone();
    reserved[40] = 1;
    assert!(matches!(decrypt(&key, &reserved, 5), Err(Error::Security(_))));
    // Header only: OriginalMessageSize 0 with no payload is still rejected.
    let empty = TransformHeader { signature: [0; 16], nonce, original_message_size: 0, flags: 1, session_id: 5 }.encode();
    assert!(matches!(decrypt(&key, &empty, 5), Err(Error::Malformed(_))));
    assert!(decrypt(&key, &[], 5).is_err());
    assert!(TransformHeader::decode(&good[..51]).is_err());
    decrypt(&key, &good, 5).unwrap();
}

#[test]
fn decrypt_rejects_nested_or_non_smb2_payloads() {
    let key = CipherKey::new(Cipher::Aes256Ccm, &[3; 32]).unwrap();
    let nonce = [5; 16];
    for first in [[0xFD, b'S', b'M', b'B'], [0xFC, b'S', b'M', b'B'], [0, 0, 0, 0]] {
        let mut payload = sample_message(8, 1, 4);
        payload[..4].copy_from_slice(&first);
        let transform = encrypt(&key, &nonce, 1, &payload).unwrap();
        assert!(matches!(decrypt(&key, &transform, 1), Err(Error::Malformed(_))));
    }
}

#[test]
fn encrypt_argument_checks() {
    let gcm = CipherKey::new(Cipher::Aes256Gcm, &[1; 32]).unwrap();
    let ccm = CipherKey::new(Cipher::Aes128Ccm, &[1; 16]).unwrap();
    let message = sample_message(9, 2, 3);
    assert!(matches!(encrypt(&gcm, &[0; 16], 1, &[]), Err(Error::InvalidArgument(_))));
    let mut nonce = [0; 16];
    nonce[12] = 1;
    assert!(matches!(encrypt(&gcm, &nonce, 1, &message), Err(Error::InvalidArgument(_))));
    // CCM carries bytes 11..16 as given ([MS-SMB2] 2.2.41: SHOULD be zero), as Windows 8 does.
    let transform = encrypt(&ccm, &nonce, 1, &message).unwrap();
    assert_eq!(decrypt(&ccm, &transform, 1).unwrap(), message);
    for cipher in Cipher::ALL {
        assert!(CipherKey::new(cipher, &vec![0; cipher.key_len() + 1]).is_err());
        assert!(CipherKey::new(cipher, &vec![0; cipher.key_len() - 1]).is_err());
        assert!(CipherKey::new(cipher, &[]).is_err());
    }
}

#[test]
fn session_key_derivation_rules() {
    let preauth = PreauthHash::new();
    let key = [0x42; 16];
    // SMB 2.x: the signing key is the session key itself, without application or encryption keys.
    for dialect in [Dialect::Smb202, Dialect::Smb210] {
        let keys = SessionKeys::derive(dialect, &key, None, None).unwrap();
        assert_eq!(keys.signing_key(), &key);
        assert_eq!(keys.application_key(), None);
        assert!(keys.sealing_key(Role::Client).is_none() && keys.opening_key(Role::Client).is_none());
        assert!(SessionKeys::derive(dialect, &key, Some(&preauth), None).is_err());
        assert!(SessionKeys::derive(dialect, &key, None, Some(Cipher::Aes128Ccm)).is_err());
    }
    for dialect in [Dialect::Smb300, Dialect::Smb302] {
        assert!(SessionKeys::derive(dialect, &key, Some(&preauth), None).is_err());
        for cipher in [Cipher::Aes128Gcm, Cipher::Aes256Ccm, Cipher::Aes256Gcm] {
            assert!(SessionKeys::derive(dialect, &key, None, Some(cipher)).is_err());
        }
        let keys = SessionKeys::derive(dialect, &key, None, None).unwrap();
        assert_ne!(keys.signing_key(), &key);
        assert!(keys.application_key().is_some() && keys.sealing_key(Role::Server).is_none());
    }
    assert!(SessionKeys::derive(Dialect::Smb311, &key, None, None).is_err());
    for dialect in Dialect::ALL {
        assert!(matches!(SessionKeys::derive(dialect, &[], Some(&preauth), None), Err(Error::InvalidArgument(_))));
    }
    // Session.SessionKey is right-padded with zeros to 16 bytes and truncated to 16 bytes ([MS-SMB2] 3.2.5.3.1).
    for dialect in Dialect::ALL {
        let p = dialect.eq(&Dialect::Smb311).then_some(&preauth);
        let short = SessionKeys::derive(dialect, &[1, 2, 3], p, None).unwrap();
        let padded = SessionKeys::derive(dialect, &[1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], p, None).unwrap();
        let long = SessionKeys::derive(dialect, &[[1, 2, 3].as_slice(), &[0; 13], &[9; 16]].concat(), p, None).unwrap();
        assert_eq!(short.signing_key(), padded.signing_key());
        assert_eq!(long.signing_key(), padded.signing_key());
    }
}

#[test]
fn kdf_layout_and_lengths() {
    // The derived bytes for L = 128 are not a prefix of L = 256 because L is part of the PRF input.
    let (mut a, mut b) = ([0; 16], [0; 32]);
    kdf(b"key", b"label\0", b"ctx", &mut a).unwrap();
    kdf(b"key", b"label\0", b"ctx", &mut b).unwrap();
    assert_ne!(a, b[..16]);
    // Block i = HMAC(key, [i] ‖ label ‖ 0x00 ‖ context ‖ [L]) for each 32-byte block.
    let mut long = [0; 40];
    kdf(b"key", b"L", b"C", &mut long).unwrap();
    let block = |i: u32| hmac_sha256_128(b"key", &[&i.to_be_bytes(), b"L", &[0], b"C", &320u32.to_be_bytes()]).unwrap();
    assert_eq!(long[..16], block(1));
    assert_eq!(long[32..], block(2)[..8]);
    kdf(b"", b"", b"", &mut []).unwrap();
}

#[test]
fn nonce_sequence_is_unique_and_exhausts() {
    let mut env = FixedEnvironment::new(7, SystemTime::UNIX_EPOCH);
    for cipher in Cipher::ALL {
        let n = cipher.nonce_len();
        let mut seq = NonceSequence::new(cipher, &mut env).unwrap();
        let mut seen = HashSet::new();
        let first = seq.next().unwrap();
        assert!(first[n..].iter().all(|&b| b == 0), "{cipher:?} zero padding");
        assert_eq!(first[n - 4..n], [0, 0, 0, 0]);
        assert!(seen.insert(first));
        for i in 1..10_000u32 {
            let nonce = seq.next().unwrap();
            assert_eq!(nonce[..n - 4], first[..n - 4], "fixed random prefix");
            assert_eq!(nonce[n - 4..n], i.to_le_bytes());
            assert!(nonce[n..].iter().all(|&b| b == 0));
            assert!(seen.insert(nonce), "duplicate nonce");
        }
        // Another sequence (another key) draws a different prefix.
        let other = NonceSequence::new(cipher, &mut env).unwrap().next().unwrap();
        assert_ne!(other[..n - 4], first[..n - 4]);

        let mut last = NonceSequence::with_counter(cipher, [0xAB; 8], u32::MAX - 1);
        assert_eq!(last.next().unwrap()[n - 4..n], (u32::MAX - 1).to_le_bytes());
        assert_eq!(last.next().unwrap()[n - 4..n], u32::MAX.to_le_bytes());
        assert!(matches!(last.next(), Err(Error::LimitExceeded(_))));
        assert!(matches!(last.next(), Err(Error::LimitExceeded(_))), "stays exhausted");
    }
}

#[test]
fn nonce_sequence_propagates_rng_failure() {
    struct NoRandom;
    impl crate::Environment for NoRandom {
        fn fill_random(&mut self, _: &mut [u8]) -> crate::Result<()> {
            Err(Error::Random)
        }
        fn now(&self) -> SystemTime {
            SystemTime::UNIX_EPOCH
        }
    }
    assert!(matches!(NonceSequence::new(Cipher::Aes128Gcm, &mut NoRandom), Err(Error::Random)));
}

#[test]
fn secrets_are_redacted_from_debug() {
    let h = &vectors::SMB311_GCM_SESSION;
    let keys = SessionKeys::derive(h.dialect, &hex(h.session_key), preauth_of(h).as_ref(), Some(Cipher::Aes256Gcm)).unwrap();
    let debug = format!("{keys:?}");
    assert!(debug.contains("redacted") && debug.contains("Aes256Gcm"), "{debug}");
    let secrets = [keys.signing_key().as_slice(), keys.application_key().unwrap(), keys.sealing_key(Role::Client).unwrap().as_bytes()];
    for secret in secrets {
        let lower: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        let decimal = format!("{secret:?}");
        assert!(
            !debug.contains(&lower)
                && !debug.to_uppercase().contains(&lower.to_uppercase())
                && !debug.contains(&decimal[1..decimal.len() - 1])
        );
    }
}

#[test]
fn wire_ids() {
    for alg in ALGORITHMS {
        assert_eq!(SigningAlgorithm::from_id(alg.id()), Some(alg));
    }
    assert_eq!(
        [0, 1, 2].map(SigningAlgorithm::from_id),
        [Some(SigningAlgorithm::HmacSha256), Some(SigningAlgorithm::AesCmac), Some(SigningAlgorithm::AesGmac)]
    );
    assert_eq!(SigningAlgorithm::from_id(3), None);
    assert_eq!(Cipher::ALL.map(Cipher::id), [1, 2, 3, 4]);
    for cipher in Cipher::ALL {
        assert_eq!(Cipher::from_id(cipher.id()), Some(cipher));
    }
    assert_eq!(Cipher::from_id(0), None);
    assert_eq!(Cipher::from_id(5), None);
    assert_eq!(Cipher::ALL.map(Cipher::key_len), [16, 16, 32, 32]);
    assert_eq!(Cipher::ALL.map(Cipher::nonce_len), [11, 12, 11, 12]);
    assert_eq!(SigningAlgorithm::default_for(Dialect::Smb210), SigningAlgorithm::HmacSha256);
    assert_eq!(SigningAlgorithm::default_for(Dialect::Smb302), SigningAlgorithm::AesCmac);
    assert_eq!(SigningAlgorithm::default_for(Dialect::Smb311), SigningAlgorithm::AesCmac);
}

#[test]
fn hash_and_mac_states_are_wiped_on_drop() {
    // Compile-time check that the `zeroize` features of hmac, sha2, md-5 and md4 (through digest) are enabled. `Hmac`
    // carries no marker of its own; its state is two hash cores (inner and outer, both keyed) plus a block buffer,
    // each of which wipes itself, as does the MAC output when read in place.
    use hmac::digest::block_api::{Buffer, CoreProxy};
    fn wiped<T: zeroize::ZeroizeOnDrop>() {}
    wiped::<<sha2::Sha256 as CoreProxy>::Core>();
    wiped::<<md5::Md5 as CoreProxy>::Core>();
    wiped::<Buffer<<sha2::Sha256 as CoreProxy>::Core>>();
    wiped::<Buffer<<md5::Md5 as CoreProxy>::Core>>();
    wiped::<hmac::digest::CtOutput<hmac::Hmac<sha2::Sha256>>>();
    wiped::<hmac::digest::CtOutput<hmac::Hmac<md5::Md5>>>();
    wiped::<sha2::Sha256>();
    wiped::<sha2::Sha512>();
    wiped::<md5::Md5>();
    wiped::<md4::Md4>();
}
