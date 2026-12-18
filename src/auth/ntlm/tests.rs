//! NTLM tests.
//!
//! Published vectors come from [MS-NLMP] 4.2.1 "Common Values" and 4.2.4 "NTLMv2 Authentication" (protocol
//! revision 38.0, 2026-11-10): <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4>
//! (PDF: <https://winprotocoldocs-bhdugrdyduf5h2e4.b02.azurefd.net/MS-NLMP/%5bMS-NLMP%5d.pdf>, pages 74 and 81-84).
//!
//! Values marked "independent" were computed outside Rust with a separate Python implementation written from
//! the specification text (pycryptodome for MD4/RC4, hashlib/hmac for MD5); that script first reproduces every
//! published 4.2.4 value above, then computes the outputs for our exact message layout
//! (`scripts/reference/ntlm_ref.py`).

use super::crypto::{compute_response, filetime, ntowfv2, rc4k, upcase_utf16le};
use super::messages::{
    AuthenticateMessage, AvPair, AvPairs, ChallengeMessage, NegotiateMessage, NtlmV2ClientChallenge, Version, av, flags,
};
use super::*;
use crate::auth::tests::{ScriptedEnv, hex};
use crate::codec::utf16le;
use std::time::{Duration, UNIX_EPOCH};

// ---- [MS-NLMP] 4.2.1 / 4.2.4 published values ------------------------------------------------------------

const USER: &str = "User";
const DOMAIN: &str = "Domain";
const PASSWORD: &str = "Password";
const SERVER_CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
const CLIENT_CHALLENGE: [u8; 8] = [0xaa; 8];
const RANDOM_SESSION_KEY: [u8; 16] = [0x55; 16];

/// 4.2.4.3 CHALLENGE_MESSAGE.
const CHALLENGE: &str =
    "4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef00000000000000002400240044000000060070170000000f5300650072007600
    6500720002000c0044006f006d00610069006e0001000c0053006500720076006500720000000000";

/// 4.2.4.3 AUTHENTICATE_MESSAGE.
const AUTHENTICATE: &str =
    "4e544c4d5353500003000000180018006c00000054005400840000000c000c00480000000800080054000000100010005c00000010001000d8000000358288e2
    0501280a0000000f44006f006d00610069006e00550073006500720043004f004d005000550054004500520086c35097ac9cec102554764a57cccc19aaaaaaaa
    aaaaaaaa68cd0ab851e51c96aabc927bebef6a1c01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e00
    01000c005300650072007600650072000000000000000000c5dad2544fc9799094ce1ce90bc9d03e";

fn published_av_pairs() -> AvPairs {
    AvPairs(vec![
        AvPair { id: av::NB_DOMAIN_NAME, value: utf16le("Domain") },
        AvPair { id: av::NB_COMPUTER_NAME, value: utf16le("Server") },
    ])
}

#[test]
fn ntowfv2_published() {
    // 4.2.4.1.1
    assert_eq!(*ntowfv2(PASSWORD, USER, DOMAIN), hex("0c868a403bfd7a93a3001ef22ef02e3f")[..]);
}

#[test]
fn ntlmv2_responses_published() {
    let key = ntowfv2(PASSWORD, USER, DOMAIN);
    let r = compute_response(&key, &SERVER_CHALLENGE, &CLIENT_CHALLENGE, 0, &published_av_pairs()).unwrap();
    // 4.2.4.2.2 NTProofStr, 4.2.4.1.3 temp (from the AUTHENTICATE message, where the 4.2.4.1.3 dump is truncated)
    assert_eq!(r.nt_proof(), &hex("68cd0ab851e51c96aabc927bebef6a1c")[..]);
    let auth = hex(AUTHENTICATE);
    assert_eq!(r.nt_response, auth[0x84..0x84 + 0x54]);
    // 4.2.4.2.1 LMv2
    assert_eq!(r.lm_response, hex("86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"));
    // 4.2.4.1.2 SessionBaseKey (= KeyExchangeKey for NTLMv2)
    assert_eq!(*r.session_base_key, hex("8de40ccadbc14a82f15cb0ad0de95ca3")[..]);
    // 4.2.4.2.3 encrypted session key
    assert_eq!(*rc4k(&r.session_base_key, &RANDOM_SESSION_KEY), hex("c5dad2544fc9799094ce1ce90bc9d03e")[..]);
}

#[test]
fn challenge_message_published_round_trip() {
    let bytes = hex(CHALLENGE);
    let m = ChallengeMessage::decode(&bytes).unwrap();
    assert_eq!(m.flags, 0xe28a_8233);
    assert_eq!(m.server_challenge, SERVER_CHALLENGE);
    assert_eq!(m.target_name, utf16le("Server"));
    assert_eq!(m.target_info, Some(published_av_pairs()));
    assert_eq!(m.version, Some(Version { major: 6, minor: 0, build: 6000, revision: 15 }));
    assert_eq!(m.encode().unwrap(), bytes);
}

#[test]
fn authenticate_message_published_round_trip() {
    let bytes = hex(AUTHENTICATE);
    let m = AuthenticateMessage::decode(&bytes).unwrap();
    assert_eq!(m.flags, 0xe288_8235);
    assert_eq!((m.domain.as_str(), m.user.as_str(), m.workstation.as_str()), (DOMAIN, USER, "COMPUTER"));
    assert_eq!(m.mic, None, "the published message has no MsvAvFlags and no MIC field");
    assert_eq!(m.version, Some(Version { major: 5, minor: 1, build: 2600, revision: 15 }));
    assert_eq!(m.encrypted_session_key, hex("c5dad2544fc9799094ce1ce90bc9d03e"));
    assert_eq!(m.encode().unwrap(), bytes);
}

fn published_server(require_mic: bool) -> NtlmServer {
    let target = ServerTargetInfo {
        nb_domain_name: DOMAIN.into(),
        nb_computer_name: "Server".into(),
        dns_domain_name: None,
        dns_computer_name: None,
        timestamp: false,
    };
    let mut server = NtlmServer::new(target, vec![Credentials::new(USER, PASSWORD).with_domain(DOMAIN)]).with_require_mic(require_mic);
    server.pending =
        Some(Pending { negotiate: Vec::new(), challenge: hex(CHALLENGE), server_challenge: SERVER_CHALLENGE, flags: 0xe28a_8233 });
    server
}

#[test]
fn server_accepts_published_authenticate() {
    let (session, user) = published_server(false).authenticate(&hex(AUTHENTICATE)).unwrap();
    assert_eq!(session.session_key(), &RANDOM_SESSION_KEY, "decrypted ExportedSessionKey");
    assert_eq!((user.user.as_str(), user.domain.as_str(), user.mic_present), (USER, DOMAIN, false));
    assert!(matches!(published_server(true).authenticate(&hex(AUTHENTICATE)), Err(Error::Auth(_))), "MIC required by default");
}

#[test]
fn signing_and_sealing_keys_published() {
    // 4.2.4.4: SIGNKEY / SEALKEY for the client-to-server direction.
    let session = NtlmSession::new(Zeroizing::new(RANDOM_SESSION_KEY), 0xe288_8235, Role::Client);
    let (sign, seal) = session.keys_for_test();
    assert_eq!(sign, hex("4788dc861b4782f35d43fd98fe1a2d39")[..]);
    assert_eq!(seal, hex("59f600973cc4960a25480a7c196e4c58")[..]);
}

#[test]
fn gss_wrap_example_published() {
    // 4.2.4.4 GSS_WrapEx: data is sealed with the client handle, then the checksum is sealed with the same
    // handle; this pins both the MAC computation and the shared RC4 state.
    let mut session = NtlmSession::new(Zeroizing::new(RANDOM_SESSION_KEY), 0xe288_8235, Role::Client);
    let plaintext = utf16le("Plaintext");
    let mut sealed = plaintext.clone();
    session.seal_for_test(&mut sealed);
    assert_eq!(sealed, hex("54e50165bf1936dc996020c1811b0f06fb5f"));
    assert_eq!(session.sign(&plaintext).unwrap(), hex("010000007fb38ec5c55d497600000000")[..]);
}

// ---- Our client against independently computed values ------------------------------------------------------

/// The deterministic exchange used by the independent Python reference: the published CHALLENGE, client
/// challenge 0xaa.., ExportedSessionKey 0x55.., clock 2023-11-14T22:13:20Z (1 700 000 000 s after the epoch).
pub(crate) fn reference_env() -> ScriptedEnv {
    ScriptedEnv::new(&[&CLIENT_CHALLENGE, &RANDOM_SESSION_KEY], UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}

pub(crate) fn reference_credentials() -> Credentials {
    Credentials::new(USER, PASSWORD).with_domain(DOMAIN).with_workstation("COMPUTER")
}

/// Independent: NEGOTIATE_MESSAGE with flags 0xe2888235 and version 10.0.20348 rev 15.
pub(crate) const REF_NEGOTIATE: &str = "4e544c4d5353500001000000358288e2000000002800000000000000280000000a007c4f0000000f";
/// Independent: our AUTHENTICATE_MESSAGE for the reference exchange, including the MIC.
pub(crate) const REF_AUTHENTICATE: &str = "4e544c4d5353500003000000180018007c0000008a008a00940000000c000c0058000000
    0800080064000000100010006c000000100010001e010000318288e20a007c4f0000000f8ce5d2626610a15e48d413da24adda55
    44006f006d00610069006e00550073006500720043004f004d005000550054004500520086c35097ac9cec102554764a57cccc19
    aaaaaaaaaaaaaaaaf9963cd5b9cb67a65fe8fd755364b287010100000000000000006dc64717da01aaaaaaaaaaaaaaaa00000000
    02000c0044006f006d00610069006e0001000c0053006500720076006500720006000400020000000a0010000000000000000000
    00000000000000000900160063006900660073002f005300650072007600650072000000000000000000b91cca2fa7871bb02ceba3
    b14cda0b42";

#[test]
fn client_messages_match_independent_reference() {
    let mut client = NtlmClient::new(reference_credentials(), "cifs/Server");
    let negotiate = client.negotiate();
    assert_eq!(negotiate, hex(REF_NEGOTIATE));
    let (authenticate, session) = client.authenticate(&hex(CHALLENGE), &mut reference_env()).unwrap();
    assert_eq!(authenticate, hex(REF_AUTHENTICATE));
    assert_eq!(&authenticate[72..88], &hex("8ce5d2626610a15e48d413da24adda55")[..], "MIC");
    assert_eq!(session.session_key(), &RANDOM_SESSION_KEY);

    // The server side accepts it, MIC included.
    let mut server = published_server(true);
    server.pending.as_mut().unwrap().negotiate = negotiate;
    let (server_session, user) = server.authenticate(&authenticate).unwrap();
    assert!(user.mic_present);
    assert_eq!(server_session.session_key(), &RANDOM_SESSION_KEY);
}

#[test]
fn sequence_numbers_and_rc4_match_independent_reference() {
    // Independent: after the mechListMIC (seq 0, RC4 handle restored), "hello" signed with seq 1 and 2.
    let mut session = NtlmSession::new(Zeroizing::new(RANDOM_SESSION_KEY), 0xe288_8231, Role::Client);
    assert_eq!(session.sign_mech_list(&hex("300c060a2b06010401823702020a")).unwrap(), hex("0100000022a3984fefbb9c3200000000")[..]);
    assert_eq!(session.sign(b"hello").unwrap(), hex("010000004ebfb60188f290fe01000000")[..]);
    assert_eq!(session.sign(b"hello").unwrap(), hex("01000000110c1d318f6252f502000000")[..]);
}

#[test]
fn unicode_ntowfv2_matches_independent_reference() {
    assert_eq!(*ntowfv2("pässwörd用户", "Ünïcödé", "用户域"), hex("b980ee23efed90d4274d690795b7de33")[..]);
    assert_eq!(upcase_utf16le("Ünïcödé"), hex("dc004e00cf004300d6004400c900"));
}

#[test]
fn uppercase_is_one_to_one() {
    // ß has no single-character uppercase: it is kept, never expanded to "SS".
    assert_eq!(upcase_utf16le("straße"), utf16le("STRAßE"));
    // Surrogate pairs are left untouched; 1:1 mappings outside ASCII apply.
    assert_eq!(upcase_utf16le("𝄞ǆ"), utf16le("𝄞Ǆ"));
    assert_eq!(upcase_utf16le("用户"), utf16le("用户"));
    // The domain is not upper-cased.
    assert_ne!(*ntowfv2("p", "u", "dom"), *ntowfv2("p", "u", "DOM"));
    assert_eq!(*ntowfv2("p", "user", "d"), *ntowfv2("p", "USER", "d"));
}

#[test]
fn filetime_conversion() {
    assert_eq!(filetime(UNIX_EPOCH).unwrap(), 116_444_736_000_000_000);
    assert_eq!(filetime(UNIX_EPOCH + Duration::from_secs(1_700_000_000)).unwrap(), 133_444_736_000_000_000);
    assert!(filetime(UNIX_EPOCH - Duration::from_secs(1)).is_err());
}

// ---- Client policy ------------------------------------------------------------------------------------------

fn client_result(challenge: &[u8]) -> Result<(Vec<u8>, NtlmSession)> {
    let mut client = NtlmClient::new(reference_credentials(), "cifs/Server");
    client.negotiate();
    client.authenticate(challenge, &mut reference_env())
}

fn challenge_with(f: impl FnOnce(&mut ChallengeMessage)) -> Vec<u8> {
    let mut m = ChallengeMessage::decode(&hex(CHALLENGE)).unwrap();
    f(&mut m);
    m.encode().unwrap()
}

#[test]
fn client_refuses_weak_or_incomplete_challenges() {
    for flag in [flags::UNICODE, flags::EXTENDED_SESSIONSECURITY, flags::TARGET_INFO, flags::SIGN, flags::NEGOTIATE_128] {
        let c = challenge_with(|m| m.flags &= !flag);
        assert!(client_result(&c).is_err(), "flag {flag:#x} missing");
    }
    // An NTLMv1-only answer: no extended session security, no target info.
    let v1 = challenge_with(|m| {
        m.flags = flags::UNICODE | flags::NTLM | flags::SIGN | flags::NEGOTIATE_128;
        m.target_info = None;
    });
    assert!(matches!(client_result(&v1), Err(Error::Security(_))));
    for id in [av::NB_COMPUTER_NAME, av::NB_DOMAIN_NAME] {
        let c = challenge_with(|m| m.target_info.as_mut().unwrap().0.retain(|p| p.id != id));
        assert!(matches!(client_result(&c), Err(Error::Auth(_))), "AV pair {id} missing");
    }
    assert!(client_result(&hex(CHALLENGE)).is_ok());
}

#[test]
fn client_refuses_anonymous_and_out_of_order_use() {
    let mut client = NtlmClient::new(Credentials::new("", ""), "cifs/Server");
    client.negotiate();
    assert!(matches!(client.authenticate(&hex(CHALLENGE), &mut reference_env()), Err(Error::Unsupported(_))));
    let mut client = NtlmClient::new(reference_credentials(), "cifs/Server");
    assert!(matches!(client.authenticate(&hex(CHALLENGE), &mut reference_env()), Err(Error::InvalidArgument(_))));
    client.negotiate();
    client.authenticate(&hex(CHALLENGE), &mut reference_env()).unwrap();
    assert!(client.authenticate(&hex(CHALLENGE), &mut reference_env()).is_err(), "single use");
}

#[test]
fn client_sets_av_pairs_and_uses_server_timestamp() {
    let ts = 0x01d9_0000_1234_5678u64;
    let c = challenge_with(|m| {
        let info = m.target_info.as_mut().unwrap();
        info.set(av::TIMESTAMP, ts.to_le_bytes().to_vec());
        info.set(av::FLAGS, 1u32.to_le_bytes().to_vec());
        info.set(av::TARGET_NAME, utf16le("bogus"));
    });
    let (bytes, _) = client_result(&c).unwrap();
    let m = AuthenticateMessage::decode(&bytes).unwrap();
    assert_eq!(m.lm_response, [0; 24], "Z(24) LM response with a server timestamp");
    let temp = NtlmV2ClientChallenge::decode(&m.nt_response[16..]).unwrap();
    assert_eq!(temp.timestamp, ts);
    assert_eq!(temp.client_challenge, CLIENT_CHALLENGE);
    assert_eq!(temp.av_pairs.flags(), Some(1 | av::FLAG_MIC_PRESENT), "server flags kept, MIC bit added");
    assert_eq!(temp.av_pairs.get(av::TARGET_NAME), Some(&utf16le("cifs/Server")[..]), "replaced, not duplicated");
    assert_eq!(temp.av_pairs.get(av::CHANNEL_BINDINGS), Some(&[0u8; 16][..]));
    assert_eq!(temp.av_pairs.0.len(), 6);
    assert!(m.mic.is_some());
}

#[test]
fn client_without_key_exchange_uses_key_exchange_key() {
    let c = challenge_with(|m| m.flags &= !flags::KEY_EXCH);
    let (bytes, session) = client_result(&c).unwrap();
    let m = AuthenticateMessage::decode(&bytes).unwrap();
    assert!(m.encrypted_session_key.is_empty());
    assert_eq!(m.flags & flags::KEY_EXCH, 0);
    let key = ntowfv2(PASSWORD, USER, DOMAIN);
    let proof = &m.nt_response[..16];
    assert_eq!(session.session_key(), &super::crypto::hmac_md5(&key[..], &[proof]), "SessionBaseKey");
}

// ---- Malformed input ----------------------------------------------------------------------------------------

#[test]
fn challenge_truncated_at_every_offset() {
    let bytes = hex(CHALLENGE);
    for len in 0..bytes.len() {
        assert!(ChallengeMessage::decode(&bytes[..len]).is_err(), "length {len}");
        assert!(client_result(&bytes[..len]).is_err(), "length {len}");
    }
}

#[test]
fn authenticate_truncated_at_every_offset() {
    for message in [hex(AUTHENTICATE), hex(REF_AUTHENTICATE)] {
        for len in 0..message.len() {
            assert!(AuthenticateMessage::decode(&message[..len]).is_err(), "length {len}");
            assert!(published_server(false).authenticate(&message[..len]).is_err(), "length {len}");
        }
    }
}

#[test]
fn negotiate_round_trip_and_truncation() {
    let bytes = hex(REF_NEGOTIATE);
    let m = NegotiateMessage::decode(&bytes).unwrap();
    assert_eq!((m.flags, m.version), (CLIENT_FLAGS, Some(Version::CURRENT)));
    assert_eq!(m.encode().unwrap(), bytes);
    for len in 0..bytes.len() {
        assert!(NegotiateMessage::decode(&bytes[..len]).is_err(), "length {len}");
    }
}

#[test]
fn challenge_offsets_and_lengths_are_bounded() {
    let base = hex(CHALLENGE);
    let patched = |at: usize, value: &[u8]| {
        let mut b = base.clone();
        b[at..at + value.len()].copy_from_slice(value);
        b
    };
    // TargetInfo offset past the end, at u32::MAX, inside the header; length past the end.
    for bad in [
        patched(44, &0x69u32.to_le_bytes()),
        patched(44, &u32::MAX.to_le_bytes()),
        patched(44, &0x10u32.to_le_bytes()),
        patched(40, &[0x25, 0x00]),
        patched(16, &0xffu32.to_le_bytes()),
        patched(12, &[0xff, 0xff]),
        patched(0, b"NTLMSSQ\0"),
        patched(8, &3u32.to_le_bytes()),
    ] {
        assert!(ChallengeMessage::decode(&bad).is_err());
    }
}

#[test]
fn av_pair_list_validation() {
    let encode = |pairs: &[(u16, &[u8])], eol: bool| {
        let mut out = Vec::new();
        for (id, v) in pairs {
            out.extend(id.to_le_bytes());
            out.extend((v.len() as u16).to_le_bytes());
            out.extend(*v);
        }
        if eol {
            out.extend([0, 0, 0, 0]);
        }
        out
    };
    let ok = encode(&[(1, b"a\0"), (2, b"b\0")], true);
    assert_eq!(AvPairs::decode(&ok).unwrap().0.len(), 2);
    let mut trailing = ok.clone();
    trailing.extend([0xde, 0xad]);
    assert!(AvPairs::decode(&trailing).is_ok(), "padding after MsvAvEOL is ignored");
    assert!(AvPairs::decode(&encode(&[(1, b"a\0")], false)).is_err(), "no MsvAvEOL");
    assert!(AvPairs::decode(&encode(&[(1, b"a\0"), (1, b"b\0")], true)).is_err(), "duplicate");
    assert!(AvPairs::decode(&encode(&[(av::FLAGS, &[0; 3])], true)).is_err(), "MsvAvFlags size");
    assert!(AvPairs::decode(&encode(&[(av::TIMESTAMP, &[0; 4])], true)).is_err(), "MsvAvTimestamp size");
    assert!(AvPairs::decode(&encode(&[(av::CHANNEL_BINDINGS, &[0; 15])], true)).is_err(), "channel bindings size");
    assert!(AvPairs::decode(&[0, 0, 1, 0, 0]).is_err(), "MsvAvEOL with a value");
    assert!(AvPairs::decode(&[1, 0, 0xff, 0xff, 0, 0]).is_err(), "AvLen past the end");
    let many: Vec<(u16, &[u8])> = (100..100 + AvPairs::MAX_PAIRS as u16 + 1).map(|id| (id, &b""[..])).collect();
    assert!(AvPairs::decode(&encode(&many, true)).is_err(), "too many pairs");
    assert!(AvPairs::decode(&encode(&many[..AvPairs::MAX_PAIRS], true)).is_ok());
    // A duplicate in a CHALLENGE is refused end to end.
    let mut c = ChallengeMessage::decode(&hex(CHALLENGE)).unwrap();
    c.target_info.as_mut().unwrap().0.push(AvPair { id: av::NB_COMPUTER_NAME, value: utf16le("Evil") });
    assert!(client_result(&c.encode().unwrap()).is_err());
}

#[test]
fn authenticate_payload_may_not_overlap_mic() {
    // Point the domain field into the MIC area (offset 80 < 88).
    let mut bytes = hex(REF_AUTHENTICATE);
    bytes[32..36].copy_from_slice(&80u32.to_le_bytes());
    assert!(AuthenticateMessage::decode(&bytes).is_err());
}

#[test]
fn ntlmv2_client_challenge_validation() {
    let temp = NtlmV2ClientChallenge { timestamp: 7, client_challenge: [1; 8], av_pairs: published_av_pairs() }.encode().unwrap();
    assert_eq!(NtlmV2ClientChallenge::decode(&temp).unwrap().timestamp, 7);
    let mut bad = temp.clone();
    bad[0] = 2;
    assert!(NtlmV2ClientChallenge::decode(&bad).is_err());
    for len in 0..temp.len() - 4 {
        assert!(NtlmV2ClientChallenge::decode(&temp[..len]).is_err(), "length {len}");
    }
}

// ---- Server policy ------------------------------------------------------------------------------------------

#[test]
fn server_refuses_anonymous_and_ntlmv1() {
    let mut m = AuthenticateMessage::decode(&hex(AUTHENTICATE)).unwrap();
    m.user.clear();
    assert!(matches!(published_server(false).authenticate(&m.encode().unwrap()), Err(Error::Auth(_))));
    let mut m = AuthenticateMessage::decode(&hex(AUTHENTICATE)).unwrap();
    m.nt_response.truncate(24);
    assert!(matches!(published_server(false).authenticate(&m.encode().unwrap()), Err(Error::Auth(_))));
    let mut m = AuthenticateMessage::decode(&hex(AUTHENTICATE)).unwrap();
    m.flags &= !flags::EXTENDED_SESSIONSECURITY;
    assert!(published_server(false).authenticate(&m.encode().unwrap()).is_err());
}

#[test]
fn server_detects_wrong_password_and_tampering() {
    let mut server = published_server(false);
    server.accounts = vec![Credentials::new(USER, "wrong").with_domain(DOMAIN)];
    assert!(matches!(server.authenticate(&hex(AUTHENTICATE)), Err(Error::Auth(_))));
    let mut server = published_server(false);
    server.accounts = vec![Credentials::new("someone", PASSWORD).with_domain(DOMAIN)];
    assert!(matches!(server.authenticate(&hex(AUTHENTICATE)), Err(Error::Auth(_))));
    // Flipping any byte of the NTLMv2 response breaks NTProofStr.
    let mut bytes = hex(AUTHENTICATE);
    bytes[0xb0] ^= 1;
    assert!(published_server(false).authenticate(&bytes).is_err());
    // A wrong-length encrypted session key under KEY_EXCH is refused.
    let mut m = AuthenticateMessage::decode(&hex(AUTHENTICATE)).unwrap();
    m.encrypted_session_key.pop();
    assert!(matches!(published_server(false).authenticate(&m.encode().unwrap()), Err(Error::Malformed(_))));
    assert!(matches!(
        NtlmServer::new(published_server(false).target, vec![]).authenticate(&hex(AUTHENTICATE)),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn server_verifies_the_mic() {
    let mut client = NtlmClient::new(reference_credentials(), "cifs/Server");
    let negotiate = client.negotiate();
    let (mut bytes, _) = client.authenticate(&hex(CHALLENGE), &mut reference_env()).unwrap();
    bytes[AuthenticateMessage::MIC_OFFSET] ^= 0x80;
    let mut server = published_server(false);
    server.pending.as_mut().unwrap().negotiate = negotiate;
    assert!(matches!(server.authenticate(&bytes), Err(Error::Auth(_))), "MIC is checked even when not required");
}

// ---- Session security -------------------------------------------------------------------------------------

fn session_pair(negotiated: u32) -> (NtlmSession, NtlmSession) {
    let key = [0x3c; 16];
    (NtlmSession::new(Zeroizing::new(key), negotiated, Role::Client), NtlmSession::new(Zeroizing::new(key), negotiated, Role::Server))
}

#[test]
fn gss_sign_verify_both_directions() {
    for negotiated in [CLIENT_FLAGS, CLIENT_FLAGS & !flags::KEY_EXCH] {
        let (mut client, mut server) = session_pair(negotiated);
        for i in 0..5u8 {
            let s = client.sign(&[i; 10]).unwrap();
            server.verify(&[i; 10], &s).unwrap();
            let s = server.sign(&[i; 3]).unwrap();
            client.verify(&[i; 3], &s).unwrap();
        }
        assert_eq!(client.role(), Role::Client);
    }
}

#[test]
fn gss_verify_rejects_replay_reorder_and_tampering() {
    for negotiated in [CLIENT_FLAGS, CLIENT_FLAGS & !flags::KEY_EXCH] {
        // Replay.
        let (mut client, mut server) = session_pair(negotiated);
        let s0 = client.sign(b"one").unwrap();
        server.verify(b"one", &s0).unwrap();
        assert!(server.verify(b"one", &s0).is_err());
        assert!(server.verify(b"two", &client.sign(b"two").unwrap()).is_err(), "poisoned after a failure");

        // Reorder.
        let (mut client, mut server) = session_pair(negotiated);
        let _s0 = client.sign(b"one").unwrap();
        let s1 = client.sign(b"two").unwrap();
        assert!(server.verify(b"two", &s1).is_err());

        // Tampered message, signature, and wrong direction (a client signature reflected back to the client).
        let (mut client, mut server) = session_pair(negotiated);
        let s0 = client.sign(b"one").unwrap();
        assert!(server.verify(b"onE", &s0).is_err());
        let (mut client, _) = session_pair(negotiated);
        let s0 = client.sign(b"one").unwrap();
        assert!(client.verify(b"one", &s0).is_err(), "reflection");
        let (mut client, mut server) = session_pair(negotiated);
        let mut s0 = client.sign(b"one").unwrap();
        s0[0] = 2;
        assert!(server.verify(b"one", &s0).is_err(), "version");
        assert!(session_pair(negotiated).1.verify(b"one", &s0[..15]).is_err(), "short signature");
    }
}

#[test]
fn mech_list_mic_preserves_rc4_state() {
    let (mut client, mut server) = session_pair(CLIENT_FLAGS);
    let (mut plain_client, _) = session_pair(CLIENT_FLAGS);
    let mic = client.sign_mech_list(b"mechs").unwrap();
    server.verify_mech_list(b"mechs", &mic).unwrap();
    // RC4 state unchanged by the mechListMIC: the checksum of the next message is sealed with the keystream a
    // fresh context would use first, while the sequence number moved on to 1.
    let next = client.sign(b"app").unwrap();
    server.verify(b"app", &next).unwrap();
    plain_client.set_outgoing_seq_for_test(1);
    assert_eq!(plain_client.sign(b"app").unwrap(), next);
}

#[test]
fn session_debug_has_no_secrets() {
    let key = [0xa7; 16];
    let session = NtlmSession::new(Zeroizing::new(key), CLIENT_FLAGS, Role::Client);
    let debug = format!("{session:?}");
    assert!(!debug.contains("167"), "{debug}");
    assert!(!debug.to_lowercase().contains("a7a7"), "{debug}");
    let (sign, seal) = session.keys_for_test();
    for secret in [sign, seal] {
        assert!(!debug.contains(&format!("{secret:?}")[1..8]));
    }
    let client = NtlmClient::new(Credentials::new("u", "hunter2-secret"), "cifs/x");
    assert!(!format!("{client:?}").contains("hunter2"));
    let server = published_server(true);
    assert!(!format!("{server:?}").contains(PASSWORD));
}
