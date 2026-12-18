//! SPNEGO and end-to-end authenticator tests.
//!
//! TOKEN1..TOKEN4 are independent values: they were produced by a separate Python implementation (its own DER
//! encoder and NTLMv2 code written from [MS-NLMP] / [RFC 4178], pycryptodome for MD4/RC4) for the reference
//! exchange of `ntlm::tests` (the [MS-NLMP] 4.2.4 CHALLENGE, User/Domain/Password, client challenge 0xaa..,
//! ExportedSessionKey 0x55.., clock 1 700 000 000 s after the Unix epoch). That script
//! (`scripts/reference/ntlm_ref.py`) reproduces every published [MS-NLMP] 4.2.4 value before computing these.
//!
//! PUBLISHED_INIT2 is the NegTokenInit2 example of [MS-SPNG] 4 "Protocol Examples" (revision of 2026-10-26),
//! <https://winprotocoldocs-bhdugrdyduf5h2e4.b02.azurefd.net/MS-SPNG/%5bMS-SPNG%5d.pdf>, page 25.

use super::ntlm::messages::{ChallengeMessage, flags};
use super::ntlm::tests::{reference_credentials, reference_env};
use super::ntlm::{NtlmServer, ServerTargetInfo};
use super::spnego::{MAX_MECH_TYPES, MechTypeList, NTLMSSP_OID, NegState, NegTokenInit, NegTokenResp, SPNEGO_OID};
use super::*;
use crate::env::FixedEnvironment;
use std::collections::VecDeque;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Decode hex, ignoring whitespace.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
}

/// Environment returning scripted random bytes (then failing) and a fixed clock.
#[derive(Debug)]
pub(crate) struct ScriptedEnv {
    bytes: VecDeque<u8>,
    now: SystemTime,
}

impl ScriptedEnv {
    pub(crate) fn new(chunks: &[&[u8]], now: SystemTime) -> Self {
        Self { bytes: chunks.iter().flat_map(|c| c.iter().copied()).collect(), now }
    }
}

impl Environment for ScriptedEnv {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        if buf.len() > self.bytes.len() {
            return Err(Error::Random);
        }
        buf.iter_mut().for_each(|b| *b = self.bytes.pop_front().unwrap());
        Ok(())
    }

    fn now(&self) -> SystemTime {
        self.now
    }
}

const TOKEN1: &str = "604806062b0601050502a03e303ca00e300c060a2b06010401823702020aa22a04284e544c4d5353500001000000358288e2
    000000002800000000000000280000000a007c4f0000000f";
const TOKEN2: &str = "a18181307fa0030a0101a10c060a2b06010401823702020aa26a04684e544c4d53535000020000000c000c00380000003382
    8ae20123456789abcdef00000000000000002400240044000000060070170000000f53006500720076006500720002000c0044
    006f006d00610069006e0001000c0053006500720076006500720000000000";
const TOKEN3: &str = "a182014e3082014aa28201320482012e4e544c4d5353500003000000180018007c0000008a008a00940000000c000c005800
    00000800080064000000100010006c000000100010001e010000318288e20a007c4f0000000f8ce5d2626610a15e48d413da24
    adda5544006f006d00610069006e00550073006500720043004f004d005000550054004500520086c35097ac9cec102554764a
    57cccc19aaaaaaaaaaaaaaaaf9963cd5b9cb67a65fe8fd755364b287010100000000000000006dc64717da01aaaaaaaaaaaaaa
    aa0000000002000c0044006f006d00610069006e0001000c0053006500720076006500720006000400020000000a0010000000
    00000000000000000000000000000900160063006900660073002f005300650072007600650072000000000000000000b91cca
    2fa7871bb02ceba3b14cda0b42a31204100100000022a3984fefbb9c3200000000";
const TOKEN4: &str = "a11b3019a0030a0100a3120410010000007dd6da05648a73ae00000000";

const PUBLISHED_INIT2: &str = "
    60 82 01 5d 06 06 2b 06 01 05 05 02 a0 82 01 51 30 82 01 4d a0 1a 30 18 06 0a 2b 06 01 04 01 82
    37 02 02 1e 06 0a 2b 06 01 04 01 82 37 02 02 0a a2 82 01 01 04 81 fe 4e 45 47 4f 45 58 54 53 01
    00 00 00 00 00 00 00 60 00 00 00 70 00 00 00 cf fa 11 76 5e 12 59 9a 34 7d 76 68 52 bf ce 70 97
    45 87 10 bb 82 42 b4 c7 df ba d2 da 89 7a a3 11 a7 d8 68 46 34 30 95 25 62 dc 13 c5 54 f2 01 00
    00 00 00 00 00 00 00 60 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 5c 33 53 0d ea f9 0d 4d b2
    ec 4a e3 78 6e c3 08 4e 45 47 4f 45 58 54 53 03 00 00 00 01 00 00 00 40 00 00 00 8e 00 00 00 cf
    fa 11 76 5e 12 59 9a 34 7d 76 68 52 bf ce 70 5c 33 53 0d ea f9 0d 4d b2 ec 4a e3 78 6e c3 08 40
    00 00 00 4e 00 00 00 30 4c a0 4a 30 48 30 2a 80 28 30 26 31 24 30 22 06 03 55 04 03 13 1b 58 4d
    4c 50 72 6f 76 69 64 65 72 20 49 6e 74 65 72 6d 65 64 69 61 74 65 20 43 41 30 1a 80 18 30 16 31
    14 30 12 06 03 55 04 03 13 0b 58 4d 4c 50 72 6f 76 69 64 65 72 a3 2a 30 28 a0 26 1b 24 6e 6f 74
    5f 64 65 66 69 6e 65 64 5f 69 6e 5f 52 46 43 34 31 37 38 40 70 6c 65 61 73 65 5f 69 67 6e 6f 72
    65";

const NEGOEX_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e];
const KERBEROS_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

// ---- Credentials ---------------------------------------------------------------------------------------------

#[test]
fn credentials_builder_and_redacted_debug() {
    let c = Credentials::new("alice", "s3cr3t-pässwörd").with_domain("EXAMPLE").with_workstation("WS1");
    assert_eq!((c.user(), c.domain(), c.workstation(), c.password()), ("alice", "EXAMPLE", Some("WS1"), "s3cr3t-pässwörd"));
    let debug = format!("{c:?}");
    assert!(!debug.contains("s3cr3t"), "{debug}");
    assert!(debug.contains("<redacted>") && debug.contains("alice") && debug.contains("EXAMPLE"));
    assert_eq!(Credentials::new("bob", "").domain(), "");
    assert_eq!(Credentials::new("bob", "").workstation(), None);
}

// ---- Independent reference tokens ------------------------------------------------------------------------------

#[test]
fn client_tokens_match_independent_reference() {
    let mut auth = Authenticator::new(reference_credentials(), "Server");
    assert_eq!(auth.start(&[]).unwrap(), hex(TOKEN1));
    let LastToken { token, session_key } = auth.step(&hex(TOKEN2), &mut reference_env()).unwrap();
    assert_eq!(token, hex(TOKEN3));
    assert_eq!(*session_key, [0x55; 16]);
    auth.finish(Some(&hex(TOKEN4))).unwrap();
    assert!(matches!(auth.finish(Some(&hex(TOKEN4))), Err(Error::InvalidArgument(_))), "finish twice");
}

#[test]
fn server_final_token_matches_independent_reference() {
    // The server's mechListMIC depends only on ExportedSessionKey and the client's MechTypeList.
    let mut server = ServerAuthenticator::new(server_ntlm(false, true));
    let mut senv = FixedEnvironment::new(9, UNIX_EPOCH);
    let ServerStep::Continue(challenge) = server.accept(&hex(TOKEN1), &mut senv).unwrap() else { panic!("expected Continue") };
    let mut client = Authenticator::new(reference_credentials(), "Server");
    client.start(&[]).unwrap();
    let last = client.step(&challenge, &mut reference_env()).unwrap();
    let ServerStep::Done { token, session_key, user, domain } = server.accept(&last.token, &mut senv).unwrap() else {
        panic!("expected Done")
    };
    assert_eq!(token, hex(TOKEN4));
    assert_eq!(*session_key, [0x55; 16]);
    assert_eq!((user.as_str(), domain.as_str()), ("User", "Domain"));
}

// ---- Handshakes ------------------------------------------------------------------------------------------------

fn server_ntlm(timestamp: bool, key_exchange: bool) -> NtlmServer {
    let target = ServerTargetInfo {
        nb_domain_name: "Domain".into(),
        nb_computer_name: "Server".into(),
        dns_domain_name: Some("domain.example".into()),
        dns_computer_name: Some("server.domain.example".into()),
        timestamp,
    };
    let accounts = vec![
        Credentials::new("User", "Password").with_domain("Domain"),
        Credentials::new("ünïcödé", "pässwörd用户").with_domain("用户域"),
        Credentials::new("local", "pw"),
    ];
    NtlmServer::new(target, accounts).with_key_exchange(key_exchange)
}

/// Runs a full exchange. `tamper(i, token)` may modify token `i` in transit: 0 hints, 1 NegTokenInit,
/// 2 challenge response, 3 authenticate, 4 final server response. Returns the authenticated user.
fn handshake(credentials: Credentials, server: NtlmServer, mut tamper: impl FnMut(usize, &mut Vec<u8>)) -> Result<String> {
    let now = UNIX_EPOCH + Duration::from_secs(1_750_000_000);
    let (mut cenv, mut senv) = (FixedEnvironment::new(1, now), FixedEnvironment::new(2, now));
    let mut client = Authenticator::new(credentials, "server.domain.example");
    let mut server = ServerAuthenticator::new(server);
    let mut hints = ServerAuthenticator::negotiate_hints();
    tamper(0, &mut hints);
    let mut t1 = client.start(&hints)?;
    tamper(1, &mut t1);
    let ServerStep::Continue(mut t2) = server.accept(&t1, &mut senv)? else { panic!("expected Continue") };
    tamper(2, &mut t2);
    let LastToken { token: mut t3, session_key } = client.step(&t2, &mut cenv)?;
    tamper(3, &mut t3);
    let ServerStep::Done { token: mut t4, session_key: server_key, user, .. } = server.accept(&t3, &mut senv)? else {
        panic!("expected Done")
    };
    assert_eq!(*session_key, *server_key, "both sides derive the same session key");
    tamper(4, &mut t4);
    client.finish(Some(&t4))?;
    assert!(server.accept(&t3, &mut senv).is_err(), "server is single use");
    Ok(user)
}

fn edit_resp(token: &mut Vec<u8>, f: impl FnOnce(&mut NegTokenResp)) {
    let mut resp = NegTokenResp::decode(token).unwrap();
    f(&mut resp);
    *token = resp.encode();
}

fn no_tamper(_: usize, _: &mut Vec<u8>) {}

#[test]
fn handshake_matrix() {
    for timestamp in [false, true] {
        for key_exchange in [false, true] {
            let mut lm = Vec::new();
            let mut key_exch_seen = None;
            let user =
                handshake(Credentials::new("User", "Password").with_domain("Domain"), server_ntlm(timestamp, key_exchange), |i, t| {
                    if i == 3 {
                        let auth = NegTokenResp::decode(t).unwrap().response_token.unwrap();
                        let m = super::ntlm::messages::AuthenticateMessage::decode(&auth).unwrap();
                        lm = m.lm_response;
                        key_exch_seen = Some(m.flags & flags::KEY_EXCH != 0);
                    }
                })
                .unwrap();
            assert_eq!(user, "User");
            assert_eq!(key_exch_seen, Some(key_exchange));
            assert_eq!(lm == [0; 24], timestamp, "Z(24) LM response exactly when the server sent a timestamp");
        }
    }
}

#[test]
fn handshake_unicode_and_case_insensitive_user() {
    let unicode = Credentials::new("Ünïcödé", "pässwörd用户").with_domain("用户域");
    assert_eq!(handshake(unicode, server_ntlm(true, true), no_tamper).unwrap(), "Ünïcödé");
    let upper = Credentials::new("USER", "Password").with_domain("domain");
    assert_eq!(handshake(upper, server_ntlm(true, true), no_tamper).unwrap(), "USER");
    // An account with an empty domain matches any client domain.
    assert!(handshake(Credentials::new("local", "pw").with_domain("WHATEVER"), server_ntlm(false, true), no_tamper).is_ok());
}

#[test]
fn handshake_rejects_wrong_credentials() {
    for credentials in [
        Credentials::new("User", "password").with_domain("Domain"),
        Credentials::new("Nobody", "Password").with_domain("Domain"),
        Credentials::new("User", "Password").with_domain("Other"),
        Credentials::new("Ünïcödé", "passwörd用户").with_domain("用户域"),
    ] {
        assert!(matches!(handshake(credentials, server_ntlm(true, true), no_tamper), Err(Error::Auth(_))));
    }
}

#[test]
fn handshake_rejects_tampering() {
    let creds = || Credentials::new("User", "Password").with_domain("Domain");
    let flip = |pick: usize, f: fn(&mut NegTokenResp)| {
        move |i: usize, t: &mut Vec<u8>| {
            if i == pick {
                edit_resp(t, f)
            }
        }
    };

    // NTLM MIC.
    let r = handshake(creds(), server_ntlm(true, true), flip(3, |r| r.response_token.as_mut().unwrap()[75] ^= 1));
    assert!(matches!(r, Err(Error::Auth(_))), "{r:?}");
    // CHALLENGE downgraded in transit (KEY_EXCH removed, timestamp removed): caught by the NTLM MIC.
    let drop_key_exch = |r: &mut NegTokenResp| {
        let mut c = ChallengeMessage::decode(r.response_token.as_ref().unwrap()).unwrap();
        c.flags &= !flags::KEY_EXCH;
        r.response_token = Some(c.encode().unwrap());
    };
    assert!(matches!(handshake(creds(), server_ntlm(true, true), flip(2, drop_key_exch)), Err(Error::Auth(_))));
    let drop_timestamp = |r: &mut NegTokenResp| {
        let mut c = ChallengeMessage::decode(r.response_token.as_ref().unwrap()).unwrap();
        c.target_info.as_mut().unwrap().0.retain(|p| p.id != super::ntlm::messages::av::TIMESTAMP);
        r.response_token = Some(c.encode().unwrap());
    };
    assert!(matches!(handshake(creds(), server_ntlm(true, true), flip(2, drop_timestamp)), Err(Error::Auth(_))));
    // Client mechListMIC tampered or stripped.
    let r = handshake(creds(), server_ntlm(true, true), flip(3, |r| r.mech_list_mic.as_mut().unwrap()[6] ^= 1));
    assert!(matches!(r, Err(Error::Security(_))), "{r:?}");
    assert!(matches!(handshake(creds(), server_ntlm(true, true), flip(3, |r| r.mech_list_mic = None)), Err(Error::Auth(_))));
    // Server mechListMIC tampered, stripped, or the whole final token replaced by a reject.
    for f in [
        (|r: &mut NegTokenResp| r.mech_list_mic.as_mut().unwrap()[13] ^= 1) as fn(&mut NegTokenResp),
        |r| r.mech_list_mic.as_mut().unwrap()[0] = 2,
        |r| r.mech_list_mic = None,
    ] {
        assert!(matches!(handshake(creds(), server_ntlm(true, true), flip(4, f)), Err(Error::Security(_))));
    }
    let reject = |r: &mut NegTokenResp| r.neg_state = Some(NegState::Reject);
    assert!(matches!(handshake(creds(), server_ntlm(true, true), flip(4, reject)), Err(Error::Auth(_))));
    let incomplete = |r: &mut NegTokenResp| r.neg_state = Some(NegState::AcceptIncomplete);
    assert!(matches!(handshake(creds(), server_ntlm(true, true), flip(4, incomplete)), Err(Error::Malformed(_))));
    // negState may be absent in the final token as long as the mechListMIC verifies.
    assert!(handshake(creds(), server_ntlm(true, true), flip(4, |r| r.neg_state = None)).is_ok());
    // The client's MechTypeList modified in transit (an extra mechanism appended): the server MICs the list it
    // received, so the client's mechListMIC no longer verifies.
    let extend = |i: usize, t: &mut Vec<u8>| {
        if i == 1 {
            let mut init = NegTokenInit::decode(t).unwrap();
            init.mech_types = Some(MechTypeList::new(&[NTLMSSP_OID, KERBEROS_OID]));
            *t = init.encode();
        }
    };
    assert!(matches!(handshake(creds(), server_ntlm(true, true), extend), Err(Error::Security(_))));
}

#[test]
fn client_requires_final_mech_list_mic() {
    let mut auth = Authenticator::new(reference_credentials(), "Server");
    auth.start(&[]).unwrap();
    auth.step(&hex(TOKEN2), &mut reference_env()).unwrap();
    assert!(matches!(auth.finish(None), Err(Error::Security(_))));
    assert!(auth.finish(Some(&hex(TOKEN4))).is_err(), "failed authenticator stays failed");

    for bad in [Vec::new(), hex("a1053003a00a0100"), hex("a10b3009a0030a0100a2020400")] {
        let mut auth = Authenticator::new(reference_credentials(), "Server");
        auth.start(&[]).unwrap();
        auth.step(&hex(TOKEN2), &mut reference_env()).unwrap();
        assert!(auth.finish(Some(&bad)).is_err(), "{bad:02x?}");
    }
}

#[test]
fn client_validates_challenge_response() {
    let challenge = NegTokenResp::decode(&hex(TOKEN2)).unwrap();
    type Edit = fn(&mut NegTokenResp);
    let cases: [(Edit, &str); 7] = [
        (|r| r.neg_state = Some(NegState::Reject), "auth"),
        (|r| r.neg_state = Some(NegState::AcceptCompleted), "malformed"),
        (|r| r.neg_state = None, "malformed"),
        (|r| r.supported_mech = Some(KERBEROS_OID.to_vec()), "unsupported"),
        (|r| r.mech_list_mic = Some(vec![0; 16]), "malformed"),
        (|r| r.response_token = None, "malformed"),
        (|r| r.response_token.as_mut().unwrap().truncate(40), "malformed"),
    ];
    for (edit, kind) in cases {
        let mut resp = challenge.clone();
        edit(&mut resp);
        let mut auth = Authenticator::new(reference_credentials(), "Server");
        auth.start(&[]).unwrap();
        let err = auth.step(&resp.encode(), &mut reference_env()).unwrap_err();
        let ok = match kind {
            "auth" => matches!(err, Error::Auth(_)),
            "unsupported" => matches!(err, Error::Unsupported(_)),
            _ => matches!(err, Error::Malformed(_)),
        };
        assert!(ok, "{resp:?}: {err:?}");
        assert!(auth.step(&hex(TOKEN2), &mut reference_env()).is_err(), "failed authenticator stays failed");
    }
    // request-mic and an absent supportedMech are accepted.
    for edit in [(|r| r.neg_state = Some(NegState::RequestMic)) as fn(&mut NegTokenResp), |r| r.supported_mech = None] {
        let mut resp = challenge.clone();
        edit(&mut resp);
        let mut auth = Authenticator::new(reference_credentials(), "Server");
        auth.start(&[]).unwrap();
        assert_eq!(auth.step(&resp.encode(), &mut reference_env()).unwrap().token, hex(TOKEN3));
    }
}

#[test]
fn client_start_handles_server_hints() {
    let start = |hints: &[u8]| Authenticator::new(reference_credentials(), "Server").start(hints);
    assert_eq!(start(&[]).unwrap(), hex(TOKEN1), "an empty NEGOTIATE security buffer means: try NTLM");
    assert_eq!(start(&hex(PUBLISHED_INIT2)).unwrap(), hex(TOKEN1));
    assert_eq!(start(&ServerAuthenticator::negotiate_hints()).unwrap(), hex(TOKEN1));
    let no_list = NegTokenInit { mech_types: None, mech_token: None, neg_hints: true }.encode();
    assert!(start(&no_list).is_ok(), "hints without mechTypes do not rule NTLM out");
    let kerberos_only = NegTokenInit { mech_types: Some(MechTypeList::new(&[KERBEROS_OID])), mech_token: None, neg_hints: true };
    assert!(matches!(start(&kerberos_only.encode()), Err(Error::Unsupported(_))));
    assert!(start(&[0x60, 0x00]).is_err());
    assert!(matches!(Authenticator::new(Credentials::new("", "x"), "s").start(&[]), Err(Error::Unsupported(_))), "anonymous");
}

#[test]
fn authenticator_calls_out_of_order_fail() {
    let mut auth = Authenticator::new(reference_credentials(), "Server");
    assert!(matches!(auth.step(&hex(TOKEN2), &mut reference_env()), Err(Error::InvalidArgument(_))));
    assert!(auth.start(&[]).is_err(), "failed authenticator stays failed");
    let mut auth = Authenticator::new(reference_credentials(), "Server");
    assert!(matches!(auth.finish(Some(&hex(TOKEN4))), Err(Error::InvalidArgument(_))));
    let mut auth = Authenticator::new(reference_credentials(), "Server");
    auth.start(&[]).unwrap();
    assert!(matches!(auth.start(&[]), Err(Error::InvalidArgument(_))));
}

#[test]
fn server_authenticator_validates_client_tokens() {
    let mut senv = FixedEnvironment::new(3, UNIX_EPOCH);
    let accept = |token: &[u8], env: &mut FixedEnvironment| ServerAuthenticator::new(server_ntlm(true, true)).accept(token, env);
    let kerberos_first =
        NegTokenInit { mech_types: Some(MechTypeList::new(&[KERBEROS_OID, NTLMSSP_OID])), mech_token: Some(vec![1]), neg_hints: false };
    assert!(matches!(accept(&kerberos_first.encode(), &mut senv), Err(Error::Unsupported(_))));
    let no_token = NegTokenInit { mech_types: Some(MechTypeList::new(&[NTLMSSP_OID])), mech_token: None, neg_hints: false };
    assert!(accept(&no_token.encode(), &mut senv).is_err());
    assert!(accept(&hex(TOKEN3), &mut senv).is_err(), "NegTokenResp first");
    // A NEGOTIATE without extended session security is refused.
    let mut weak =
        super::ntlm::messages::NegotiateMessage::decode(&NegTokenInit::decode(&hex(TOKEN1)).unwrap().mech_token.unwrap()).unwrap();
    weak.flags &= !flags::EXTENDED_SESSIONSECURITY;
    let weak =
        NegTokenInit { mech_types: Some(MechTypeList::new(&[NTLMSSP_OID])), mech_token: Some(weak.encode().unwrap()), neg_hints: false };
    assert!(matches!(accept(&weak.encode(), &mut senv), Err(Error::Unsupported(_))));
}

// ---- SPNEGO codec ---------------------------------------------------------------------------------------------

#[test]
fn published_neg_token_init2_decodes() {
    let init = NegTokenInit::decode(&hex(PUBLISHED_INIT2)).unwrap();
    let mech_types = init.mech_types.unwrap();
    assert_eq!(mech_types.oids, [NEGOEX_OID.to_vec(), NTLMSSP_OID.to_vec()]);
    assert_eq!(mech_types.der, hex(PUBLISHED_INIT2)[22..48]);
    assert_eq!(init.mech_token.as_ref().map(Vec::len), Some(0xfe));
    assert!(init.mech_token.unwrap().starts_with(b"NEGOEXTS"));
    assert!(init.neg_hints);
}

#[test]
fn neg_token_init_round_trips() {
    let lists = [None, Some(MechTypeList::new(&[NTLMSSP_OID])), Some(MechTypeList::new(&[KERBEROS_OID, NEGOEX_OID, NTLMSSP_OID]))];
    for mech_types in lists {
        for mech_token in [None, Some(vec![]), Some(vec![7; 3]), Some(vec![9; 300]), Some(vec![1; 70_000])] {
            for neg_hints in [false, true] {
                let init = NegTokenInit { mech_types: mech_types.clone(), mech_token: mech_token.clone(), neg_hints };
                assert_eq!(NegTokenInit::decode(&init.encode()).unwrap(), init);
            }
        }
    }
    assert!(NegTokenInit::decode(&ServerAuthenticator::negotiate_hints()).unwrap().neg_hints);
}

#[test]
fn neg_token_resp_round_trips() {
    let states =
        [None, Some(NegState::AcceptCompleted), Some(NegState::AcceptIncomplete), Some(NegState::Reject), Some(NegState::RequestMic)];
    for neg_state in states {
        for mask in 0..8u8 {
            let resp = NegTokenResp {
                neg_state,
                supported_mech: (mask & 1 != 0).then(|| NTLMSSP_OID.to_vec()),
                response_token: (mask & 2 != 0).then(|| vec![0x42; 200]),
                mech_list_mic: (mask & 4 != 0).then(|| vec![1; 16]),
            };
            assert_eq!(NegTokenResp::decode(&resp.encode()).unwrap(), resp);
        }
    }
    for token in [TOKEN2, TOKEN3, TOKEN4] {
        assert_eq!(NegTokenResp::decode(&hex(token)).unwrap().encode(), hex(token));
    }
    assert_eq!(NegTokenInit::decode(&hex(TOKEN1)).unwrap().encode(), hex(TOKEN1));
}

#[test]
fn spnego_tokens_truncated_at_every_offset() {
    for token in [TOKEN1, PUBLISHED_INIT2] {
        let bytes = hex(token);
        for len in 0..bytes.len() {
            assert!(NegTokenInit::decode(&bytes[..len]).is_err(), "length {len}");
        }
    }
    for token in [TOKEN2, TOKEN3, TOKEN4] {
        let bytes = hex(token);
        for len in 0..bytes.len() {
            assert!(NegTokenResp::decode(&bytes[..len]).is_err(), "length {len}");
        }
    }
    let bytes = hex(TOKEN2);
    for len in 0..bytes.len() {
        let mut auth = Authenticator::new(reference_credentials(), "Server");
        auth.start(&[]).unwrap();
        assert!(auth.step(&bytes[..len], &mut reference_env()).is_err(), "length {len}");
    }
    let bytes = hex(TOKEN4);
    for len in 0..bytes.len() {
        let mut auth = Authenticator::new(reference_credentials(), "Server");
        auth.start(&[]).unwrap();
        auth.step(&hex(TOKEN2), &mut reference_env()).unwrap();
        assert!(auth.finish(Some(&bytes[..len])).is_err(), "length {len}");
    }
}

#[test]
fn spnego_rejects_malformed_der() {
    let resp = |s: &str| NegTokenResp::decode(&hex(s));
    let init = |s: &str| NegTokenInit::decode(&hex(s));
    assert!(resp("a1053003a0030a0100").is_err(), "truncated in the outer length");
    assert!(resp("a180").is_err(), "indefinite length");
    assert!(resp("a1803003a0010000").is_err(), "indefinite length with content");
    assert!(resp("a184ffffffff30").is_err(), "huge length");
    assert!(resp("a1850000000005300300000000").is_err(), "five length octets");
    assert!(resp("bf8101053003a00100").is_err(), "high tag number form");
    assert!(resp("a1073005a003040100").is_err(), "negState without an ENUMERATED");
    assert!(resp("a1073005a0030a0104").is_err(), "negState out of range");
    assert!(resp("a1083006a0040a020000").is_err(), "negState too long");
    assert!(resp("a1093007a0030a01000400").is_err(), "garbage inside the SEQUENCE");
    assert!(resp("a1073005a0030a010000").is_err(), "trailing data");
    assert!(resp("a10b3009a1020600a0030a0100").is_err(), "fields out of order / empty OID");
    assert!(resp("a10c300aa0030a0100a0030a0100").is_err(), "duplicate field");
    assert!(resp("a10b3009a3030a0100a2020400").is_err(), "fields out of order");
    assert!(resp("a1073005a3030a0100").is_err(), "mechListMIC must be an OCTET STRING");
    assert!(resp("a107300580030a0100").is_err(), "primitive context tag");
    assert!(resp("a0053003a0010000").is_err(), "NegTokenInit where NegTokenResp is expected");
    assert!(resp("a1073105a0030a0100").is_err(), "SET instead of SEQUENCE");
    assert!(resp("a1828000").is_err(), "length beyond the buffer");
    // Unknown higher fields are skipped (extension marker), known ones still validated.
    assert_eq!(resp("a10c300aa0030a0100a5030a0100").unwrap().neg_state, Some(NegState::AcceptCompleted));

    // GSS wrapper.
    assert!(matches!(init("600d06092a864886f712010202a000"), Err(Error::Unsupported(_))), "Kerberos OID");
    assert!(init("600a06062b0601050502a100").is_err(), "NegTokenResp inside the GSS wrapper");
    assert!(init("600a04062b0601050502a000").is_err(), "OID with the wrong tag");
    assert!(init("600a06062b0601050502a0003000").is_err(), "length mismatch");
    assert!(init("600c06062b0601050502a00230000000").is_err(), "trailing data after the wrapper");
    assert!(init("600806062b0601050502").is_err(), "no NegTokenInit");
    assert!(init("600c06062b0601050502a0023000").is_ok(), "empty NegTokenInit");
    assert!(init("601006062b0601050502a0063004a0023000").is_ok(), "empty MechTypeList");
    assert!(init("6010 06062b0601050502 a0063004a0023100").is_err(), "MechTypeList not a SEQUENCE");
    assert!(init("6012 06062b0601050502 a0083006a00430020600").is_err(), "empty OID");
    assert!(init("6012 06062b0601050502 a0083006a00430020400").is_err(), "not an OID");
    assert!(init("6012 06062b0601050502 a0083006a2040302ff00").is_err(), "mechToken not an OCTET STRING");

    // Too many mechanisms.
    let oids: Vec<&[u8]> = vec![NTLMSSP_OID; MAX_MECH_TYPES + 1];
    let many = NegTokenInit { mech_types: Some(MechTypeList::new(&oids)), mech_token: None, neg_hints: false };
    assert!(NegTokenInit::decode(&many.encode()).is_err());
    let enough = NegTokenInit { mech_types: Some(MechTypeList::new(&oids[..MAX_MECH_TYPES])), mech_token: None, neg_hints: false };
    assert!(NegTokenInit::decode(&enough.encode()).is_ok());
    assert_eq!(SPNEGO_OID, &hex(TOKEN1)[4..10]);
}

#[test]
fn der_long_form_lengths() {
    // A 70 000-byte token needs three length octets; non-minimal long forms are accepted on input.
    let token = vec![0x11; 70_000];
    let resp = NegTokenResp { response_token: Some(token.clone()), ..NegTokenResp::default() };
    let bytes = resp.encode();
    assert_eq!(&bytes[..2], &[0xa1, 0x83]);
    assert_eq!(NegTokenResp::decode(&bytes).unwrap().response_token, Some(token));
    assert_eq!(resp_non_minimal().neg_state, Some(NegState::AcceptCompleted));
}

fn resp_non_minimal() -> NegTokenResp {
    NegTokenResp::decode(&hex("a182000c 3081 09 a0 84 00000003 0a0100")).unwrap()
}

// ---- Debug output ----------------------------------------------------------------------------------------------

#[test]
fn debug_output_has_no_secrets() {
    let mut auth = Authenticator::new(reference_credentials(), "Server");
    auth.start(&[]).unwrap();
    let last = auth.step(&hex(TOKEN2), &mut reference_env()).unwrap();
    for debug in [format!("{auth:?}"), format!("{last:?}")] {
        assert!(!debug.contains("Password"), "{debug}");
        assert!(!debug.contains("85, 85"), "{debug}");
    }
    let mut server = ServerAuthenticator::new(server_ntlm(true, true));
    let mut senv = FixedEnvironment::new(4, UNIX_EPOCH);
    let step = server.accept(&hex(TOKEN1), &mut senv).unwrap();
    let ServerStep::Continue(challenge) = &step else { panic!() };
    let mut client = Authenticator::new(reference_credentials(), "Server");
    client.start(&[]).unwrap();
    let last = client.step(challenge, &mut reference_env()).unwrap();
    let done = server.accept(&last.token, &mut senv).unwrap();
    for debug in [format!("{step:?}"), format!("{done:?}"), format!("{server:?}")] {
        assert!(!debug.contains("Password") && !debug.contains("pässwörd"), "{debug}");
        assert!(!debug.contains("85, 85"), "{debug}");
    }
}
