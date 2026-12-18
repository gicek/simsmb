//! Entry points for cargo-fuzz (feature `fuzzing`). Not a stable API; see `fuzz/README.md`.
//!
//! Every function accepts arbitrary bytes and must not panic, hang or allocate without bound. Where an invariant
//! holds for every input (decode ∘ encode ∘ decode is stable, a tampered ciphertext never authenticates, a message
//! we signed verifies) the entry point asserts it, so a violation is reported as a crash.
//!
//! Inputs that carry several messages are split by [`chunks`]: a little-endian `u16` length followed by that many
//! bytes, repeated; the last chunk takes whatever is left. [`join_chunks`] builds such inputs.
//!
//! The stateful targets run complete client or server sessions:
//!
//! - [`client_session`]: a client whose every server message comes from the input (raw, so past the handshake only
//!   when the input replays a recorded session byte for byte);
//! - [`client_proxy`]: a client talking to a real [`MemoryServer`] through a proxy that mutates the responses as the
//!   input directs and then re-signs or re-encrypts them with the session keys, so every post-authentication
//!   response decoder is reachable;
//! - [`server_session`]: raw request messages fed to [`MemoryServer::handle`] on a fresh connection;
//! - [`server_signed`]: a real handshake first, then request messages from the input with MessageId, SessionId and
//!   TreeId patched in and signed or encrypted with the session keys.

use crate::auth::ntlm::messages::{AuthenticateMessage, AvPairs, ChallengeMessage, NegotiateMessage, NtlmV2ClientChallenge};
use crate::auth::ntlm::{NtlmClient, NtlmServer, ServerTargetInfo};
use crate::auth::spnego::{NegTokenInit, NegTokenResp};
use crate::auth::{Authenticator, ServerAuthenticator};
use crate::crypto::{self, Cipher, CipherKey, Role, SigningAlgorithm, TRANSFORM_PROTOCOL_ID, TransformHeader};
use crate::env::FixedEnvironment;
use crate::framing::{FrameDecoder, frame, frame_len};
use crate::rpc::{Action, Pdu, PduBuffer, PduHeader, Reassembler, Share, ShareEnumRequest, ShareEnumResponse, SrvsvcClient, SrvsvcServer};
use crate::smb2::{
    BreakNotification, CancelRequest, CloseRequest, CloseResponse, CreateRequest, CreateResponse, EchoRequest, EchoResponse, ErrorResponse,
    FileAllInformation, FileBasicInformation, FileDispositionInformation, FileEndOfFileInformation, FileFsFullSizeInformation,
    FileFsSizeInformation, FileNetworkOpenInformation, FileRenameInformation, FileStandardInformation, FlushRequest, FlushResponse,
    HEADER_LEN, Header, InfoClass, IoctlRequest, IoctlResponse, LogoffRequest, LogoffResponse, Message, NegotiateRequest,
    NegotiateResponse, QueryDirectoryRequest, QueryDirectoryResponse, QueryInfoRequest, QueryInfoResponse, ReadRequest, ReadResponse,
    SessionSetupRequest, SessionSetupResponse, SetInfoRequest, SetInfoResponse, TreeConnectRequest, TreeConnectResponse,
    TreeDisconnectRequest, TreeDisconnectResponse, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse, WriteRequest,
    WriteResponse, decode_create_contexts, decode_directory, decode_error_message, decode_message, directory_class, encode_directory,
    encode_message, has_error_body,
};
use crate::testing::{FuzzSession, MemoryServer, ShareConfig};
use crate::{
    BasicInfo, Client, ClientConfig, CreateOptions, Credentials, Dialect, Disposition, Driver, EncryptionPolicy, Environment, FileId, Step,
    Transport, TreeId,
};
use std::collections::VecDeque;
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

// ---------------------------------------------------------------------------------------------------------------
// Input helpers

/// Iterator over the length-prefixed chunks of an input; see the [module documentation](self).
#[derive(Clone, Debug)]
pub struct Chunks<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Chunks<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() {
            return None;
        }
        let len = match self.rest {
            [lo, hi, ..] => usize::from(u16::from_le_bytes([*lo, *hi])),
            _ => 0,
        };
        let body = self.rest.get(2..).unwrap_or_default();
        let (chunk, rest) = body.split_at(len.min(body.len()));
        self.rest = rest;
        Some(chunk)
    }
}

/// Split `data` into length-prefixed chunks.
#[must_use]
pub fn chunks(data: &[u8]) -> Chunks<'_> {
    Chunks { rest: data }
}

/// Inverse of [`chunks`] (chunks longer than 65535 bytes are truncated).
#[must_use]
pub fn join_chunks<T: AsRef<[u8]>>(parts: &[T]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        let part = part.as_ref();
        let part = &part[..part.len().min(usize::from(u16::MAX))];
        out.extend_from_slice(&(part.len() as u16).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// Byte cursor for control fields; reads past the end yield zeros.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn u8(&mut self) -> u8 {
        let (&b, rest) = self.rest.split_first().unwrap_or((&0, &[]));
        self.rest = rest;
        b
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    fn u32(&mut self) -> u32 {
        u32::from(self.u16()) | (u32::from(self.u16()) << 16)
    }

    /// A `u16`-length-prefixed byte string.
    fn bytes(&mut self) -> &'a [u8] {
        let len = usize::from(self.u16()).min(self.rest.len());
        let (out, rest) = self.rest.split_at(len);
        self.rest = rest;
        out
    }
}

fn fixed_env(seed: u64) -> FixedEnvironment {
    FixedEnvironment::new(seed, SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}

// ---------------------------------------------------------------------------------------------------------------
// SMB2 codecs

/// Decode `data` as `M`; if that works, encode the result and check that it decodes to the same value.
fn round_trip<M: Message + PartialEq + Debug>(data: &[u8]) -> Option<M> {
    let (header, message) = decode_message::<M>(data).ok()?;
    if let Ok(bytes) = encode_message(&header, &message) {
        let (header2, message2) = decode_message::<M>(&bytes).expect("a re-encoded message decodes");
        assert_eq!(header2, header, "header round trip");
        assert_eq!(message2, message, "body round trip");
    }
    Some(message)
}

fn info_round_trip<I: InfoClass + PartialEq + Debug>(buf: &[u8]) {
    if let Ok(info) = I::decode(buf)
        && let Ok(bytes) = info.encode()
    {
        assert_eq!(I::decode(&bytes).expect("a re-encoded information class decodes"), info, "information class round trip");
    }
}

/// Every file and file-system information class decoder.
fn info_classes(buf: &[u8]) {
    info_round_trip::<FileBasicInformation>(buf);
    info_round_trip::<FileStandardInformation>(buf);
    info_round_trip::<FileNetworkOpenInformation>(buf);
    info_round_trip::<FileEndOfFileInformation>(buf);
    info_round_trip::<FileDispositionInformation>(buf);
    info_round_trip::<FileRenameInformation>(buf);
    info_round_trip::<FileAllInformation>(buf);
    info_round_trip::<FileFsSizeInformation>(buf);
    info_round_trip::<FileFsFullSizeInformation>(buf);
}

const DIRECTORY_CLASSES: [u8; 6] = [
    directory_class::FILE_DIRECTORY_INFORMATION,
    directory_class::FILE_FULL_DIRECTORY_INFORMATION,
    directory_class::FILE_BOTH_DIRECTORY_INFORMATION,
    directory_class::FILE_NAMES_INFORMATION,
    directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION,
    directory_class::FILE_ID_FULL_DIRECTORY_INFORMATION,
];

fn directory_round_trip(class: u8, buf: &[u8], max_entries: usize) {
    let Ok(entries) = decode_directory(class, buf, max_entries) else { return };
    if let Ok((bytes, count)) = encode_directory(class, &entries, usize::MAX) {
        assert_eq!(count, entries.len(), "every entry fits an unlimited buffer");
        let again = decode_directory(class, &bytes, max_entries).expect("a re-encoded directory listing decodes");
        assert_eq!(again, entries, "directory listing round trip");
    }
}

/// SMB2 response decoding as the client does it: header, every response body, ERROR bodies, oplock/lease breaks,
/// and the payloads carried inside (SPNEGO, information classes, directory listings, IOCTL outputs, RPC PDUs).
pub fn smb2_response(data: &[u8]) {
    if let Ok(header) = Header::decode(data) {
        let _ = has_error_body(header.command, header.status);
    }
    if let Ok((header, error)) = decode_error_message(data)
        && let Ok(bytes) = error.encode(&header)
    {
        assert_eq!(ErrorResponse::decode(&bytes).expect("a re-encoded ERROR response decodes"), error, "ERROR round trip");
    }
    let _ = BreakNotification::decode(data);
    if let Some(r) = round_trip::<NegotiateResponse>(data) {
        let _ = NegTokenInit::decode(&r.security_buffer);
    }
    if let Some(r) = round_trip::<SessionSetupResponse>(data) {
        let _ = NegTokenResp::decode(&r.security_buffer);
    }
    round_trip::<LogoffResponse>(data);
    round_trip::<TreeConnectResponse>(data);
    round_trip::<TreeDisconnectResponse>(data);
    round_trip::<CreateResponse>(data);
    round_trip::<CloseResponse>(data);
    round_trip::<FlushResponse>(data);
    round_trip::<ReadResponse>(data);
    round_trip::<WriteResponse>(data);
    if let Some(r) = round_trip::<IoctlResponse>(data) {
        let _ = ValidateNegotiateInfoResponse::decode(&r.output);
        let _ = Pdu::decode(&r.output);
    }
    round_trip::<EchoResponse>(data);
    if let Some(r) = round_trip::<QueryDirectoryResponse>(data) {
        for class in DIRECTORY_CLASSES {
            directory_round_trip(class, &r.output, 1000);
        }
    }
    if let Some(r) = round_trip::<QueryInfoResponse>(data) {
        info_classes(&r.output);
    }
    round_trip::<SetInfoResponse>(data);
}

/// SMB2 request decoding as the in-memory server does it, with the payloads carried inside.
pub fn smb2_request(data: &[u8]) {
    let _ = Header::decode(data);
    round_trip::<NegotiateRequest>(data);
    if let Some(r) = round_trip::<SessionSetupRequest>(data) {
        let _ = NegTokenInit::decode(&r.security_buffer);
        let _ = NegTokenResp::decode(&r.security_buffer);
    }
    round_trip::<LogoffRequest>(data);
    round_trip::<TreeConnectRequest>(data);
    round_trip::<TreeDisconnectRequest>(data);
    if let Some(r) = round_trip::<CreateRequest>(data) {
        let _ = r.contexts.len();
    }
    round_trip::<CloseRequest>(data);
    round_trip::<FlushRequest>(data);
    round_trip::<ReadRequest>(data);
    round_trip::<WriteRequest>(data);
    if let Some(r) = round_trip::<IoctlRequest>(data) {
        let _ = ValidateNegotiateInfoRequest::decode(&r.input);
        let _ = Pdu::decode(&r.input);
    }
    round_trip::<CancelRequest>(data);
    round_trip::<EchoRequest>(data);
    round_trip::<QueryDirectoryRequest>(data);
    round_trip::<QueryInfoRequest>(data);
    if let Some(r) = round_trip::<SetInfoRequest>(data) {
        info_classes(&r.buffer);
    }
}

/// Directory listing decoders: `data[0]` selects the class, `data[1]` the entry limit, the rest is the buffer.
/// Also decodes create contexts and every information class from the same buffer.
pub fn directory(data: &[u8]) {
    let mut c = Cursor { rest: data };
    let class = DIRECTORY_CLASSES[usize::from(c.u8()) % DIRECTORY_CLASSES.len()];
    let max = usize::from(c.u8()).max(1);
    let buf = c.rest;
    directory_round_trip(class, buf, max);
    info_classes(buf);
    let _ = decode_create_contexts(buf);
    let _ = ValidateNegotiateInfoRequest::decode(buf);
    let _ = ValidateNegotiateInfoResponse::decode(buf);
}

// ---------------------------------------------------------------------------------------------------------------
// Cryptography

const KEY: [u8; 32] = [0x42; 32];

fn cipher_key(cipher: Cipher) -> CipherKey {
    CipherKey::new(cipher, &KEY[..cipher.key_len()]).expect("fixed key has the right length")
}

/// Transform header decoding and decryption with a fixed key for every cipher; then, with `data[0]` selecting the
/// cipher and tampered byte, an encrypt/decrypt round trip of `data[1..]` and a check that any one-bit change is
/// rejected.
pub fn transform(data: &[u8]) {
    let session_id = TransformHeader::decode(data).map_or(0, |h| h.session_id);
    for cipher in Cipher::ALL {
        let _ = crypto::decrypt(&cipher_key(cipher), data, session_id);
    }
    let Some((&control, plaintext)) = data.split_first() else { return };
    let cipher = Cipher::ALL[usize::from(control & 3)];
    let key = cipher_key(cipher);
    let mut nonce = [0; 16];
    nonce[0] = control;
    let Ok(sealed) = crypto::encrypt(&key, &nonce, 0x1234, plaintext) else { return };
    match crypto::decrypt(&key, &sealed, 0x1234) {
        Ok(opened) => assert_eq!(opened, plaintext, "decryption returns the plaintext"),
        Err(e) => assert!(!plaintext.starts_with(&crate::smb2::PROTOCOL_ID), "an SMB2 message we encrypted fails to decrypt: {e:?}"),
    }
    let mut tampered = sealed;
    let at = (usize::from(control) * 7 + plaintext.len()) % tampered.len();
    tampered[at] ^= 1 << (control >> 5);
    assert!(crypto::decrypt(&key, &tampered, 0x1234).is_err(), "a tampered transform message decrypts (byte {at})");
}

/// Signature verification with every algorithm and direction; signing then verifying must succeed and a one-bit
/// change in the signed message must be rejected.
pub fn signature(data: &[u8]) {
    let key = [0x24; 16];
    for algorithm in [SigningAlgorithm::HmacSha256, SigningAlgorithm::AesCmac, SigningAlgorithm::AesGmac] {
        for role in [Role::Client, Role::Server] {
            for cancel in [false, true] {
                let _ = crypto::verify(algorithm, &key, data, role, cancel);
                let mut message = data.to_vec();
                if crypto::sign(algorithm, &key, &mut message, role, cancel).is_ok() {
                    crypto::verify(algorithm, &key, &message, role, cancel).expect("a message we signed verifies");
                    let at = (data.len() * 31) % message.len();
                    message[at] ^= 0x80;
                    // The flag bit and the signature itself are covered too; only a change that keeps the message
                    // identical could pass, and a bit flip never does.
                    assert!(crypto::verify(algorithm, &key, &message, role, cancel).is_err(), "tampered byte {at} verifies");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Authentication

const USER: &str = "user";
const PASSWORD: &str = "password";
const DOMAIN: &str = "DOM";

fn credentials() -> Credentials {
    Credentials::new(USER, PASSWORD).with_domain(DOMAIN)
}

fn ntlm_server() -> NtlmServer {
    let target = ServerTargetInfo {
        nb_domain_name: DOMAIN.into(),
        nb_computer_name: "SERVER".into(),
        dns_domain_name: Some("dom.example".into()),
        dns_computer_name: Some("server.dom.example".into()),
        timestamp: true,
    };
    NtlmServer::new(target, vec![credentials()])
}

/// The NTLM NEGOTIATE message [`ntlm_challenge`] and [`ntlm_authenticate`] use.
#[must_use]
pub fn ntlm_negotiate_message() -> Vec<u8> {
    NtlmClient::new(credentials(), "cifs/SERVER").negotiate()
}

/// CHALLENGE_MESSAGE as a client receives it: decoding, AV pairs, and building the AUTHENTICATE reply.
pub fn ntlm_challenge(data: &[u8]) {
    let _ = ChallengeMessage::decode(data);
    let _ = AvPairs::decode(data);
    let mut client = NtlmClient::new(credentials(), "cifs/SERVER");
    client.negotiate();
    if let Ok((authenticate, mut session)) = client.authenticate(data, &mut fixed_env(1)) {
        let _ = AuthenticateMessage::decode(&authenticate);
        let _ = session.sign_mech_list(b"mech types");
    }
}

/// AUTHENTICATE_MESSAGE (and NEGOTIATE_MESSAGE) as the in-memory server receives it, verified against a challenge
/// made from the fixed NEGOTIATE of [`ntlm_negotiate_message`] and a [`FixedEnvironment`] with seed 2.
pub fn ntlm_authenticate(data: &[u8]) {
    let _ = NegotiateMessage::decode(data);
    let _ = AuthenticateMessage::decode(data);
    let _ = NtlmV2ClientChallenge::decode(data);
    let mut server = ntlm_server();
    let _ = server.challenge(data, &mut fixed_env(2));
    let mut server = ntlm_server();
    server.challenge(&ntlm_negotiate_message(), &mut fixed_env(2)).expect("our NEGOTIATE is accepted");
    if let Ok((mut session, _user)) = server.authenticate(data) {
        let _ = session.verify_mech_list(b"mech types", &[0; 16]);
    }
}

/// SPNEGO DER decoding and both sides of the SPNEGO/NTLMv2 exchange. Chunks 0–2 drive a client `Authenticator`
/// (`start`, `step`, `finish`; client environment seed 1); the same chunks drive a `ServerAuthenticator`
/// (environment seed 2).
pub fn spnego(data: &[u8]) {
    let _ = NegTokenInit::decode(data);
    let _ = NegTokenResp::decode(data);
    let parts: Vec<&[u8]> = chunks(data).take(3).collect();
    let mut client = Authenticator::new(credentials(), "SERVER");
    let mut env = fixed_env(1);
    if let Some(hints) = parts.first()
        && client.start(hints).is_ok()
        && let Some(challenge) = parts.get(1)
        && client.step(challenge, &mut env).is_ok()
    {
        let _ = client.finish(parts.get(2).copied());
    }
    let mut server = ServerAuthenticator::new(ntlm_server());
    let mut env = fixed_env(2);
    for token in parts.iter().take(2) {
        if server.accept(token, &mut env).is_err() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// DCE/RPC

/// DCE/RPC PDU decoding and fragment reassembly. `data[0]` picks a RESPONSE (bit 0 clear) or REQUEST reassembler,
/// the fragment size (bit 1) and the expected call id (bits 2–7); the chunks of the rest are pushed in order.
pub fn rpc_reassembler(data: &[u8]) {
    let mut c = Cursor { rest: data };
    let control = c.u8();
    let _ = PduHeader::parse(c.rest);
    let _ = Pdu::decode(c.rest);
    let max_frag = if control & 2 == 0 { 4280 } else { 1432 };
    let call_id = u32::from(control >> 2);
    let mut reassembler =
        if control & 1 == 0 { Reassembler::response(call_id, 0, max_frag, 1 << 16) } else { Reassembler::request(max_frag, 1 << 16) };
    let mut buffer = PduBuffer::new(max_frag);
    for chunk in chunks(c.rest) {
        let _ = Pdu::decode(chunk);
        buffer.extend(chunk);
        while let Ok(Some((_, pdu))) = buffer.next_pdu() {
            if let Ok(decoded) = Pdu::decode(&pdu)
                && let Ok(bytes) = decoded.encode()
            {
                assert_eq!(Pdu::decode(&bytes).expect("a re-encoded PDU decodes"), decoded, "PDU round trip");
            }
        }
        match reassembler.push(chunk) {
            Ok(Some(call)) => assert!(call.stub.len() <= 1 << 16, "stub exceeds the limit"),
            Ok(None) => {}
            Err(_) => break,
        }
    }
}

/// NetrShareEnum response decoding and the whole srvsvc client: BIND_ACK then RESPONSE fragments from the chunks.
pub fn srvsvc_response(data: &[u8]) {
    if let Ok(response) = ShareEnumResponse::decode(data, 64) {
        assert!(response.shares.len() <= 64, "share limit");
        if let Ok(bytes) = response.encode() {
            assert_eq!(ShareEnumResponse::decode(&bytes, 64).expect("re-encoded response decodes"), response, "srvsvc round trip");
        }
    }
    let mut client = SrvsvcClient::new("SERVER", 64, 1 << 16).expect("valid server name");
    client.bind().expect("bind PDU");
    let mut shares: Vec<Share> = Vec::new();
    for chunk in chunks(data) {
        match client.receive(chunk) {
            Ok(Action::Send(_) | Action::Receive) => {}
            Ok(Action::Done(list)) => {
                shares = list;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(shares.len() <= 64, "share limit across ERROR_MORE_DATA rounds");
}

/// The in-memory srvsvc endpoint: NetrShareEnum request decoding and `SrvsvcServer::handle` on every chunk.
pub fn srvsvc_server(data: &[u8]) {
    let _ = ShareEnumRequest::decode(data);
    let shares = vec![Share::new("share", 0, "a share"), Share::new("IPC$", 0x8000_0003, "IPC"), Share::new("x", 0, "")];
    let mut server = SrvsvcServer::new(shares).with_page_size(2).with_max_xmit_frag(1432);
    for chunk in chunks(data) {
        if server.handle(chunk).is_err() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Framing

/// Direct TCP framing: [`FrameDecoder`] fed with the chunks of `data[1..]` (`data[0]` scales the size limit), plus
/// [`frame_len`] and a frame round trip.
pub fn framing(data: &[u8]) {
    let mut c = Cursor { rest: data };
    let max = (usize::from(c.u8()) + 1) * 64;
    if let Some(header) = c.rest.first_chunk::<4>() {
        let _ = frame_len(*header, max);
    }
    let mut decoder = FrameDecoder::new(max);
    'outer: for chunk in chunks(c.rest) {
        decoder.extend(chunk);
        loop {
            match decoder.next_message() {
                Ok(Some(message)) => {
                    assert!(!message.is_empty() && message.len() <= max, "message size within limits");
                }
                Ok(None) => break,
                Err(_) => break 'outer,
            }
        }
        assert!(decoder.buffered() <= c.rest.len(), "decoder buffers only what it was given");
    }
    if let Ok(framed) = frame(c.rest) {
        let mut decoder = FrameDecoder::new(crate::framing::MAX_FRAME_LEN);
        decoder.extend(&framed);
        assert_eq!(decoder.next_message().expect("our frame parses").as_deref(), Some(c.rest), "frame round trip");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Stateful sessions

/// Disk share with a file, `secure` is an encrypted share.
const SHARE: &str = "share";
const SECURE_SHARE: &str = "secure";
const FILE: &str = "dir/file.txt";

/// Client and server configuration chosen by the first input byte of the stateful targets.
#[derive(Clone, Debug)]
struct Profile {
    dialects: Vec<Dialect>,
    policy: EncryptionPolicy,
    ciphers: Vec<Cipher>,
    signing: Vec<SigningAlgorithm>,
    encrypt_data: bool,
    share: &'static str,
}

/// Bits 0–2: dialect offer (all, 3.1.1, 3.0.2, 3.0, 2.1, 2.0.2, 3.1.1 with `EncryptionPolicy::Required`, all with
/// server-wide encryption); bits 3–4: the server's preferred cipher; bits 5–6: the server's signing algorithm;
/// bit 7: use the encrypted share.
fn profile(control: u8) -> Profile {
    let (dialects, policy, encrypt_data) = match control & 7 {
        1 => (vec![Dialect::Smb311], EncryptionPolicy::IfRequired, false),
        2 => (vec![Dialect::Smb302], EncryptionPolicy::IfRequired, false),
        3 => (vec![Dialect::Smb300], EncryptionPolicy::IfRequired, false),
        4 => (vec![Dialect::Smb210], EncryptionPolicy::IfRequired, false),
        5 => (vec![Dialect::Smb202], EncryptionPolicy::IfRequired, false),
        6 => (vec![Dialect::Smb311], EncryptionPolicy::Required, false),
        7 => (Dialect::ALL.to_vec(), EncryptionPolicy::IfRequired, true),
        _ => (Dialect::ALL.to_vec(), EncryptionPolicy::IfRequired, false),
    };
    let preferred = Cipher::ALL[usize::from((control >> 3) & 3)];
    let mut ciphers = vec![preferred];
    if preferred != Cipher::Aes128Ccm {
        ciphers.push(Cipher::Aes128Ccm);
    }
    let signing = match (control >> 5) & 3 {
        0 => vec![SigningAlgorithm::AesGmac],
        1 => vec![SigningAlgorithm::AesCmac],
        2 => vec![SigningAlgorithm::HmacSha256],
        _ => vec![SigningAlgorithm::AesGmac, SigningAlgorithm::AesCmac, SigningAlgorithm::HmacSha256],
    };
    let share = if control & 0x80 != 0 { SECURE_SHARE } else { SHARE };
    Profile { dialects, policy, ciphers, signing, encrypt_data, share }
}

fn client_config(p: &Profile) -> ClientConfig {
    ClientConfig::new("MEMSRV", credentials()).with_dialects(p.dialects.iter().copied()).with_encryption(p.policy)
}

fn memory_server(p: &Profile) -> MemoryServer {
    MemoryServer::new()
        .with_user(credentials())
        .with_share(ShareConfig::disk(SHARE))
        .with_share(ShareConfig::disk(SECURE_SHARE).with_encryption(true))
        .with_file(SHARE, FILE, b"hello, fuzzer")
        .with_file(SECURE_SHARE, FILE, b"hello, fuzzer")
        .with_ciphers(&p.ciphers)
        .with_signing_algorithms(&p.signing)
        .with_encrypt_data(p.encrypt_data)
        .with_max_read_size(1 << 16)
        .with_max_write_size(1 << 16)
        .with_max_transact_size(1 << 16)
}

fn rw() -> CreateOptions {
    CreateOptions::new().read(true).write(true).file().disposition(Disposition::OpenIf)
}

/// Connect, then open the share and the test file (kept open).
async fn setup<T: Transport, E: Environment>(
    config: ClientConfig,
    transport: T,
    env: E,
    share: &str,
) -> Option<(Client<T, E>, TreeId, Option<FileId>)> {
    let mut client = Client::connect(config, transport, env).await.ok()?;
    let _ = client.session();
    let tree = client.tree_connect(share).await.ok()?;
    let _ = client.tree_info(tree);
    let file = client.create(tree, FILE, &rw()).await.ok().map(|open| open.file_id);
    Some((client, tree, file))
}

/// Every client operation once. Errors are ignored: a poisoned client fails the rest quickly.
async fn operations<T: Transport, E: Environment>(mut client: Client<T, E>, tree: TreeId, file: Option<FileId>) {
    let _ = client.list_shares().await;
    if let Some(file) = file {
        let _ = client.write(tree, file, 0, b"fuzz").await;
        let _ = client.read(tree, file, 0, 64).await;
        let _ = client.query_info(tree, file).await;
        let _ = client.set_basic_info(tree, file, &BasicInfo::new()).await;
        let _ = client.set_end_of_file(tree, file, 8).await;
        let _ = client.flush(tree, file).await;
        let _ = client.close(tree, file).await;
    }
    if let Ok(dir) = client.create(tree, "dir", &CreateOptions::new().read(true).directory()).await {
        let _ = client.query_directory(tree, dir.file_id, "*").await;
        let _ = client.close(tree, dir.file_id).await;
    }
    let options = CreateOptions::new().read(true).write(true).delete(true).file().disposition(Disposition::OverwriteIf);
    if let Ok(tmp) = client.create(tree, "dir/tmp.txt", &options).await {
        let _ = client.rename(tree, tmp.file_id, "dir/renamed.txt", true).await;
        let _ = client.delete(tree, tmp.file_id).await;
        let _ = client.close(tree, tmp.file_id).await;
    }
    let _ = client.echo().await;
    let _ = client.tree_disconnect(tree).await;
    let _ = client.logoff().await;
}

/// The full client workflow over `transport`.
async fn client_workflow<T: Transport>(config: ClientConfig, transport: T, share: &'static str) {
    if let Some((client, tree, file)) = setup(config, transport, fixed_env(1), share).await {
        operations(client, tree, file).await;
    }
}

/// Upper bound on driver steps per input, far above what the workflows need.
const MAX_STEPS: usize = 10_000;

/// Run `driver`, answering each step with `exchange`: `Some(request)` after a send, `None` for a further receive.
/// Stops when `exchange` has nothing to deliver.
fn drive<F: Future>(driver: &mut Driver<F>, mut exchange: impl FnMut(Option<Vec<u8>>) -> Option<Vec<u8>>) -> Option<F::Output> {
    let mut step = driver.advance(None);
    for _ in 0..MAX_STEPS {
        let next = match step {
            Ok(Step::Send(request)) => exchange(Some(request)),
            Ok(Step::Receive) => exchange(None),
            Ok(Step::Done(output)) => return Some(output),
            Err(_) => return None,
        };
        step = driver.advance(Some(next?));
    }
    panic!("client workflow did not finish within {MAX_STEPS} steps");
}

/// A client whose server messages are the chunks of `data[1..]`; `data[0]` selects the `Profile` (client side).
pub fn client_session(data: &[u8]) {
    let Some((&control, rest)) = data.split_first() else { return };
    let p = profile(control);
    let mut responses = chunks(rest);
    let mut driver = Driver::new(|transport| client_workflow(client_config(&p), transport, p.share));
    drive(&mut driver, |_| responses.next().map(<[u8]>::to_vec));
}

/// How a response was protected on the wire, so a mutated one can be protected the same way.
#[derive(Clone, Copy, Debug)]
enum Protection {
    Plain,
    Signed(u64),
    Encrypted(u64),
}

/// Re-protects mutated messages with the in-memory server's keys.
struct Sealer {
    nonce: u64,
}

impl Sealer {
    /// Split a wire message into its plaintext and protection, decrypting with the server's keys if needed.
    fn open(server: &MemoryServer, conn: crate::testing::ConnectionId, wire: &[u8], sender: Role) -> Option<(Vec<u8>, Protection)> {
        if wire.starts_with(&TRANSFORM_PROTOCOL_ID) {
            let header = TransformHeader::decode(wire).ok()?;
            let session = server.fuzz_session(conn, Some(header.session_id))?;
            let plain = crypto::decrypt(session.keys.opening_key(sender.peer())?, wire, header.session_id).ok()?;
            return Some((plain, Protection::Encrypted(header.session_id)));
        }
        let signed = Header::decode(wire).ok().filter(|h| h.flags.contains(crate::smb2::HeaderFlags::SIGNED));
        Some((wire.to_vec(), signed.map_or(Protection::Plain, |h| Protection::Signed(h.session_id))))
    }

    /// Protect `plain` as `protection` with the keys of `session`, sent by `sender`. Falls back to sending it as is.
    fn seal(&mut self, session: Option<&FuzzSession>, mut plain: Vec<u8>, protection: Protection, sender: Role) -> Vec<u8> {
        let Some(session) = session else { return plain };
        match protection {
            Protection::Plain => plain,
            Protection::Signed(_) => {
                let _ = crypto::sign(session.signing, session.keys.signing_key(), &mut plain, sender, false);
                plain
            }
            Protection::Encrypted(id) => {
                let Some(key) = session.keys.sealing_key(sender) else { return plain };
                self.nonce += 1;
                let mut nonce = [0; 16];
                nonce[..8].copy_from_slice(&self.nonce.to_le_bytes());
                crypto::encrypt(key, &nonce, id, &plain).unwrap_or(plain)
            }
        }
    }
}

/// Apply one mutation directive to a server response; see [`client_proxy`].
fn mutate(
    server: &MemoryServer,
    conn: crate::testing::ConnectionId,
    sealer: &mut Sealer,
    directives: &mut Cursor<'_>,
    wire: Vec<u8>,
) -> Vec<Vec<u8>> {
    if directives.is_empty() {
        return vec![wire];
    }
    let op = directives.u8() % 9;
    if op == 0 {
        return vec![wire];
    }
    let Some((mut plain, protection)) = Sealer::open(server, conn, &wire, Role::Server) else { return vec![wire] };
    let session_id = match protection {
        Protection::Plain => None,
        Protection::Signed(id) | Protection::Encrypted(id) => Some(id),
    };
    let session = server.fuzz_session(conn, session_id);
    let mut out = Vec::new();
    match op {
        1 => {
            let body = directives.bytes();
            plain.truncate(HEADER_LEN);
            plain.extend_from_slice(body);
        }
        2 => plain = directives.bytes().to_vec(),
        3 => {
            let at = usize::from(directives.u16());
            for (i, &b) in directives.bytes().iter().enumerate() {
                if let Some(slot) = plain.get_mut(at + i) {
                    *slot = b;
                }
            }
        }
        4 => return vec![directives.bytes().to_vec()],
        5 => {
            let extra = directives.bytes().to_vec();
            out.push(sealer.seal(session.as_ref(), extra, protection, Role::Server));
        }
        6 => {
            let status = directives.u32();
            if let Some(field) = plain.get_mut(8..12) {
                field.copy_from_slice(&status.to_le_bytes());
            }
        }
        7 => {
            let mut wire = wire;
            wire.truncate(usize::from(directives.u16()));
            return vec![wire];
        }
        _ => return vec![wire.clone(), wire],
    }
    out.push(sealer.seal(session.as_ref(), plain, protection, Role::Server));
    out
}

/// A client against a real [`MemoryServer`] whose responses pass through a mutating proxy.
///
/// `data[0]` selects the `Profile`. The rest is a list of directives, one per server message, applied in order
/// (when they run out, messages pass unchanged). Each directive is an opcode byte (mod 9) and its operands, where
/// `bytes` is a `u16` length and that many bytes:
///
/// 0 pass; 1 `bytes`: replace the body after the 64-byte header; 2 `bytes`: replace the whole message; 3 `u16`
/// offset, `bytes`: overwrite in place; 4 `bytes`: replace the wire bytes verbatim (no re-protection); 5 `bytes`:
/// send this message first; 6 `u32`: set the header Status; 7 `u16`: truncate the wire bytes; 8: send it twice.
///
/// Mutated messages are decrypted first if they were encrypted, then re-signed or re-encrypted with the server's
/// session keys exactly as the original was protected.
pub fn client_proxy(data: &[u8]) {
    let Some((&control, rest)) = data.split_first() else { return };
    let p = profile(control);
    let mut server = memory_server(&p);
    let conn = server.open_connection();
    let mut directives = Cursor { rest };
    let mut sealer = Sealer { nonce: 1 << 60 };
    let mut queue = VecDeque::new();
    let mut driver = Driver::new(|transport| client_workflow(client_config(&p), transport, p.share));
    drive(&mut driver, |request| {
        if let Some(request) = request {
            for response in server.handle(conn, &request) {
                check_reply(&server, conn, &response);
                queue.extend(mutate(&server, conn, &mut sealer, &mut directives, response));
            }
        }
        queue.pop_front()
    });
}

/// Oracle for every message the in-memory server sends. Once opened (decrypted with the session keys when it is
/// encrypted) and split into its compound elements, each element with a known command must carry a valid signature
/// when it claims one, and its body must decode with the client's decoder for that command (or as an ERROR
/// response). Messages the harness cannot open (their session is gone) are skipped; echoes of unknown command codes
/// are only checked for well-formedness of the rest of the header.
fn check_reply(server: &MemoryServer, conn: crate::testing::ConnectionId, wire: &[u8]) {
    let Some((plain, protection)) = Sealer::open(server, conn, wire, Role::Server) else { return };
    let encrypted = matches!(protection, Protection::Encrypted(_));
    let mut rest = &plain[..];
    loop {
        let next = rest.get(20..24).map_or(0, |n| u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize);
        assert!(next == 0 || (next.is_multiple_of(8) && next >= HEADER_LEN && next < rest.len()), "bad NextCommand {next}");
        let (element, tail) = rest.split_at(if next == 0 { rest.len() } else { next });
        check_element(server, conn, element, encrypted);
        if next == 0 {
            break;
        }
        rest = tail;
    }
}

fn check_element(server: &MemoryServer, conn: crate::testing::ConnectionId, element: &[u8], encrypted: bool) {
    let mut plain = element.to_vec();
    if let Some(next) = plain.get_mut(20..24) {
        next.fill(0);
    }
    let Ok(header) = Header::decode(&plain) else {
        let command = plain.get(12..14).map(|c| u16::from_le_bytes([c[0], c[1]]));
        assert!(command.and_then(crate::Command::from_code).is_none(), "server sent an undecodable message: {plain:02x?}");
        return;
    };
    assert!(header.is_response(), "server sent a request");
    if !encrypted
        && header.flags.contains(crate::smb2::HeaderFlags::SIGNED)
        && let Some(session) = server.fuzz_session(conn, Some(header.session_id))
    {
        crypto::verify(session.signing, session.keys.signing_key(), element, Role::Server, false)
            .unwrap_or_else(|e| panic!("server signature does not verify ({e}): {:?} {:?}", header.command, header.status));
    }
    let decoded = if header.command == crate::Command::OplockBreak && header.message_id == crate::smb2::UNSOLICITED_MESSAGE_ID {
        BreakNotification::decode(&plain).map(drop)
    } else if has_error_body(header.command, header.status) {
        ErrorResponse::decode(&plain).map(drop)
    } else {
        use crate::Command as C;
        use crate::smb2::decode_body as d;
        match header.command {
            C::Negotiate => d::<NegotiateResponse>(&plain).map(drop),
            C::SessionSetup => d::<SessionSetupResponse>(&plain).map(drop),
            C::Logoff => d::<LogoffResponse>(&plain).map(drop),
            C::TreeConnect => d::<TreeConnectResponse>(&plain).map(drop),
            C::TreeDisconnect => d::<TreeDisconnectResponse>(&plain).map(drop),
            C::Create => d::<CreateResponse>(&plain).map(drop),
            C::Close => d::<CloseResponse>(&plain).map(drop),
            C::Flush => d::<FlushResponse>(&plain).map(drop),
            C::Read => d::<ReadResponse>(&plain).map(drop),
            C::Write => d::<WriteResponse>(&plain).map(drop),
            C::Ioctl => d::<IoctlResponse>(&plain).map(drop),
            C::Echo => d::<EchoResponse>(&plain).map(drop),
            C::QueryDirectory => d::<QueryDirectoryResponse>(&plain).map(drop),
            C::QueryInfo => d::<QueryInfoResponse>(&plain).map(drop),
            C::SetInfo => d::<SetInfoResponse>(&plain).map(drop),
            C::Lock | C::Cancel | C::ChangeNotify | C::OplockBreak => Ok(()),
        }
    };
    if let Err(e) = decoded {
        panic!("server response does not decode ({e}): {:?} {:?} {plain:02x?}", header.command, header.status);
    }
}

/// Raw request messages (the chunks of `data[1..]`) fed to [`MemoryServer::handle`] on a fresh connection;
/// `data[0]` selects the server `Profile`.
pub fn server_session(data: &[u8]) {
    let Some((&control, rest)) = data.split_first() else { return };
    let mut server = memory_server(&profile(control));
    let conn = server.open_connection();
    for request in chunks(rest) {
        if !server.is_connected(conn) {
            break;
        }
        for reply in server.handle(conn, request) {
            check_reply(&server, conn, &reply);
        }
    }
}

/// Run the client handshake of `p` against `server` on a new connection: connect, open the share and the test file.
/// `after_setup` is called with every request the client sends after that (used to record seeds).
fn handshake(
    server: &mut MemoryServer,
    p: &Profile,
    then_operate: bool,
    mut after_setup: impl FnMut(&MemoryServer, crate::testing::ConnectionId, &[u8]),
) -> crate::testing::ConnectionId {
    let conn = server.open_connection();
    let ready = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&ready);
    let config = client_config(p);
    let share = p.share;
    let mut driver = Driver::new(move |transport| async move {
        let setup = setup(config, transport, fixed_env(1), share).await;
        flag.store(true, Ordering::SeqCst);
        if then_operate && let Some((client, tree, file)) = setup {
            operations(client, tree, file).await;
        }
    });
    let mut queue = VecDeque::new();
    drive(&mut driver, |request| {
        if let Some(request) = request {
            if ready.load(Ordering::SeqCst) {
                after_setup(server, conn, &request);
            }
            queue.extend(server.handle(conn, &request));
        }
        queue.pop_front()
    });
    conn
}

/// Control byte flags of [`server_signed`] requests.
mod ctl {
    pub(super) const KEEP_MESSAGE_ID: u8 = 0x01;
    pub(super) const KEEP_SESSION_ID: u8 = 0x02;
    pub(super) const KEEP_TREE_ID: u8 = 0x04;
    pub(super) const NO_SIGNATURE: u8 = 0x08;
    pub(super) const ENCRYPT: u8 = 0x10;
    pub(super) const RAW: u8 = 0x20;
}

/// Requests after a real handshake. `data[0]` selects the `Profile`; each chunk of the rest is a control byte and
/// a request message. Unless the control byte says otherwise (see `ctl`), the harness sets the MessageId to the
/// next one in the server's window, the SessionId to the session's, the TreeId to a connected tree (chosen by the
/// top two control bits), and signs the message; `ctl::ENCRYPT` encrypts it instead and `ctl::RAW` sends the
/// bytes untouched.
pub fn server_signed(data: &[u8]) {
    run_server_signed(data);
}

/// [`server_signed`], returning the number of requests answered and whether the connection survived.
fn run_server_signed(data: &[u8]) -> (usize, bool) {
    let Some((&control, rest)) = data.split_first() else { return (0, false) };
    let p = profile(control);
    let mut server = memory_server(&p);
    let conn = handshake(&mut server, &p, false, |_, _, _| {});
    let mut sealer = Sealer { nonce: 1 << 61 };
    let mut answered = 0;
    for chunk in chunks(rest) {
        if !server.is_connected(conn) {
            break;
        }
        let Some((&ctl, message)) = chunk.split_first() else { continue };
        let wire = if ctl & ctl::RAW != 0 || message.len() < HEADER_LEN {
            message.to_vec()
        } else {
            protect_request(&server, conn, &mut sealer, ctl, message.to_vec())
        };
        let replies = server.handle(conn, &wire);
        if !replies.is_empty() {
            answered += 1;
        }
        for reply in replies {
            check_reply(&server, conn, &reply);
        }
    }
    (answered, server.is_connected(conn))
}

fn protect_request(
    server: &MemoryServer,
    conn: crate::testing::ConnectionId,
    sealer: &mut Sealer,
    ctl: u8,
    mut message: Vec<u8>,
) -> Vec<u8> {
    let session = server.fuzz_session(conn, None);
    if ctl & ctl::KEEP_MESSAGE_ID == 0
        && let Some(id) = server.fuzz_next_message_id(conn)
    {
        message[24..32].copy_from_slice(&id.to_le_bytes());
    }
    let Some(session) = session else { return message };
    if ctl & ctl::KEEP_SESSION_ID == 0 {
        message[40..48].copy_from_slice(&session.id.to_le_bytes());
    }
    let is_async = message[16] & 0x02 != 0;
    if ctl & ctl::KEEP_TREE_ID == 0 && !is_async && !session.trees.is_empty() {
        let tree = session.trees[usize::from(ctl >> 6) % session.trees.len()];
        message[36..40].copy_from_slice(&tree.to_le_bytes());
    }
    let protection = if ctl & ctl::ENCRYPT != 0 {
        Protection::Encrypted(session.id)
    } else if ctl & ctl::NO_SIGNATURE != 0 {
        Protection::Plain
    } else {
        Protection::Signed(session.id)
    };
    sealer.seal(Some(&session), message, protection, Role::Client)
}

// ---------------------------------------------------------------------------------------------------------------
// Seeds

/// Seed inputs for every target, built from real exchanges with the in-memory server and the codecs' own
/// encoders: `(target name, seed name, bytes)`.
#[must_use]
pub fn seeds() -> Vec<(&'static str, String, Vec<u8>)> {
    let mut out = Vec::new();
    // Stateful targets, one seed per profile of interest; their messages also seed the codec targets.
    for control in [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x11, 0x19, 0x21, 0x41, 0x81, 0x83] {
        let p = profile(control);
        let mut server = memory_server(&p);
        let conn = server.open_connection();
        let (mut requests, mut responses) = (Vec::new(), Vec::new());
        let (mut plain_requests, mut plain_responses) = (Vec::new(), Vec::new());
        let mut queue = VecDeque::new();
        let mut driver = Driver::new(|transport| client_workflow(client_config(&p), transport, p.share));
        drive(&mut driver, |request| {
            if let Some(request) = request {
                plain_requests.extend(Sealer::open(&server, conn, &request, Role::Client).map(|(m, _)| m));
                let replies = server.handle(conn, &request);
                for reply in &replies {
                    plain_responses.extend(Sealer::open(&server, conn, reply, Role::Server).map(|(m, _)| m));
                }
                requests.push(request);
                queue.extend(replies);
            }
            let next = queue.pop_front();
            responses.extend(next.clone());
            next
        });
        let name = format!("profile-{control:02x}");
        out.push(("client_session", name.clone(), [&[control][..], &join_chunks(&responses)].concat()));
        out.push(("server_session", name.clone(), [&[control][..], &join_chunks(&requests)].concat()));
        out.push(("client_proxy", name.clone(), vec![control]));
        // Plaintext SMB2 messages for the codec targets.
        for (i, m) in plain_responses.into_iter().enumerate() {
            out.push(("smb2_response", format!("{name}-{i:02}"), m));
        }
        for (i, m) in plain_requests.into_iter().enumerate() {
            if i % 3 == 0 {
                out.push(("signature", format!("{name}-{i:02}"), m.clone()));
            }
            out.push(("smb2_request", format!("{name}-{i:02}"), m));
        }
        for (i, m) in responses.iter().enumerate().filter(|(_, m)| m.starts_with(&TRANSFORM_PROTOCOL_ID)).take(3) {
            out.push(("transform", format!("{name}-{i:02}"), m.clone()));
        }
        // Requests after the handshake, as control byte + plaintext, for the signed server target.
        let mut server = memory_server(&p);
        let mut after = Vec::new();
        handshake(&mut server, &p, true, |server, conn, request| {
            if let Some((plain, protection)) = Sealer::open(server, conn, request, Role::Client) {
                let ctl = if matches!(protection, Protection::Encrypted(_)) { ctl::ENCRYPT } else { 0 };
                after.push([&[ctl][..], &plain].concat());
            }
        });
        out.push(("server_signed", name, [&[control][..], &join_chunks(&after)].concat()));
    }
    // Proxy directives: mutate the third message's body, the negotiate status, duplicate, inject an oplock break.
    out.push(("client_proxy", "mutate-body".into(), vec![0x01, 0, 0, 1, 4, 0, 1, 2, 3, 4]));
    out.push(("client_proxy", "status".into(), vec![0x01, 0, 0, 0, 0, 0, 0, 6, 0x03, 0x01, 0, 0xC0]));
    out.push(("client_proxy", "twice".into(), vec![0x02, 0, 0, 0, 0, 0, 0, 8]));

    // Authentication exchanges.
    let mut client = Authenticator::new(credentials(), "SERVER");
    let mut server = ServerAuthenticator::new(ntlm_server());
    let (mut client_env, mut server_env) = (fixed_env(1), fixed_env(2));
    let hints = ServerAuthenticator::negotiate_hints();
    let init = client.start(&hints).expect("start");
    let crate::auth::ServerStep::Continue(challenge) = server.accept(&init, &mut server_env).expect("challenge") else {
        unreachable!("first server step continues")
    };
    let last = client.step(&challenge, &mut client_env).expect("step");
    let crate::auth::ServerStep::Done { token: done, .. } = server.accept(&last.token, &mut server_env).expect("done") else {
        unreachable!("second server step completes")
    };
    out.push(("spnego", "client".into(), join_chunks(&[&hints, &challenge, &done])));
    out.push(("spnego", "server".into(), join_chunks(&[&init, &last.token])));
    let mut ntlm = ntlm_server();
    let challenge = ntlm.challenge(&ntlm_negotiate_message(), &mut fixed_env(2)).expect("challenge");
    let mut client = NtlmClient::new(credentials(), "cifs/SERVER");
    client.negotiate();
    let (authenticate, _) = client.authenticate(&challenge, &mut fixed_env(1)).expect("authenticate");
    out.push(("ntlm_challenge", "challenge".into(), challenge));
    out.push(("ntlm_authenticate", "authenticate".into(), authenticate));
    out.push(("ntlm_authenticate", "negotiate".into(), ntlm_negotiate_message()));

    // DCE/RPC: a client exchange with the in-memory srvsvc endpoint, paged and fragmented.
    let shares: Vec<Share> = (0..5).map(|i| Share::new(format!("share{i}"), 0, format!("remark {i}"))).collect();
    let mut rpc_server = SrvsvcServer::new(shares).with_page_size(2).with_max_xmit_frag(1432);
    let mut rpc_client = SrvsvcClient::new("SERVER", 64, 1 << 16).expect("client");
    let mut to_server = vec![rpc_client.bind().expect("bind")];
    let mut to_client = Vec::new();
    let mut action = Action::Receive;
    for _ in 0..16 {
        let reply = rpc_server.handle(to_server.last().expect("request")).expect("server reply");
        to_client.push(reply.clone());
        action = rpc_client.receive(&reply).expect("client step");
        match &action {
            Action::Send(pdus) => to_server.extend(pdus.iter().cloned()),
            Action::Receive => {}
            Action::Done(_) => break,
        }
    }
    assert!(matches!(action, Action::Done(_)), "srvsvc seed exchange completes");
    out.push(("srvsvc_response", "exchange".into(), join_chunks(&to_client)));
    out.push(("srvsvc_server", "exchange".into(), join_chunks(&to_server)));
    for (i, pdu) in to_client.iter().enumerate() {
        let call_id = PduHeader::parse(pdu).map_or(0, |h| h.call_id as u8);
        out.push(("rpc_reassembler", format!("response-{i}"), [&[call_id << 2][..], &join_chunks(&[pdu])].concat()));
    }
    for (i, pdu) in to_server.iter().enumerate().skip(1) {
        out.push(("rpc_reassembler", format!("request-{i}"), [&[1u8][..], &join_chunks(&[pdu])].concat()));
    }

    // Directory listings.
    let mut file = crate::smb2::DirectoryEntry::new("file.txt");
    (file.size, file.allocation_size, file.file_id) = (13, 4096, 7);
    file.short_name = "FILE.TXT".into();
    file.attributes = crate::smb2::FileAttributes::ARCHIVE;
    let mut dot = crate::smb2::DirectoryEntry::new(".");
    dot.attributes = crate::smb2::FileAttributes::DIRECTORY;
    let entries = [dot, file];
    for (i, class) in DIRECTORY_CLASSES.into_iter().enumerate() {
        if let Ok((buf, _)) = encode_directory(class, &entries, usize::MAX) {
            out.push(("directory", format!("class-{class:02x}"), [&[i as u8, 16][..], &buf].concat()));
        }
    }

    // Framing.
    let framed: Vec<u8> = [frame(b"hello").expect("frame"), frame(&[7; 300]).expect("frame")].concat();
    out.push(("framing", "two".into(), [&[8u8][..], &join_chunks(&[&framed[..3], &framed[3..]])].concat()));

    // Keep the single-message seeds small: a few per (target, command, status).
    let mut seen = std::collections::HashMap::new();
    out.retain(|(target, _, bytes)| {
        let limit = match *target {
            "smb2_response" | "smb2_request" => 3,
            "signature" => 1,
            _ => return true,
        };
        let key = (*target, bytes.get(8..14).map(<[u8]>::to_vec));
        let count = seen.entry(key).or_insert(0);
        *count += 1;
        *count <= limit
    });
    out
}

/// A fuzz entry point.
pub type Target = fn(&[u8]);

/// Every entry point by target name, as used by the fuzz targets and the seed generator.
pub const TARGETS: &[(&str, Target)] = &[
    ("smb2_response", smb2_response),
    ("smb2_request", smb2_request),
    ("directory", directory),
    ("transform", transform),
    ("signature", signature),
    ("ntlm_challenge", ntlm_challenge),
    ("ntlm_authenticate", ntlm_authenticate),
    ("spnego", spnego),
    ("rpc_reassembler", rpc_reassembler),
    ("srvsvc_response", srvsvc_response),
    ("srvsvc_server", srvsvc_server),
    ("framing", framing),
    ("client_session", client_session),
    ("client_proxy", client_proxy),
    ("server_session", server_session),
    ("server_signed", server_signed),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str) -> Target {
        TARGETS.iter().find(|(n, _)| *n == name).map(|(_, f)| *f).unwrap_or_else(|| panic!("unknown target {name}"))
    }

    #[test]
    fn every_target_has_seeds_and_runs_them() {
        let seeds = seeds();
        for (name, _) in TARGETS {
            assert!(seeds.iter().any(|(t, ..)| t == name), "no seed for {name}");
        }
        for (name, seed, bytes) in &seeds {
            let run = std::panic::catch_unwind(|| target(name)(bytes));
            assert!(run.is_ok(), "{name}/{seed} panicked");
        }
    }

    #[test]
    fn targets_accept_empty_and_tiny_inputs() {
        for (_, f) in TARGETS {
            for input in [&[][..], &[0], &[0xFF], &[0, 0, 0], &[1, 4, 0, 0xFE, b'S', b'M', b'B']] {
                f(input);
            }
        }
    }

    /// The recorded responses replay byte for byte: the raw client target gets through the whole workflow, so
    /// the fuzzer starts from deep states.
    #[test]
    fn recorded_sessions_replay_to_the_end() {
        for (name, seed, bytes) in seeds().into_iter().filter(|(t, ..)| *t == "client_session") {
            let (&control, rest) = bytes.split_first().expect("control byte");
            let p = profile(control);
            let mut responses = chunks(rest);
            let mut driver = Driver::new(|transport| async move {
                let (client, tree, file) = setup(client_config(&p), transport, fixed_env(1), p.share).await.expect("setup");
                operations(client, tree, file).await;
            });
            let finished = drive(&mut driver, |_| responses.next().map(<[u8]>::to_vec));
            assert!(finished.is_some(), "{name}/{seed} did not replay");
            assert_eq!(responses.next(), None, "{name}/{seed}: responses left over");
        }
    }

    /// The signed-server seeds are accepted request by request: patching and re-signing reproduces valid traffic.
    #[test]
    fn signed_server_seeds_are_accepted() {
        for (name, seed, bytes) in seeds().into_iter().filter(|(t, ..)| *t == "server_signed") {
            let requests = chunks(&bytes[1..]).count();
            assert!(requests > 5, "{name}/{seed}: only {requests} requests");
            assert_eq!(run_server_signed(&bytes), (requests, true), "{name}/{seed}");
        }
    }

    /// Writes `fuzz/seeds/<target>/<seed>`. Run with
    /// `cargo test --features fuzzing --lib fuzzing::tests::write_seeds -- --ignored`.
    #[test]
    #[ignore = "writes the seed corpus into fuzz/seeds"]
    fn write_seeds() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
        let _ = std::fs::remove_dir_all(&root);
        for (target, name, bytes) in seeds() {
            let dir = root.join(target);
            std::fs::create_dir_all(&dir).expect("create seed directory");
            std::fs::write(dir.join(name), bytes).expect("write seed");
        }
    }
}
