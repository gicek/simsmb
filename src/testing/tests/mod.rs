//! Tests of the in-memory server, driven by a small scripted client built from the crate's codecs.

mod faults;
mod files;
mod negotiate;
mod robustness;
mod session;

use super::{ConnectionId, MemoryServer, ShareConfig};
use crate::auth::{Authenticator, Credentials};
use crate::crypto::{self, Cipher, NonceSequence, PreauthHash, Role, SessionKeys, SigningAlgorithm};
use crate::env::FixedEnvironment;
use crate::smb2::*;
use crate::{Command, Dialect, NtStatus};
use std::time::SystemTime;

pub(super) const USER: &str = "alice";
pub(super) const PASSWORD: &str = "Secret#1";

/// A server with user alice, disk shares `share` and `secure` (encrypted), and a few files.
pub(super) fn server() -> MemoryServer {
    MemoryServer::new()
        .with_user(Credentials::new(USER, PASSWORD).with_domain("MEMDOM"))
        .with_share(ShareConfig::disk("share").with_remark("test share"))
        .with_share(ShareConfig::disk("secure").with_encryption(true))
        .with_share(ShareConfig::disk("readonly").read_only(true))
        .with_file("share", "hello.txt", b"hello, world")
        .with_file("share", "dir/sub/deep.bin", &[7; 100])
        .with_file("readonly", "r.txt", b"read me")
}

/// Outcome of one request: the response header, the whole plaintext response, and how it arrived.
#[derive(Debug)]
pub(super) struct Resp {
    pub(super) header: Header,
    pub(super) bytes: Vec<u8>,
    pub(super) encrypted: bool,
}

impl Resp {
    pub(super) fn status(&self) -> NtStatus {
        self.header.status
    }

    pub(super) fn body<M: Message>(&self) -> M {
        decode_body(&self.bytes).unwrap_or_else(|e| panic!("decode {}: {e}", std::any::type_name::<M>()))
    }

    pub(super) fn ok<M: Message>(&self) -> Result<M, NtStatus> {
        if has_error_body(self.header.command, self.header.status) { Err(self.header.status) } else { Ok(self.body()) }
    }
}

/// A scripted SMB client: just enough protocol to exercise the server, with every knob exposed.
pub(super) struct Client {
    pub(super) server: MemoryServer,
    pub(super) conn: ConnectionId,
    pub(super) next_mid: u64,
    pub(super) dialect: Dialect,
    pub(super) signing: SigningAlgorithm,
    pub(super) cipher: Option<Cipher>,
    pub(super) preauth: PreauthHash,
    pub(super) session_id: u64,
    pub(super) tree_id: u32,
    pub(super) keys: Option<SessionKeys>,
    pub(super) sign: bool,
    pub(super) encrypt: bool,
    nonces: Option<NonceSequence>,
    pub(super) env: FixedEnvironment,
    /// Offered in NEGOTIATE.
    pub(super) offer_ciphers: Vec<u16>,
    pub(super) offer_signing: Vec<u16>,
    pub(super) capabilities: Capabilities,
    pub(super) security_mode: SecurityMode,
    pub(super) client_guid: [u8; 16],
    pub(super) dialects_offered: Vec<u16>,
    pub(super) credit_charge: Option<u16>,
    pub(super) session_flags: SessionFlags,
}

impl Client {
    pub(super) fn new(mut server: MemoryServer) -> Self {
        let conn = server.open_connection();
        Self {
            server,
            conn,
            next_mid: 0,
            dialect: Dialect::Smb311,
            signing: SigningAlgorithm::AesCmac,
            cipher: None,
            preauth: PreauthHash::new(),
            session_id: 0,
            tree_id: 0,
            keys: None,
            sign: false,
            encrypt: false,
            nonces: None,
            env: FixedEnvironment::new(42, SystemTime::UNIX_EPOCH),
            offer_ciphers: vec![4, 2, 3, 1],
            offer_signing: vec![2, 1, 0],
            capabilities: Capabilities::DFS | Capabilities::LARGE_MTU | Capabilities::ENCRYPTION,
            security_mode: SecurityMode::SIGNING_ENABLED,
            client_guid: [0xC1; 16],
            dialects_offered: Vec::new(),
            credit_charge: None,
            session_flags: SessionFlags::empty(),
        }
    }

    pub(super) fn connected(&self) -> bool {
        self.server.is_connected(self.conn)
    }

    /// Header for the next request; MessageId advances by the charge.
    pub(super) fn header(&mut self, command: Command, charge: u16) -> Header {
        let mut h = Header::new(command);
        h.message_id = self.next_mid;
        h.credit_charge = charge;
        h.credits = 64;
        h.session_id = self.session_id;
        h.id = HeaderId::Sync { reserved: 0xFEFF, tree_id: self.tree_id };
        self.next_mid = self.next_mid.wrapping_add(u64::from(charge.max(1)));
        h
    }

    /// Sign and/or encrypt a plaintext request according to the current mode.
    pub(super) fn protect(&mut self, mut msg: Vec<u8>) -> Vec<u8> {
        if self.encrypt {
            let key = self.keys.as_ref().and_then(|k| k.sealing_key(Role::Client)).expect("encryption key").clone();
            let nonce = self.nonces.as_mut().expect("nonces").next().unwrap();
            return crypto::encrypt(&key, &nonce, self.session_id, &msg).unwrap();
        }
        if self.sign {
            let keys = self.keys.as_ref().expect("signing key");
            crypto::sign(self.signing, keys.signing_key(), &mut msg, Role::Client, false).unwrap();
        }
        msg
    }

    /// Send raw bytes and return every message the server sent back.
    pub(super) fn send_raw(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.server.handle(self.conn, bytes)
    }

    /// Decrypt (if needed) and check the signature (if signed) of one server message.
    pub(super) fn open(&self, msg: &[u8]) -> Resp {
        let (bytes, encrypted) = if msg.starts_with(&crypto::TRANSFORM_PROTOCOL_ID) {
            let key = self.keys.as_ref().and_then(|k| k.opening_key(Role::Client)).expect("decryption key");
            (crypto::decrypt(key, msg, self.session_id).expect("response decrypts"), true)
        } else {
            (msg.to_vec(), false)
        };
        let header = Header::decode(&bytes).expect("response header");
        if header.flags.contains(HeaderFlags::SIGNED) && !encrypted {
            let keys = self.keys.as_ref().expect("signed response needs a session key");
            crypto::verify(self.signing, keys.signing_key(), &bytes, Role::Server, false).expect("response signature verifies");
        }
        Resp { header, bytes, encrypted }
    }

    /// Send raw bytes and open the first message sent back.
    pub(super) fn roundtrip(&mut self, bytes: &[u8]) -> Resp {
        let out = self.send_raw(bytes);
        self.open(&out[0])
    }

    /// Send one request body and return the single response.
    pub(super) fn call<M: Message>(&mut self, body: &M) -> Resp {
        let msg = self.build(body);
        let out = self.send_raw(&msg);
        assert_eq!(out.len(), 1, "expected exactly one response to {:?}", M::COMMAND);
        let resp = self.open(&out[0]);
        if resp.header.command != Command::Negotiate && resp.header.command != Command::SessionSetup && self.keys.is_some() {
            assert!(
                resp.encrypted || resp.header.flags.contains(HeaderFlags::SIGNED) || !self.sign,
                "response to {:?} on a signed session is neither signed nor encrypted",
                M::COMMAND
            );
        }
        resp
    }

    /// Encode, sign and encrypt a request.
    pub(super) fn build<M: Message>(&mut self, body: &M) -> Vec<u8> {
        let plain = self.plain(body);
        self.protect(plain)
    }

    /// Encode a request without protection.
    pub(super) fn plain<M: Message>(&mut self, body: &M) -> Vec<u8> {
        let charge = self.credit_charge.unwrap_or(1);
        let h = self.header(M::COMMAND, charge);
        encode_message(&h, body).unwrap()
    }

    pub(super) fn negotiate_request(&self, dialects: &[Dialect]) -> NegotiateRequest {
        let revisions: Vec<u16> = dialects.iter().map(|d| d.revision()).collect();
        let mut contexts = Vec::new();
        if revisions.contains(&0x0311) {
            contexts.push(NegotiateContext::PreauthIntegrity { hash_algorithms: vec![HASH_SHA512], salt: vec![0xAB; 32] });
            if !self.offer_ciphers.is_empty() {
                contexts.push(NegotiateContext::Encryption { ciphers: self.offer_ciphers.clone() });
            }
            if !self.offer_signing.is_empty() {
                contexts.push(NegotiateContext::Signing { algorithms: self.offer_signing.clone() });
            }
        }
        NegotiateRequest {
            security_mode: self.security_mode,
            capabilities: self.capabilities,
            client_guid: self.client_guid,
            dialects: revisions,
            contexts,
        }
    }

    /// NEGOTIATE with `dialects`; records the outcome for key derivation.
    pub(super) fn negotiate(&mut self, dialects: &[Dialect]) -> Resp {
        let req = self.negotiate_request(dialects);
        self.negotiate_with(req)
    }

    pub(super) fn negotiate_with(&mut self, req: NegotiateRequest) -> Resp {
        self.dialects_offered = req.dialects.clone();
        let msg = self.plain(&req);
        let out = self.send_raw(&msg);
        assert_eq!(out.len(), 1, "negotiate response");
        let resp = self.open(&out[0]);
        if let Ok(body) = resp.ok::<NegotiateResponse>() {
            self.dialect = Dialect::from_revision(body.dialect_revision).expect("dialect");
            self.signing = SigningAlgorithm::default_for(self.dialect);
            self.cipher = None;
            if self.dialect == Dialect::Smb311 {
                self.preauth = PreauthHash::new();
                self.preauth.update(&msg);
                self.preauth.update(&out[0]);
                for c in &body.contexts {
                    match c {
                        NegotiateContext::Encryption { ciphers } => self.cipher = Cipher::from_id(ciphers[0]),
                        NegotiateContext::Signing { algorithms } => self.signing = SigningAlgorithm::from_id(algorithms[0]).unwrap(),
                        _ => {}
                    }
                }
            } else if body.capabilities.contains(Capabilities::ENCRYPTION) {
                self.cipher = Some(Cipher::Aes128Ccm);
            }
        }
        resp
    }

    /// Full SPNEGO/NTLMv2 SESSION_SETUP. Returns the final status.
    pub(super) fn session_setup(&mut self, user: &str, password: &str) -> Result<SessionFlags, NtStatus> {
        let mut auth = Authenticator::new(Credentials::new(user, password).with_domain("MEMDOM"), "MEMSRV");
        let token = auth.start(&[]).unwrap();
        let req = SessionSetupRequest {
            flags: 0,
            security_mode: self.security_mode.bits() as u8,
            capabilities: Capabilities::DFS,
            previous_session_id: 0,
            security_buffer: token,
        };
        let msg = self.plain(&req);
        let out = self.send_raw(&msg);
        let first = self.open(&out[0]);
        if first.status() != NtStatus::MORE_PROCESSING_REQUIRED {
            self.session_id = 0;
            return Err(first.status());
        }
        self.session_id = first.header.session_id;
        let mut preauth = self.preauth.clone();
        preauth.update(&msg);
        preauth.update(&out[0]);
        let challenge: SessionSetupResponse = first.body();
        let last = auth.step(&challenge.security_buffer, &mut self.env).unwrap();
        let req = SessionSetupRequest { security_buffer: last.token, ..req };
        let msg = self.plain(&req);
        preauth.update(&msg);
        let out = self.send_raw(&msg);
        let header = Header::decode(&out[0]).unwrap();
        if header.status != NtStatus::SUCCESS {
            self.session_id = 0;
            return Err(header.status);
        }
        let hash = (self.dialect == Dialect::Smb311).then_some(&preauth);
        let cipher = if self.dialect.is_smb3() { self.cipher } else { None };
        self.keys = Some(SessionKeys::derive(self.dialect, &last.session_key[..], hash, cipher).unwrap());
        self.nonces = cipher.map(|c| NonceSequence::new(c, &mut self.env).unwrap());
        // The final response must be signed with the new signing key ([MS-SMB2] 3.3.5.5.3 step 12).
        assert!(header.flags.contains(HeaderFlags::SIGNED), "final SESSION_SETUP response is signed");
        let resp = self.open(&out[0]);
        let body: SessionSetupResponse = resp.body();
        auth.finish(Some(&body.security_buffer)).expect("server mechListMIC verifies");
        self.session_flags = body.session_flags;
        self.sign = true;
        self.encrypt = body.session_flags.contains(SessionFlags::ENCRYPT_DATA);
        Ok(body.session_flags)
    }

    pub(super) fn tree_connect(&mut self, share: &str) -> Result<TreeConnectResponse, NtStatus> {
        let req = TreeConnectRequest { flags: 0, path: format!("\\\\MEMSRV\\{share}") };
        let resp = self.call(&req);
        let body = resp.ok::<TreeConnectResponse>()?;
        self.tree_id = resp.header.tree_id().unwrap();
        if body.share_flags.contains(ShareFlags::ENCRYPT_DATA) {
            self.encrypt = true;
        }
        Ok(body)
    }

    pub(super) fn create_req(name: &str, access: u32, disposition: u32, options: u32) -> CreateRequest {
        CreateRequest {
            requested_oplock_level: 0,
            impersonation_level: impersonation::IMPERSONATION,
            desired_access: access,
            file_attributes: FileAttributes::empty(),
            share_access: share_access::ALL,
            create_disposition: disposition,
            create_options: options,
            name: name.into(),
            contexts: Vec::new(),
        }
    }

    pub(super) fn create(&mut self, name: &str, access: u32, disposition: u32, options: u32) -> Result<CreateResponse, NtStatus> {
        self.call(&Self::create_req(name, access, disposition, options)).ok()
    }

    pub(super) fn open_file(&mut self, name: &str) -> FileId {
        self.create(name, access::GENERIC_READ | access::GENERIC_WRITE | access::DELETE, disposition::OPEN_IF, 0).unwrap().file_id
    }

    pub(super) fn close(&mut self, file_id: FileId) -> Result<CloseResponse, NtStatus> {
        self.call(&CloseRequest { flags: CLOSE_FLAG_POSTQUERY_ATTRIB, file_id }).ok()
    }

    pub(super) fn read(&mut self, file_id: FileId, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let req = ReadRequest { padding: 0x50, flags: 0, length, offset, file_id, minimum_count: 0, remaining_bytes: 0 };
        self.call(&req).ok::<ReadResponse>().map(|r| r.data)
    }

    pub(super) fn write(&mut self, file_id: FileId, offset: u64, data: &[u8]) -> Result<u32, NtStatus> {
        let req = WriteRequest { offset, file_id, remaining_bytes: 0, flags: 0, data: data.to_vec() };
        self.call(&req).ok::<WriteResponse>().map(|r| r.count)
    }

    pub(super) fn list(&mut self, file_id: FileId, pattern: &str, flags: u8, out_len: u32) -> Result<Vec<DirectoryEntry>, NtStatus> {
        let req = QueryDirectoryRequest {
            file_information_class: directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION,
            flags,
            file_index: 0,
            file_id,
            pattern: pattern.into(),
            output_buffer_length: out_len,
        };
        let resp = self.call(&req).ok::<QueryDirectoryResponse>()?;
        Ok(decode_directory(directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, &resp.output, 10_000).unwrap())
    }

    pub(super) fn query(&mut self, file_id: FileId, info_type: u8, class: u8, out_len: u32) -> Resp {
        let req = QueryInfoRequest {
            info_type,
            file_info_class: class,
            output_buffer_length: out_len,
            additional_information: 0,
            flags: 0,
            file_id,
            input: Vec::new(),
        };
        self.call(&req)
    }

    pub(super) fn set<I: InfoClass>(&mut self, file_id: FileId, info: &I) -> Result<(), NtStatus> {
        self.call(&SetInfoRequest::for_class(file_id, info).unwrap()).ok::<SetInfoResponse>().map(drop)
    }

    pub(super) fn ioctl(&mut self, ctl_code: u32, file_id: FileId, input: Vec<u8>, max_output: u32) -> Resp {
        let req = IoctlRequest { ctl_code, file_id, input, max_input_response: 0, max_output_response: max_output, flags: IOCTL_IS_FSCTL };
        self.call(&req)
    }
}

/// Negotiate `dialect`, authenticate alice, and connect to `share`.
pub(super) fn connect_with(server: MemoryServer, dialect: Dialect, share: &str) -> Client {
    let mut c = Client::new(server);
    let resp = c.negotiate(&[dialect]);
    assert_eq!(resp.status(), NtStatus::SUCCESS);
    c.session_setup(USER, PASSWORD).expect("session setup");
    c.tree_connect(share).expect("tree connect");
    c
}

pub(super) fn connect(dialect: Dialect) -> Client {
    connect_with(server(), dialect, "share")
}
