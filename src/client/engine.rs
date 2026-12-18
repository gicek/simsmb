//! Sans-IO connection state: builds request messages and validates response messages.
//!
//! The engine knows nothing about transports or futures. [`Engine::prepare`] turns a request body into the bytes to
//! send (header, MessageId, credits, signature or encryption) and records the single outstanding request;
//! [`Engine::accept`] takes every message received while that request is outstanding and either consumes it
//! (interim response, discarded oplock break) or returns the authenticated final response.
//!
//! Every error from `accept`, except an `Error::Status` for a fully validated error response, poisons the engine:
//! afterwards `prepare` returns `Error::Poisoned`. A request that was prepared but never completed (the caller
//! dropped the future) leaves the engine unusable as well.

use super::config::{EncryptionPolicy, Limits};
use crate::crypto::{
    Cipher, NonceSequence, Role, SessionKeys, SigningAlgorithm, TRANSFORM_HEADER_SIZE, TRANSFORM_PROTOCOL_ID, decrypt, encrypt, sign,
    verify,
};
use crate::env::Environment;
use crate::smb2::{
    BreakNotification, Capabilities, ErrorResponse, Header, HeaderFlags, HeaderId, Message, SecurityMode, ShareType,
    UNSOLICITED_MESSAGE_ID, decode_body, encode_message, has_error_body,
};
use crate::{Command, Dialect, Error, NtStatus, Result};

/// Payload bytes covered by one credit ([MS-SMB2] 3.1.5.2).
pub(crate) const CREDIT_UNIT: usize = 65536;
/// Highest number of credits the engine keeps track of; servers grant far fewer (Windows and Samba: 8192).
const MAX_CREDITS: u32 = 65_535;
/// Compressed message ProtocolId 0xFC 'S' 'M' 'B' ([MS-SMB2] 2.2.42); compression is never negotiated.
const COMPRESSION_PROTOCOL_ID: [u8; 4] = [0xFC, b'S', b'M', b'B'];

/// Values fixed by the NEGOTIATE exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Negotiated {
    pub(crate) dialect: Dialect,
    /// Connection.SupportsMultiCredit: dialect 2.1 or later and SMB2_GLOBAL_CAP_LARGE_MTU.
    pub(crate) multi_credit: bool,
    pub(crate) max_read: u32,
    pub(crate) max_write: u32,
    pub(crate) max_transact: u32,
    /// Connection.CipherId (3.1.1) or AES-128-CCM when a 3.0/3.0.2 server supports encryption.
    pub(crate) cipher: Option<Cipher>,
    pub(crate) signing: SigningAlgorithm,
    pub(crate) server_guid: [u8; 16],
    pub(crate) server_capabilities: Capabilities,
    pub(crate) server_security_mode: SecurityMode,
}

/// How the response to the outstanding request is authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expect {
    /// NEGOTIATE: nothing to verify yet.
    Plain,
    /// SESSION_SETUP: intermediate and error responses cannot be signed; a `STATUS_SUCCESS` response must carry a
    /// valid signature made with the keys installed by [`Engine::install_session`].
    SessionSetup,
    /// Everything after session setup: the response must be encrypted, or signed with a valid signature, and must be
    /// encrypted when the request was.
    Secured,
}

#[derive(Debug)]
struct Pending {
    message_id: u64,
    command: Command,
    session_id: u64,
    tree_id: u32,
    encrypted: bool,
    expect: Expect,
    async_id: Option<u64>,
    /// Interim responses and discarded oplock breaks received so far.
    extra: usize,
}

#[derive(Debug)]
struct Session {
    id: u64,
    keys: SessionKeys,
    nonces: Option<NonceSequence>,
    /// Session.EncryptData.
    encrypt: bool,
    /// Session setup completed: every request is now signed or encrypted.
    established: bool,
}

/// A validated final response.
#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) header: Header,
    /// The complete (decrypted) SMB2 message, header included.
    pub(crate) message: Vec<u8>,
}

impl Response {
    /// Decode the body as `M`.
    pub(crate) fn body<M: Message>(&self) -> Result<M> {
        decode_body(&self.message)
    }
}

/// Outcome of [`Engine::accept`].
#[derive(Debug)]
pub(crate) enum Incoming {
    /// The message was consumed (interim response or unsolicited break); receive the next one.
    Wait,
    /// The final response to the outstanding request, authenticated and matched to it.
    Final(Response),
}

/// Sizes that determine the CreditCharge of a request ([MS-SMB2] 3.1.5.2): bytes sent and the largest response
/// payload expected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Payload {
    pub(crate) send: usize,
    pub(crate) receive: usize,
}

/// The sans-IO SMB2 connection state machine.
#[derive(Debug)]
pub(crate) struct Engine {
    limits: Limits,
    policy: EncryptionPolicy,
    poisoned: bool,
    next_message_id: u64,
    /// Message ids available in Connection.SequenceWindow.
    credits: u32,
    /// Credits the client tries to hold after every response.
    credit_target: u32,
    negotiated: Option<Negotiated>,
    session: Option<Session>,
    /// Pending SessionId learnt from the first SESSION_SETUP response, before keys exist.
    setup_session_id: u64,
    /// Connected trees: TreeId, share type, TreeConnect.EncryptData.
    trees: Vec<(u32, ShareType, bool)>,
    pending: Option<Pending>,
}

impl Engine {
    /// A fresh connection: sequence window { 0 } ([MS-SMB2] 3.2.4.1.6).
    pub(crate) fn new(limits: Limits, policy: EncryptionPolicy) -> Self {
        Self {
            limits,
            policy,
            poisoned: false,
            next_message_id: 0,
            credits: 1,
            credit_target: 1,
            negotiated: None,
            session: None,
            setup_session_id: 0,
            trees: Vec::new(),
            pending: None,
        }
    }

    pub(crate) const fn limits(&self) -> &Limits {
        &self.limits
    }

    pub(crate) const fn negotiated(&self) -> Option<&Negotiated> {
        self.negotiated.as_ref()
    }

    #[cfg(test)]
    pub(crate) const fn credits(&self) -> u32 {
        self.credits
    }

    #[cfg(test)]
    pub(crate) const fn credit_target(&self) -> u32 {
        self.credit_target
    }

    /// Fails with `Error::Poisoned` after a desynchronising error or an abandoned request.
    pub(crate) fn check_usable(&self) -> Result<()> {
        if self.poisoned || self.pending.is_some() { Err(Error::Poisoned) } else { Ok(()) }
    }

    /// Make the engine permanently unusable.
    pub(crate) fn poison(&mut self) {
        self.poisoned = true;
    }

    /// Pass `result` through, poisoning the engine unless it is `Ok` or an error that leaves the connection in sync: a
    /// server status, an invalid argument or a local limit.
    pub(crate) fn guard<T>(&mut self, result: Result<T>) -> Result<T> {
        if let Err(e) = &result
            && !matches!(e, Error::Status { .. } | Error::InvalidArgument(_) | Error::LimitExceeded(_))
        {
            self.poisoned = true;
        }
        result
    }

    /// Record the NEGOTIATE result. The credit target keeps enough credits for the largest request the limits allow.
    pub(crate) fn set_negotiated(&mut self, negotiated: Negotiated) {
        let largest = [self.limits.max_read_bytes, self.limits.max_write_bytes, self.limits.max_transact_bytes]
            .into_iter()
            .zip([negotiated.max_read, negotiated.max_write, negotiated.max_transact])
            .map(|(ours, theirs)| ours.min(theirs) as usize)
            .max()
            .unwrap_or(CREDIT_UNIT);
        let largest_charge = if negotiated.multi_credit { largest.div_ceil(CREDIT_UNIT) } else { 1 };
        // Room for the largest request plus a few small ones; Windows clients keep at least 4 ([MS-SMB2] <112>).
        self.credit_target = u32::try_from(largest_charge).unwrap_or(MAX_CREDITS).saturating_add(8).min(MAX_CREDITS);
        self.negotiated = Some(negotiated);
    }

    /// SessionId assigned by the first SESSION_SETUP response; used in the header of the following requests.
    pub(crate) fn set_setup_session_id(&mut self, id: u64) {
        self.setup_session_id = id;
    }

    /// Install the keys of the session being set up, so that the final SESSION_SETUP response can be verified.
    pub(crate) fn install_session(&mut self, keys: SessionKeys, mut env: &mut dyn Environment) -> Result<()> {
        let cipher = self.negotiated.as_ref().and_then(|n| n.cipher);
        let nonces = cipher.map(|c| NonceSequence::new(c, &mut env)).transpose()?;
        self.session = Some(Session { id: self.setup_session_id, keys, nonces, encrypt: false, established: false });
        Ok(())
    }

    /// Session setup succeeded: from now on every request is signed or encrypted.
    pub(crate) fn establish_session(&mut self, encrypt: bool) -> Result<()> {
        let session = self.session.as_mut().ok_or(Error::InvalidArgument("no session to establish"))?;
        session.encrypt = encrypt;
        session.established = true;
        Ok(())
    }

    pub(crate) fn session_id(&self) -> u64 {
        self.session.as_ref().map_or(self.setup_session_id, |s| s.id)
    }

    /// Every request of the session is encrypted.
    pub(crate) fn session_encrypted(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.encrypt) || self.policy == EncryptionPolicy::Required
    }

    /// Record a connected tree. A TreeId that is already connected is malformed ([MS-SMB2] 3.3.5.7: the server
    /// assigns a new, unique TreeId per tree connect); accepting it would silently replace the tree's share type and
    /// TreeConnect.EncryptData.
    pub(crate) fn add_tree(&mut self, tree_id: u32, share_type: ShareType, encrypt: bool) -> Result<()> {
        if self.trees.iter().any(|&(id, ..)| id == tree_id) {
            return Err(Error::Malformed("TREE_CONNECT returned a TreeId that is already connected"));
        }
        self.trees.push((tree_id, share_type, encrypt));
        Ok(())
    }

    pub(crate) fn remove_tree(&mut self, tree_id: u32) {
        self.trees.retain(|&(id, ..)| id != tree_id);
    }

    /// Share type and effective encryption of a connected tree.
    pub(crate) fn tree(&self, tree_id: u32) -> Option<(ShareType, bool)> {
        self.trees
            .iter()
            .find(|&&(id, ..)| id == tree_id)
            .map(|&(_, share_type, encrypt)| (share_type, encrypt || self.session_encrypted()))
    }

    /// Largest payload a request with this command may carry right now, given `cap`, the credits held and whether
    /// multi-credit requests are possible ([MS-SMB2] 3.2.4.1.5).
    pub(crate) fn payload_budget(&self, cap: usize) -> usize {
        match &self.negotiated {
            Some(n) if n.multi_credit => cap.min((self.credits as usize).saturating_mul(CREDIT_UNIT)),
            _ => cap.min(CREDIT_UNIT),
        }
    }

    /// CreditCharge for the header and the number of credits (message ids) the request consumes.
    fn charge(&self, command: Command, payload: Payload) -> Result<(u16, u32)> {
        let size = payload.send.max(payload.receive);
        let Some(n) = &self.negotiated else { return Ok((0, 1)) };
        if n.multi_credit {
            // [MS-SMB2] 3.2.4.1.5: READ, WRITE, IOCTL and QUERY_DIRECTORY are charged by size, everything else 1.
            if matches!(command, Command::Read | Command::Write | Command::Ioctl | Command::QueryDirectory) {
                let charge = size.saturating_sub(1) / CREDIT_UNIT + 1;
                let charge = u16::try_from(charge).map_err(|_| Error::InvalidArgument("request too large"))?;
                return Ok((charge, u32::from(charge)));
            }
            return Ok((1, 1));
        }
        if size > CREDIT_UNIT {
            return Err(Error::InvalidArgument("request larger than 64 KiB without multi-credit support"));
        }
        // 2.0.2: CreditCharge is reserved and 0. Other dialects without multi-credit: 1, as Windows sends (<121>).
        Ok((if n.dialect == Dialect::Smb202 { 0 } else { 1 }, 1))
    }

    fn should_encrypt(&self, command: Command, tree_id: u32) -> bool {
        // [MS-SMB2] 3.2.4.1.8: never NEGOTIATE or SESSION_SETUP; otherwise when the session, the tree or our policy
        // requires it.
        let Some(session) = &self.session else { return false };
        if !session.established || matches!(command, Command::Negotiate | Command::SessionSetup) {
            return false;
        }
        session.encrypt
            || self.policy == EncryptionPolicy::Required
            || self.trees.iter().any(|&(id, _, encrypt)| id == tree_id && tree_id != 0 && encrypt)
    }

    /// Build the bytes of one request and make it the outstanding request.
    ///
    /// Fails without side effects (and without poisoning) when the engine is busy or poisoned, the request is too
    /// large, or the server has not granted enough credits.
    pub(crate) fn prepare<M: Message>(&mut self, body: &M, tree_id: u32, expect: Expect, payload: Payload) -> Result<Vec<u8>> {
        self.check_usable()?;
        let (credit_charge, consumed) = self.charge(M::COMMAND, payload)?;
        if self.credits < consumed {
            return Err(Error::LimitExceeded("the server has not granted enough credits for this request"));
        }
        let message_id = self.next_message_id;
        let next = message_id.checked_add(u64::from(consumed)).filter(|&n| n < UNSOLICITED_MESSAGE_ID);
        let next = next.ok_or(Error::LimitExceeded("message ids exhausted"))?;
        // [MS-SMB2] 3.2.4.1.2: ask for what this request consumes plus what is missing to reach the target, never 0.
        let remaining = self.credits - consumed;
        let request = self.credit_target.saturating_sub(remaining).max(1).min(u32::from(u16::MAX));
        let session_id = if M::COMMAND == Command::Negotiate { 0 } else { self.session_id() };
        let mut header = Header::new(M::COMMAND);
        header.credit_charge = credit_charge;
        header.credits = u16::try_from(request).unwrap_or(u16::MAX);
        header.message_id = message_id;
        header.id = HeaderId::Sync { reserved: 0, tree_id };
        header.session_id = session_id;
        let mut message = encode_message(&header, body)?;
        if message.len() > crate::framing::MAX_FRAME_LEN {
            return Err(Error::InvalidArgument("request larger than a Direct TCP frame"));
        }
        let encrypted = self.should_encrypt(M::COMMAND, tree_id);
        let wire = match &mut self.session {
            Some(session) if session.established && encrypted => {
                let key = session.keys.sealing_key(Role::Client).ok_or(Error::Security("no encryption key for an encrypted session"))?;
                let nonces = session.nonces.as_mut().ok_or(Error::Security("no encryption key for an encrypted session"))?;
                // Running out of nonces makes the session unusable (DESIGN: exhausting the counter poisons).
                let nonce = match nonces.next() {
                    Ok(nonce) => nonce,
                    Err(e) => {
                        self.poisoned = true;
                        return Err(e);
                    }
                };
                encrypt(key, &nonce, session.id, &message)?
            }
            Some(session) if session.established => {
                let algorithm = self.negotiated.as_ref().map_or(SigningAlgorithm::HmacSha256, |n| n.signing);
                sign(algorithm, session.keys.signing_key(), &mut message, Role::Client, false)?;
                message
            }
            _ => message,
        };
        self.credits -= consumed;
        self.next_message_id = next;
        self.pending = Some(Pending { message_id, command: M::COMMAND, session_id, tree_id, encrypted, expect, async_id: None, extra: 0 });
        Ok(wire)
    }

    /// Process one received message. Errors poison the engine, except `Error::Status` for a validated error response,
    /// which also completes the outstanding request.
    pub(crate) fn accept(&mut self, wire: Vec<u8>) -> Result<Incoming> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let result = self.accept_inner(wire);
        if let Err(e) = &result
            && !matches!(e, Error::Status { .. })
        {
            self.poisoned = true;
        }
        result
    }

    fn accept_inner(&mut self, wire: Vec<u8>) -> Result<Incoming> {
        if self.pending.is_none() {
            return Err(Error::Malformed("message received with no request outstanding"));
        }
        if wire.len() > self.limits.max_message_bytes.saturating_add(TRANSFORM_HEADER_SIZE) {
            return Err(Error::LimitExceeded("server message larger than max_message_bytes"));
        }
        let (message, encrypted) = match wire.first_chunk::<4>() {
            Some(id) if *id == TRANSFORM_PROTOCOL_ID => {
                // [MS-SMB2] 3.2.5.1.1.1: only the session's DecryptionKey can open it; decrypt() checks the
                // header, the SessionId, the tag, and rejects nested transform headers.
                let session = self.session.as_ref().ok_or(Error::Security("encrypted message before session setup"))?;
                let key = session.keys.opening_key(Role::Client).ok_or(Error::Security("encrypted message without encryption keys"))?;
                (decrypt(key, &wire, session.id)?, true)
            }
            Some(id) if *id == COMPRESSION_PROTOCOL_ID => return Err(Error::Unsupported("compressed message")),
            _ => (wire, false),
        };
        if message.len() > self.limits.max_message_bytes {
            return Err(Error::LimitExceeded("server message larger than max_message_bytes"));
        }
        let header = Header::decode(&message)?;
        if !header.is_response() {
            return Err(Error::Malformed("message from the server is not a response"));
        }
        if encrypted && Some(header.session_id) != self.session.as_ref().map(|s| s.id) {
            // [MS-SMB2] 3.2.5.1.1.1: the decrypted header must name the transform header's session.
            return Err(Error::Security("encrypted message names another session"));
        }
        if header.message_id == UNSOLICITED_MESSAGE_ID {
            self.unsolicited(&header, &message, encrypted)?;
            return Ok(Incoming::Wait);
        }
        let pending = self.pending.as_mut().ok_or(Error::Malformed("message received with no request outstanding"))?;
        // [MS-SMB2] 3.2.5.1.2, 3.2.5.1.8: the response must answer the outstanding request.
        if header.message_id != pending.message_id {
            return Err(Error::Malformed("response MessageId does not match the request"));
        }
        if header.command != pending.command {
            return Err(Error::Malformed("response command does not match the request"));
        }
        let async_id = header.async_id();
        if header.status == NtStatus::PENDING {
            // [MS-SMB2] 3.2.5.1.5: an interim response only carries the AsyncId and credits. Its signature is not
            // verified (3.2.5.1.3), so nothing else from it is trusted.
            let async_id = async_id.ok_or(Error::Malformed("STATUS_PENDING in a sync response"))?;
            if pending.async_id.is_some_and(|id| id != async_id) {
                return Err(Error::Malformed("interim responses with different AsyncIds"));
            }
            pending.async_id = Some(async_id);
            pending.extra += 1;
            if pending.extra > self.limits.max_interim_responses {
                return Err(Error::LimitExceeded("too many interim responses"));
            }
            // [MS-SMB2] 3.2.5.1.4 honours its CreditResponse, but the grant is unauthenticated: it may only top the
            // window up to the credit target we ask for anyway, never inflate it.
            let ceiling = self.credit_target.max(self.credits);
            self.credits = self.credits.saturating_add(u32::from(header.credits)).min(ceiling);
            return Ok(Incoming::Wait);
        }
        if let (Some(expected), Some(got)) = (pending.async_id, async_id)
            && expected != got
        {
            return Err(Error::Malformed("final response AsyncId differs from the interim response"));
        }
        if let (Some(got), true) = (header.tree_id(), pending.tree_id != 0)
            && got != pending.tree_id
        {
            return Err(Error::Malformed("response TreeId does not match the request"));
        }
        let (expect, request_session, request_encrypted, command) =
            (pending.expect, pending.session_id, pending.encrypted, pending.command);
        match expect {
            Expect::Plain => {
                if encrypted {
                    return Err(Error::Malformed("encrypted NEGOTIATE response"));
                }
            }
            Expect::SessionSetup => {
                if request_session != 0 && header.session_id != request_session {
                    return Err(Error::Malformed("SESSION_SETUP response for another session"));
                }
                if header.status == NtStatus::SUCCESS {
                    // [MS-SMB2] 3.2.5.3.1: the final response is signed with the new session's signing key; we
                    // require that for every dialect because signing is mandatory here.
                    if encrypted {
                        return Err(Error::Malformed("encrypted SESSION_SETUP response"));
                    }
                    self.verify_signature(&header, &message, header.session_id)?;
                }
            }
            Expect::Secured => {
                if header.session_id != request_session {
                    return Err(Error::Malformed("response SessionId does not match the request"));
                }
                if request_encrypted && !encrypted {
                    return Err(Error::Security("unencrypted response on an encrypted session or share"));
                }
                if !encrypted {
                    self.verify_signature(&header, &message, request_session)?;
                }
            }
        }
        self.grant(u32::from(header.credits));
        self.pending = None;
        if has_error_body(command, header.status) {
            // [MS-SMB2] 2.2.2: validate the ERROR body before reporting the status.
            ErrorResponse::decode(&message)?;
            return Err(Error::Status { command, status: header.status });
        }
        Ok(Incoming::Final(Response { header, message }))
    }

    /// [MS-SMB2] 3.2.5.1.2: MessageId 0xFFFFFFFFFFFFFFFF is only valid for OPLOCK_BREAK. We never request oplocks or
    /// leases, so a well-formed break is discarded; one that claims our session must be authenticated.
    fn unsolicited(&mut self, header: &Header, message: &[u8], encrypted: bool) -> Result<()> {
        if header.command != Command::OplockBreak {
            return Err(Error::Malformed("unsolicited message is not an oplock break"));
        }
        let ours = self.session.as_ref().is_some_and(|s| s.established && s.id == header.session_id && header.session_id != 0);
        if ours && !encrypted {
            self.verify_signature(header, message, header.session_id)?;
        }
        BreakNotification::decode(message)?;
        let pending = self.pending.as_mut().ok_or(Error::Malformed("message received with no request outstanding"))?;
        pending.extra += 1;
        if pending.extra > self.limits.max_interim_responses {
            return Err(Error::LimitExceeded("too many unsolicited messages"));
        }
        Ok(())
    }

    fn verify_signature(&self, header: &Header, message: &[u8], session_id: u64) -> Result<()> {
        let session = self.session.as_ref().filter(|s| s.id == session_id).ok_or(Error::Security("response for an unknown session"))?;
        if !header.flags.contains(HeaderFlags::SIGNED) {
            return Err(Error::Security("unsigned response on a signed session"));
        }
        let algorithm = self.negotiated.as_ref().map_or(SigningAlgorithm::HmacSha256, |n| n.signing);
        verify(algorithm, session.keys.signing_key(), message, Role::Server, false)
    }

    fn grant(&mut self, granted: u32) {
        // [MS-SMB2] 3.2.5.1.4: granted credits extend the sequence window.
        self.credits = self.credits.saturating_add(granted).min(MAX_CREDITS);
    }
}
