//! Authentication: NTLMv2 ([MS-NLMP]) inside SPNEGO ([RFC 4178], [MS-SPNG]).
//!
//! The SMB client drives an [`Authenticator`]; the in-memory test server drives a [`ServerAuthenticator`].
//!
//! ```text
//! client                                          server
//! start(NEGOTIATE response buffer)  -> token1 ->  accept(token1) = Continue(token2)      [NTLM NEGOTIATE / CHALLENGE]
//! step(token2) = LastToken{token3, session_key}
//!                                   -> token3 ->  accept(token3) = Done{token4, ...}     [NTLM AUTHENTICATE + mechListMIC]
//! finish(Some(token4))                                                                   [server mechListMIC verified]
//! ```

pub(crate) mod ntlm;
pub(crate) mod spnego;

#[cfg(test)]
mod tests;

use crate::env::Environment;
use crate::{Error, Result};
use ntlm::{NtlmClient, NtlmServer, NtlmSession};
use spnego::{MechTypeList, NTLMSSP_OID, NegState, NegTokenInit, NegTokenResp};
use std::fmt;
use zeroize::Zeroizing;

/// User credentials for NTLMv2 authentication.
///
/// The password is held in memory that is zeroed on drop and is never printed: the [`Debug`] output shows
/// `password: "<redacted>"`.
///
/// ```ignore
/// let credentials = Credentials::new("alice", "correct horse").with_domain("EXAMPLE");
/// ```
#[allow(unreachable_pub)] // Re-exported from the crate root together with the client.
#[derive(Clone)]
pub struct Credentials {
    user: String,
    domain: String,
    password: Zeroizing<String>,
    workstation: Option<String>,
}

#[allow(unreachable_pub)]
impl Credentials {
    /// Credentials for `user` with `password`, an empty domain and no workstation name.
    ///
    /// An empty user name is accepted here but refused when authenticating: anonymous sessions are not supported.
    #[must_use]
    pub fn new(user: impl Into<String>, password: impl Into<String>) -> Self {
        Self { user: user.into(), domain: String::new(), password: Zeroizing::new(password.into()), workstation: None }
    }

    /// Sets the user's domain (or the server name for a local account). It is sent and hashed as given; NTLMv2
    /// does not upper-case the domain.
    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = domain.into();
        self
    }

    /// Sets the workstation name sent in the NTLM AUTHENTICATE message. Purely informational.
    #[must_use]
    pub fn with_workstation(mut self, workstation: impl Into<String>) -> Self {
        self.workstation = Some(workstation.into());
        self
    }

    /// User name.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Domain name (possibly empty).
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Workstation name, if set.
    #[must_use]
    pub fn workstation(&self) -> Option<&str> {
        self.workstation.as_deref()
    }

    pub(crate) fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .field("domain", &self.domain)
            .field("password", &"<redacted>")
            .field("workstation", &self.workstation)
            .finish()
    }
}

/// Output of [`Authenticator::step`]: the last client token and the session key.
pub(crate) struct LastToken {
    /// Security buffer for the final SESSION_SETUP request.
    pub(crate) token: Vec<u8>,
    /// ExportedSessionKey, the SMB session key. Known before the final response so that its signature can be
    /// checked.
    pub(crate) session_key: Zeroizing<[u8; 16]>,
}

impl fmt::Debug for LastToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LastToken").field("token_len", &self.token.len()).finish_non_exhaustive()
    }
}

#[derive(Debug)]
enum ClientState {
    Initial,
    NegotiateSent,
    AuthenticateSent(Box<NtlmSession>),
    Done,
    Failed,
}

/// Client side of SPNEGO/NTLMv2 for SMB SESSION_SETUP.
///
/// 1. [`Self::start`] with the NEGOTIATE response security buffer → first SESSION_SETUP token. The server
///    answers `STATUS_MORE_PROCESSING_REQUIRED`.
/// 2. [`Self::step`] with that response's buffer → [`LastToken`] for the second SESSION_SETUP, plus the session key.
/// 3. [`Self::finish`] with the final (`STATUS_SUCCESS`) response's buffer, verifying the server's mechListMIC.
///
/// Calls out of order fail with [`Error::InvalidArgument`]; any failure makes every later call fail.
#[derive(Debug)]
pub(crate) struct Authenticator {
    ntlm: NtlmClient,
    mech_types: MechTypeList,
    state: ClientState,
}

impl Authenticator {
    /// `server` is the server name used in the MsvAvTargetName SPN `cifs/<server>`.
    pub(crate) fn new(credentials: Credentials, server: &str) -> Self {
        Self {
            ntlm: NtlmClient::new(credentials, format!("cifs/{server}")),
            mech_types: MechTypeList::new(&[NTLMSSP_OID]),
            state: ClientState::Initial,
        }
    }

    /// Checks the server's NegTokenInit2 hints (an empty buffer is accepted: the server gave none) and returns
    /// the NegTokenInit offering only NTLMSSP with an optimistic NTLM NEGOTIATE.
    pub(crate) fn start(&mut self, server_hints: &[u8]) -> Result<Vec<u8>> {
        self.transition(|this, state| {
            let ClientState::Initial = state else { return Err(out_of_order()) };
            if this.ntlm.credentials().user().is_empty() {
                return Err(Error::Unsupported("anonymous authentication"));
            }
            if !server_hints.is_empty() {
                // [MS-SPNG] 3.3.5.2: process the hints; a hint list without NTLMSSP means NTLM cannot work.
                let hints = NegTokenInit::decode(server_hints)?;
                if hints.mech_types.is_some_and(|m| !m.contains(NTLMSSP_OID)) {
                    return Err(Error::Unsupported("server does not offer NTLM"));
                }
            }
            let token =
                NegTokenInit { mech_types: Some(this.mech_types.clone()), mech_token: Some(this.ntlm.negotiate()), neg_hints: false };
            Ok((ClientState::NegotiateSent, token.encode()))
        })
    }

    /// Processes the server's NegTokenResp carrying the NTLM CHALLENGE and returns the NegTokenResp carrying the
    /// AUTHENTICATE message and our mechListMIC (NTLM GSS_GetMIC over the DER MechTypeList we sent).
    pub(crate) fn step<E: Environment + ?Sized>(&mut self, server_token: &[u8], env: &mut E) -> Result<LastToken> {
        self.transition(|this, state| {
            let ClientState::NegotiateSent = state else { return Err(out_of_order()) };
            let resp = NegTokenResp::decode(server_token)?;
            match resp.neg_state {
                Some(NegState::AcceptIncomplete | NegState::RequestMic) => {}
                Some(NegState::Reject) => return Err(Error::Auth("server rejected the SPNEGO negotiation")),
                // negState is required in the first reply ([RFC 4178] 4.2.2); completion needs our AUTHENTICATE.
                Some(NegState::AcceptCompleted) | None => return Err(Error::Malformed("unexpected SPNEGO negState")),
            }
            if resp.supported_mech.as_deref().is_some_and(|m| m != NTLMSSP_OID) {
                return Err(Error::Unsupported("server selected a mechanism other than NTLM"));
            }
            if resp.mech_list_mic.is_some() {
                return Err(Error::Malformed("mechListMIC before the security context exists"));
            }
            let challenge = resp.response_token.ok_or(Error::Malformed("SPNEGO response without an NTLM challenge"))?;
            let (authenticate, mut session) = this.ntlm.authenticate(&challenge, env)?;
            let mic = session.sign_mech_list(&this.mech_types.der)?;
            let token =
                NegTokenResp { response_token: Some(authenticate), mech_list_mic: Some(mic.to_vec()), ..NegTokenResp::default() }.encode();
            let session_key = Zeroizing::new(*session.session_key());
            Ok((ClientState::AuthenticateSent(Box::new(session)), LastToken { token, session_key }))
        })
    }

    /// Verifies the server's final NegTokenResp: negState accept-completed (or absent) and a valid mechListMIC.
    ///
    /// The mechListMIC is mandatory because we always send the NTLM MIC: [MS-SPNG] 3.1.5.1 product note <8>
    /// states that when NTLM is the preferred mechanism and the client includes a MIC in the AUTHENTICATE
    /// message, "the mechListMIC field becomes mandatory in order for the authentication to succeed". A
    /// missing final token or a token without mechListMIC therefore fails, which also defeats an attacker
    /// stripping the MIC to hide a tampered mechanism list.
    pub(crate) fn finish(&mut self, final_token: Option<&[u8]>) -> Result<()> {
        self.transition(|this, state| {
            let ClientState::AuthenticateSent(mut session) = state else { return Err(out_of_order()) };
            let token = final_token.filter(|t| !t.is_empty()).ok_or(Error::Security("server sent no SPNEGO mechListMIC"))?;
            let resp = NegTokenResp::decode(token)?;
            match resp.neg_state {
                Some(NegState::AcceptCompleted) | None => {}
                Some(NegState::Reject) => return Err(Error::Auth("server rejected the authentication")),
                Some(_) => return Err(Error::Malformed("unexpected SPNEGO negState")),
            }
            if resp.response_token.is_some() {
                return Err(Error::Malformed("unexpected NTLM token after AUTHENTICATE"));
            }
            let mic = resp.mech_list_mic.ok_or(Error::Security("server sent no SPNEGO mechListMIC"))?;
            session.verify_mech_list(&this.mech_types.der, &mic)?;
            Ok((ClientState::Done, ()))
        })
    }

    /// Runs `f` on the current state; on error the authenticator is left in `Failed`.
    fn transition<T>(&mut self, f: impl FnOnce(&mut Self, ClientState) -> Result<(ClientState, T)>) -> Result<T> {
        let state = std::mem::replace(&mut self.state, ClientState::Failed);
        let (next, out) = f(self, state)?;
        self.state = next;
        Ok(out)
    }
}

fn out_of_order() -> Error {
    Error::InvalidArgument("authentication step called out of order or after a failure")
}

/// Result of [`ServerAuthenticator::accept`].
pub(crate) enum ServerStep {
    /// Send `token` with `STATUS_MORE_PROCESSING_REQUIRED`.
    Continue(Vec<u8>),
    /// Authentication succeeded: send `token` with `STATUS_SUCCESS`.
    Done { token: Vec<u8>, session_key: Zeroizing<[u8; 16]>, user: String, domain: String },
}

impl fmt::Debug for ServerStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continue(token) => f.debug_tuple("Continue").field(&token.len()).finish(),
            Self::Done { user, domain, .. } => f.debug_struct("Done").field("user", user).field("domain", domain).finish_non_exhaustive(),
        }
    }
}

#[derive(Debug)]
enum ServerState {
    Initial,
    ChallengeSent(MechTypeList),
    Done,
    Failed,
}

/// Acceptor side of SPNEGO/NTLMv2 for the in-memory test server.
#[derive(Debug)]
pub(crate) struct ServerAuthenticator {
    ntlm: NtlmServer,
    state: ServerState,
}

impl ServerAuthenticator {
    pub(crate) fn new(ntlm: NtlmServer) -> Self {
        Self { ntlm, state: ServerState::Initial }
    }

    /// NegTokenInit2 for the NEGOTIATE response security buffer ([MS-SPNG] 3.2.5.2): mechTypes = NTLMSSP and
    /// the standard negHints.
    pub(crate) fn negotiate_hints() -> Vec<u8> {
        NegTokenInit { mech_types: Some(MechTypeList::new(&[NTLMSSP_OID])), mech_token: None, neg_hints: true }.encode()
    }

    /// Processes one client SESSION_SETUP token.
    pub(crate) fn accept<E: Environment + ?Sized>(&mut self, token: &[u8], env: &mut E) -> Result<ServerStep> {
        let state = std::mem::replace(&mut self.state, ServerState::Failed);
        let (next, step) = match state {
            ServerState::Initial => {
                let init = NegTokenInit::decode(token)?;
                let mech_types = init.mech_types.ok_or(Error::Malformed("NegTokenInit without mechTypes"))?;
                // Only an optimistic NTLM token for the client's first choice is supported.
                if mech_types.oids.first().map(Vec::as_slice) != Some(NTLMSSP_OID) {
                    return Err(Error::Unsupported("client does not prefer NTLM"));
                }
                let negotiate = init.mech_token.ok_or(Error::Malformed("NegTokenInit without an NTLM token"))?;
                let challenge = self.ntlm.challenge(&negotiate, env)?;
                let resp = NegTokenResp {
                    neg_state: Some(NegState::AcceptIncomplete),
                    supported_mech: Some(NTLMSSP_OID.to_vec()),
                    response_token: Some(challenge),
                    mech_list_mic: None,
                };
                (ServerState::ChallengeSent(mech_types), ServerStep::Continue(resp.encode()))
            }
            ServerState::ChallengeSent(mech_types) => {
                let resp = NegTokenResp::decode(token)?;
                if !matches!(resp.neg_state, None | Some(NegState::AcceptIncomplete)) {
                    return Err(Error::Malformed("unexpected SPNEGO negState from client"));
                }
                let authenticate = resp.response_token.ok_or(Error::Malformed("SPNEGO response without an NTLM token"))?;
                let (mut session, user) = self.ntlm.authenticate(&authenticate)?;
                // [MS-SPNG] 3.1.5.1 note <8>: with an NTLM MIC the mechListMIC is mandatory. Verify it over the
                // MechTypeList bytes the client sent, then answer with our own.
                let mech_list_mic = match resp.mech_list_mic {
                    Some(mic) => {
                        session.verify_mech_list(&mech_types.der, &mic)?;
                        Some(session.sign_mech_list(&mech_types.der)?.to_vec())
                    }
                    None if user.mic_present => return Err(Error::Auth("client sent no SPNEGO mechListMIC")),
                    None => None,
                };
                let token = NegTokenResp { neg_state: Some(NegState::AcceptCompleted), mech_list_mic, ..NegTokenResp::default() }.encode();
                let done =
                    ServerStep::Done { token, session_key: Zeroizing::new(*session.session_key()), user: user.user, domain: user.domain };
                (ServerState::Done, done)
            }
            ServerState::Done | ServerState::Failed => return Err(out_of_order()),
        };
        self.state = next;
        Ok(step)
    }
}
