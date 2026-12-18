//! NTLMv2 ([MS-NLMP]): client and (test-server) acceptor roles.

mod crypto;
pub(crate) mod messages;
mod session;

#[cfg(test)]
pub(super) mod tests;

pub(crate) use session::{NtlmSession, Role};

use super::Credentials;
use crate::codec::utf16le;
use crate::env::Environment;
use crate::{Error, Result};
use crypto::{compute_response, eq_ignore_case, filetime, hmac_md5, ntowfv2, rc4k, responses_from_temp};
use messages::{AuthenticateMessage, AvPairs, ChallengeMessage, NegotiateMessage, NtlmV2ClientChallenge, Version, av, flags};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Flags the client requests (DESIGN `auth`): NTLMv2 with extended session security, 128-bit keys, key exchange.
pub(crate) const CLIENT_FLAGS: u32 = flags::UNICODE
    | flags::REQUEST_TARGET
    | flags::SIGN
    | flags::SEAL
    | flags::NTLM
    | flags::ALWAYS_SIGN
    | flags::EXTENDED_SESSIONSECURITY
    | flags::TARGET_INFO
    | flags::VERSION
    | flags::NEGOTIATE_128
    | flags::KEY_EXCH
    | flags::NEGOTIATE_56;

/// Flags a CHALLENGE must carry. UNICODE, EXTENDED_SESSIONSECURITY and TARGET_INFO make NTLMv2 with session
/// security possible at all (a challenge without them is an NTLMv1 / downgrade answer); SIGN and 128 are needed
/// for a meaningful 128-bit mechListMIC ([MS-NLMP] 3.1.5.1.2, ClientRequire128bitEncryption).
const REQUIRED_FLAGS: u32 = flags::UNICODE | flags::EXTENDED_SESSIONSECURITY | flags::TARGET_INFO | flags::SIGN | flags::NEGOTIATE_128;

/// Offset of the MIC field and its end in an AUTHENTICATE message.
const MIC: std::ops::Range<usize> = AuthenticateMessage::MIC_OFFSET..AuthenticateMessage::MIC_OFFSET + 16;

/// NTLMv2 initiator. Call [`Self::negotiate`] once, then [`Self::authenticate`] with the server's CHALLENGE.
#[derive(Debug)]
pub(crate) struct NtlmClient {
    credentials: Credentials,
    target_spn: String,
    negotiate: Option<Vec<u8>>,
}

impl NtlmClient {
    /// `target_spn` is sent as MsvAvTargetName, for SMB `cifs/<server>`.
    pub(crate) fn new(credentials: Credentials, target_spn: impl Into<String>) -> Self {
        Self { credentials, target_spn: target_spn.into(), negotiate: None }
    }

    pub(crate) fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// NEGOTIATE_MESSAGE ([MS-NLMP] 2.2.1.1) with [`CLIENT_FLAGS`] and no domain or workstation.
    pub(crate) fn negotiate(&mut self) -> Vec<u8> {
        let message =
            NegotiateMessage { flags: CLIENT_FLAGS, domain: Vec::new(), workstation: Vec::new(), version: Some(Version::CURRENT) };
        let bytes = message.encode().unwrap_or_else(|_| unreachable!("empty payloads fit"));
        self.negotiate = Some(bytes.clone());
        bytes
    }

    /// Processes a CHALLENGE_MESSAGE and builds the AUTHENTICATE_MESSAGE ([MS-NLMP] 3.1.5.1.2).
    ///
    /// Refuses anonymous credentials, challenges without the [`REQUIRED_FLAGS`], and target info without
    /// MsvAvNbComputerName / MsvAvNbDomainName. Copies the server AV pairs, sets MsvAvFlags bit 0x2, a zero
    /// MsvAvChannelBindings and MsvAvTargetName; uses the server timestamp when present (then the LM response is
    /// Z(24)), otherwise `env.now()` and LMv2. Always sends a MIC. With KEY_EXCH a random ExportedSessionKey is
    /// RC4-encrypted with KeyExchangeKey.
    pub(crate) fn authenticate<E: Environment + ?Sized>(&mut self, challenge: &[u8], env: &mut E) -> Result<(Vec<u8>, NtlmSession)> {
        let negotiate = self.negotiate.take().ok_or(Error::InvalidArgument("NTLM negotiate() must precede authenticate()"))?;
        let credentials = &self.credentials;
        if credentials.user().is_empty() {
            return Err(Error::Unsupported("anonymous authentication"));
        }
        let message = ChallengeMessage::decode(challenge)?;
        if message.flags & REQUIRED_FLAGS != REQUIRED_FLAGS {
            return Err(Error::Security("server did not offer NTLMv2 with 128-bit extended session security"));
        }
        let mut info = message.target_info.ok_or(Error::Malformed("missing NTLM target info"))?;
        // [MS-NLMP] 3.1.5.1.2: both NetBIOS names are required when integrity is requested.
        if info.get(av::NB_COMPUTER_NAME).is_none() || info.get(av::NB_DOMAIN_NAME).is_none() {
            return Err(Error::Auth("NTLM target info lacks the server NetBIOS names"));
        }
        let negotiated = message.flags & CLIENT_FLAGS;
        let server_time = info.timestamp();
        let timestamp = match server_time {
            Some(t) => t,
            None => filetime(env.now())?,
        };
        let mut client_challenge = [0; 8];
        env.fill_random(&mut client_challenge)?;
        info.set(av::FLAGS, (info.flags().unwrap_or(0) | av::FLAG_MIC_PRESENT).to_le_bytes().to_vec());
        info.set(av::CHANNEL_BINDINGS, vec![0; 16]);
        info.set(av::TARGET_NAME, utf16le(&self.target_spn));

        let response_key = ntowfv2(credentials.password(), credentials.user(), credentials.domain());
        let responses = compute_response(&response_key, &message.server_challenge, &client_challenge, timestamp, &info)?;
        // [MS-NLMP] 3.1.5.1.2: with a server timestamp the LM response SHOULD be Z(24).
        let lm_response = if server_time.is_some() { vec![0; 24] } else { responses.lm_response };
        let key_exchange_key = responses.session_base_key;
        let (exported, encrypted_session_key) = if negotiated & flags::KEY_EXCH != 0 {
            let mut exported = Zeroizing::new([0; 16]);
            env.fill_random(&mut exported[..])?;
            let encrypted = rc4k(&key_exchange_key, &exported).to_vec();
            (exported, encrypted)
        } else {
            (key_exchange_key, Vec::new())
        };
        let mut bytes = AuthenticateMessage {
            flags: negotiated,
            lm_response,
            nt_response: responses.nt_response,
            domain: credentials.domain().to_owned(),
            user: credentials.user().to_owned(),
            workstation: credentials.workstation().unwrap_or_default().to_owned(),
            encrypted_session_key,
            version: (negotiated & flags::VERSION != 0).then_some(Version::CURRENT),
            mic: Some([0; 16]),
        }
        .encode()?;
        let mic = hmac_md5(&exported[..], &[&negotiate, challenge, &bytes]);
        bytes[MIC].copy_from_slice(&mic);
        Ok((bytes, NtlmSession::new(exported, negotiated, Role::Client)))
    }
}

/// Target information advertised by [`NtlmServer`] in its CHALLENGE ([MS-NLMP] 2.2.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerTargetInfo {
    pub(crate) nb_domain_name: String,
    pub(crate) nb_computer_name: String,
    pub(crate) dns_domain_name: Option<String>,
    pub(crate) dns_computer_name: Option<String>,
    /// Send MsvAvTimestamp (taken from the environment clock).
    pub(crate) timestamp: bool,
}

/// Who authenticated, as returned by [`NtlmServer::authenticate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthenticatedUser {
    /// User and domain as sent by the client.
    pub(crate) user: String,
    pub(crate) domain: String,
    /// The client sent an NTLM MIC (MsvAvFlags bit 0x2), so SPNEGO must carry a mechListMIC.
    pub(crate) mic_present: bool,
}

#[derive(Clone, Debug)]
struct Pending {
    negotiate: Vec<u8>,
    challenge: Vec<u8>,
    server_challenge: [u8; 8],
    flags: u32,
}

/// NTLMv2 acceptor for the in-memory test server. One instance handles one authentication; clone a configured
/// prototype per session setup.
#[derive(Clone, Debug)]
pub(crate) struct NtlmServer {
    target: ServerTargetInfo,
    /// Accounts; matching is case-insensitive and an account with an empty domain matches any client domain.
    accounts: Vec<Credentials>,
    key_exchange: bool,
    require_mic: bool,
    pending: Option<Pending>,
}

impl NtlmServer {
    /// A server offering key exchange and requiring the MIC.
    pub(crate) fn new(target: ServerTargetInfo, accounts: Vec<Credentials>) -> Self {
        Self { target, accounts, key_exchange: true, require_mic: true, pending: None }
    }

    /// Offer NTLMSSP_NEGOTIATE_KEY_EXCH (default true).
    pub(crate) fn with_key_exchange(mut self, enabled: bool) -> Self {
        self.key_exchange = enabled;
        self
    }

    /// Reject AUTHENTICATE messages without a MIC (default true).
    pub(crate) fn with_require_mic(mut self, required: bool) -> Self {
        self.require_mic = required;
        self
    }

    /// Processes a NEGOTIATE_MESSAGE and returns the CHALLENGE_MESSAGE ([MS-NLMP] 3.2.5.1.1).
    pub(crate) fn challenge<E: Environment + ?Sized>(&mut self, negotiate: &[u8], env: &mut E) -> Result<Vec<u8>> {
        let request = NegotiateMessage::decode(negotiate)?;
        let required = flags::UNICODE | flags::EXTENDED_SESSIONSECURITY | flags::SIGN | flags::NEGOTIATE_128;
        if request.flags & required != required {
            return Err(Error::Unsupported("client did not request NTLMv2 with 128-bit extended session security"));
        }
        let offered = if self.key_exchange { CLIENT_FLAGS } else { CLIENT_FLAGS & !flags::KEY_EXCH };
        let flags = (request.flags & offered) | flags::TARGET_INFO | flags::TARGET_TYPE_SERVER;
        let mut server_challenge = [0; 8];
        env.fill_random(&mut server_challenge)?;
        let t = &self.target;
        let mut info = AvPairs::default();
        info.set(av::NB_DOMAIN_NAME, utf16le(&t.nb_domain_name));
        info.set(av::NB_COMPUTER_NAME, utf16le(&t.nb_computer_name));
        for (id, name) in [(av::DNS_DOMAIN_NAME, &t.dns_domain_name), (av::DNS_COMPUTER_NAME, &t.dns_computer_name)] {
            if let Some(name) = name {
                info.set(id, utf16le(name));
            }
        }
        if t.timestamp {
            info.set(av::TIMESTAMP, filetime(env.now())?.to_le_bytes().to_vec());
        }
        let target_name = if flags & flags::REQUEST_TARGET != 0 { utf16le(&t.nb_computer_name) } else { Vec::new() };
        let version = (flags & flags::VERSION != 0).then_some(Version::CURRENT);
        let challenge = ChallengeMessage { flags, server_challenge, target_name, target_info: Some(info), version }.encode()?;
        self.pending = Some(Pending { negotiate: negotiate.to_vec(), challenge: challenge.clone(), server_challenge, flags });
        Ok(challenge)
    }

    /// Verifies an AUTHENTICATE_MESSAGE ([MS-NLMP] 3.2.5.1.2): NTProofStr against the account table, the
    /// encrypted session key, and the MIC when MsvAvFlags announces one. Unknown users and wrong passwords fail
    /// with the same [`Error::Auth`].
    pub(crate) fn authenticate(&mut self, message: &[u8]) -> Result<(NtlmSession, AuthenticatedUser)> {
        let pending = self.pending.take().ok_or(Error::InvalidArgument("NTLM challenge() must precede authenticate()"))?;
        let msg = AuthenticateMessage::decode(message)?;
        if msg.user.is_empty() || msg.nt_response.is_empty() {
            return Err(Error::Auth("anonymous authentication refused"));
        }
        if msg.nt_response.len() <= 24 {
            return Err(Error::Auth("NTLMv1 response refused"));
        }
        let required = flags::UNICODE | flags::EXTENDED_SESSIONSECURITY | flags::SIGN | flags::NEGOTIATE_128;
        if msg.flags & required != required {
            return Err(Error::Auth("client did not negotiate NTLMv2 with 128-bit extended session security"));
        }
        if msg.flags & flags::KEY_EXCH != 0 && pending.flags & flags::KEY_EXCH == 0 {
            return Err(Error::Malformed("client used key exchange the server did not offer"));
        }
        const LOGON_FAILURE: Error = Error::Auth("unknown user or wrong password");
        let account = self
            .accounts
            .iter()
            .find(|a| eq_ignore_case(a.user(), &msg.user) && (a.domain().is_empty() || eq_ignore_case(a.domain(), &msg.domain)))
            .ok_or(LOGON_FAILURE)?;
        let response_key = ntowfv2(account.password(), &msg.user, &msg.domain);
        let (proof, temp) = msg.nt_response.split_at(16);
        let client = NtlmV2ClientChallenge::decode(temp)?;
        let expected = responses_from_temp(&response_key, &pending.server_challenge, &client.client_challenge, temp);
        if !bool::from(expected.nt_proof().ct_eq(proof)) {
            return Err(LOGON_FAILURE);
        }
        let key_exchange_key = expected.session_base_key;
        let exported = if msg.flags & flags::KEY_EXCH != 0 {
            // [MS-NLMP] 3.2.5.1.2: a valid EncryptedRandomSessionKey is mandatory with KEY_EXCH.
            let encrypted: &[u8; 16] =
                msg.encrypted_session_key.as_slice().try_into().map_err(|_| Error::Malformed("bad encrypted session key length"))?;
            rc4k(&key_exchange_key, encrypted)
        } else {
            key_exchange_key
        };
        let mic_present = msg.mic.is_some();
        match msg.mic {
            Some(mic) => {
                let mut zeroed = message.to_vec();
                zeroed[MIC].fill(0);
                let expected = hmac_md5(&exported[..], &[&pending.negotiate, &pending.challenge, &zeroed]);
                if !bool::from(expected.ct_eq(&mic)) {
                    return Err(Error::Auth("NTLM MIC mismatch"));
                }
            }
            None if self.require_mic => return Err(Error::Auth("NTLM MIC missing")),
            None => {}
        }
        let session = NtlmSession::new(exported, msg.flags, Role::Server);
        Ok((session, AuthenticatedUser { user: msg.user, domain: msg.domain, mic_present }))
    }
}
