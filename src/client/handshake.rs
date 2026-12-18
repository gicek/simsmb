//! NEGOTIATE request construction and response validation ([MS-SMB2] 3.2.4.2.2.2, 3.2.5.2), and the
//! FSCTL_VALIDATE_NEGOTIATE_INFO exchange data ([MS-SMB2] 3.2.5.5, 3.2.5.14.12). Pure functions, no I/O.

use super::config::{ClientConfig, EncryptionPolicy};
use super::engine::Negotiated;
use crate::crypto::{Cipher, SigningAlgorithm};
use crate::env::Environment;
use crate::smb2::{
    Capabilities, HASH_SHA512, NegotiateContext, NegotiateRequest, NegotiateResponse, SecurityMode, ValidateNegotiateInfoRequest,
    ValidateNegotiateInfoResponse, context_type,
};
use crate::{Dialect, Error, Result};

/// Size of the random preauthentication salt; Windows uses 32 bytes ([MS-SMB2] <134>).
const SALT_LEN: usize = 32;
/// [MS-SMB2] <189>: Windows disconnects when MaxTransactSize, MaxReadSize or MaxWriteSize is below 4096.
const MIN_IO_SIZE: u32 = 4096;

/// The SecurityMode we send in NEGOTIATE and SESSION_SETUP: signing is always required (RequireMessageSigning).
pub(crate) const CLIENT_SECURITY_MODE: SecurityMode = SecurityMode::SIGNING_REQUIRED;

/// Build the NEGOTIATE request ([MS-SMB2] 3.2.4.2.2.2).
pub(crate) fn negotiate_request(config: &ClientConfig, env: &mut dyn Environment) -> Result<NegotiateRequest> {
    let max = config.max_dialect();
    // ClientGuid is zero when only 2.0.2 is offered.
    let mut client_guid = [0; 16];
    if max != Dialect::Smb202 {
        env.fill_random(&mut client_guid)?;
    }
    // Capabilities: 0 unless SMB 3.x is offered; then LARGE_MTU, and ENCRYPTION when a usable cipher is configured
    // (AES-128-CCM for a 3.0/3.0.2 maximum, any cipher for 3.1.1).
    let mut capabilities = Capabilities::empty();
    if max.is_smb3() {
        capabilities |= Capabilities::LARGE_MTU;
        let can_encrypt = if max == Dialect::Smb311 { !config.ciphers.is_empty() } else { config.ciphers.contains(&Cipher::Aes128Ccm) };
        if can_encrypt {
            capabilities |= Capabilities::ENCRYPTION;
        }
    }
    let mut contexts = Vec::new();
    if config.dialects.contains(&Dialect::Smb311) {
        let mut salt = vec![0; SALT_LEN];
        env.fill_random(&mut salt)?;
        contexts.push(NegotiateContext::PreauthIntegrity { hash_algorithms: vec![HASH_SHA512], salt });
        if !config.ciphers.is_empty() {
            contexts.push(NegotiateContext::Encryption { ciphers: config.ciphers.iter().map(|c| c.id()).collect() });
        }
        contexts.push(NegotiateContext::NetName(config.server.clone()));
        contexts.push(NegotiateContext::Signing { algorithms: config.signing.iter().map(|a| a.id()).collect() });
    }
    Ok(NegotiateRequest {
        security_mode: CLIENT_SECURITY_MODE,
        capabilities,
        client_guid,
        dialects: config.dialects.iter().map(|d| d.revision()).collect(),
        contexts,
    })
}

/// Validate the NEGOTIATE response against what we offered ([MS-SMB2] 3.2.5.2).
pub(crate) fn process_negotiate(config: &ClientConfig, request: &NegotiateRequest, response: &NegotiateResponse) -> Result<Negotiated> {
    if response.dialect_revision == crate::smb2::DIALECT_WILDCARD {
        // Only a reply to a multi-protocol (SMB1) NEGOTIATE may use the wildcard; we never send one.
        return Err(Error::Malformed("SMB2 wildcard dialect in reply to an SMB2 NEGOTIATE"));
    }
    let dialect = Dialect::from_revision(response.dialect_revision)
        .filter(|d| config.dialects.contains(d))
        .ok_or(Error::Security("server selected a dialect that was not offered"))?;
    if [response.max_transact_size, response.max_read_size, response.max_write_size].iter().any(|&n| n < MIN_IO_SIZE) {
        return Err(Error::Malformed("server maximum I/O size below 4096 bytes"));
    }
    let multi_credit = dialect != Dialect::Smb202 && response.capabilities.contains(Capabilities::LARGE_MTU);
    let (cipher, signing) = match dialect {
        Dialect::Smb202 | Dialect::Smb210 => (None, SigningAlgorithm::HmacSha256),
        Dialect::Smb300 | Dialect::Smb302 => {
            // Connection.SupportsEncryption: CAP_ENCRYPTION in the response; only AES-128-CCM exists here.
            let supported = response.capabilities.contains(Capabilities::ENCRYPTION)
                && request.capabilities.contains(Capabilities::ENCRYPTION)
                && config.ciphers.contains(&Cipher::Aes128Ccm);
            (supported.then_some(Cipher::Aes128Ccm), SigningAlgorithm::AesCmac)
        }
        Dialect::Smb311 => process_contexts(config, request, response)?,
    };
    if config.encryption == EncryptionPolicy::Required && cipher.is_none() {
        // Checked before SESSION_SETUP, so no credentials or authentication tokens are ever sent.
        return Err(Error::Unsupported("encryption required but the negotiated dialect or server cannot encrypt"));
    }
    Ok(Negotiated {
        dialect,
        multi_credit,
        max_read: response.max_read_size,
        max_write: response.max_write_size,
        max_transact: response.max_transact_size,
        cipher,
        signing,
        server_guid: response.server_guid,
        server_capabilities: response.capabilities,
        server_security_mode: response.security_mode,
    })
}

/// SMB 3.1.1 negotiate contexts ([MS-SMB2] 3.2.5.2). The decoder already rejects duplicates of the unique context
/// types and empty algorithm lists.
fn process_contexts(
    config: &ClientConfig,
    request: &NegotiateRequest,
    response: &NegotiateResponse,
) -> Result<(Option<Cipher>, SigningAlgorithm)> {
    let mut preauth = None;
    let mut cipher = None;
    let mut signing = None;
    for context in &response.contexts {
        match context {
            NegotiateContext::PreauthIntegrity { hash_algorithms, .. } => {
                if hash_algorithms.as_slice() != [HASH_SHA512] {
                    return Err(Error::Security("server selected a preauthentication hash that was not offered"));
                }
                preauth = Some(());
            }
            NegotiateContext::Encryption { ciphers } => {
                let [id] = ciphers.as_slice() else { return Err(Error::Malformed("encryption context must name one cipher")) };
                if *id != 0 {
                    let chosen = Cipher::from_id(*id)
                        .filter(|c| config.ciphers.contains(c))
                        .ok_or(Error::Security("server selected a cipher that was not offered"))?;
                    cipher = Some(chosen);
                }
            }
            NegotiateContext::Signing { algorithms } => {
                let [id] = algorithms.as_slice() else { return Err(Error::Malformed("signing context must name one algorithm")) };
                let chosen = SigningAlgorithm::from_id(*id)
                    .filter(|a| config.signing.contains(a))
                    .ok_or(Error::Security("server selected a signing algorithm that was not offered"))?;
                signing = Some(chosen);
            }
            NegotiateContext::Other { context_type: t, .. } if *t == context_type::COMPRESSION_CAPABILITIES => {
                // We never offer compression, so the server must not select it.
                return Err(Error::Security("server sent a compression context that was not offered"));
            }
            NegotiateContext::Other { context_type: t, .. }
                if *t == context_type::RDMA_TRANSFORM_CAPABILITIES || *t == context_type::TRANSPORT_CAPABILITIES =>
            {
                return Err(Error::Security("server sent a negotiate context that was not offered"));
            }
            NegotiateContext::NetName(_) | NegotiateContext::Other { .. } => {}
        }
    }
    if preauth.is_none() {
        return Err(Error::Malformed("SMB 3.1.1 NEGOTIATE response without a preauthentication context"));
    }
    let offered_encryption = request.contexts.iter().any(|c| matches!(c, NegotiateContext::Encryption { .. }));
    if cipher.is_some() && !offered_encryption {
        return Err(Error::Security("server selected a cipher that was not offered"));
    }
    // Without a signing context the server uses AES-CMAC ([MS-SMB2] 3.1.4.1); it must still be one we accept.
    let signing = match signing {
        Some(algorithm) => algorithm,
        None if config.signing.contains(&SigningAlgorithm::AesCmac) => SigningAlgorithm::AesCmac,
        None => return Err(Error::Unsupported("server does not support the configured signing algorithms")),
    };
    Ok((cipher, signing))
}

/// VALIDATE_NEGOTIATE_INFO request: our NEGOTIATE parameters ([MS-SMB2] 3.2.5.5).
pub(crate) fn validate_negotiate_request(request: &NegotiateRequest) -> ValidateNegotiateInfoRequest {
    ValidateNegotiateInfoRequest {
        capabilities: request.capabilities,
        guid: request.client_guid,
        security_mode: request.security_mode,
        dialects: request.dialects.clone(),
    }
}

/// [MS-SMB2] 3.2.5.14.12: the reply must repeat the server's NEGOTIATE response exactly.
pub(crate) fn check_validate_negotiate(negotiated: &Negotiated, reply: &ValidateNegotiateInfoResponse) -> Result<()> {
    let expected = ValidateNegotiateInfoResponse {
        capabilities: negotiated.server_capabilities,
        guid: negotiated.server_guid,
        security_mode: negotiated.server_security_mode,
        dialect: negotiated.dialect.revision(),
    };
    if *reply == expected { Ok(()) } else { Err(Error::Security("VALIDATE_NEGOTIATE_INFO does not match the NEGOTIATE response")) }
}

/// FSCTL_VALIDATE_NEGOTIATE_INFO is required when the dialect is not 3.1.1 but the highest offered one is 3.x
/// ([MS-SMB2] 3.2.5.5, with RequireSecureNegotiate always TRUE).
pub(crate) fn needs_validate_negotiate(config: &ClientConfig, dialect: Dialect) -> bool {
    dialect != Dialect::Smb311 && config.max_dialect().is_smb3()
}
