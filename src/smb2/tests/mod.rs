//! Tests over real byte vectors (see `vectors`, and `testdata/windows/` for Windows-only ones), plus truncation,
//! StructureSize, boundary-value and mutation tests that run every decoder over every vector.

mod vectors;

use std::fmt::Debug;

use super::*;
use crate::{Dialect, NtStatus};
use vectors::*;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Decode a vector as `M` (header checks included) and return both.
fn decode<M: Message>(v: &str) -> (Header, M) {
    decode_message::<M>(&hex(v)).unwrap()
}

/// Decode `v` as `M`, re-encode with the decoded header, and compare with the vector after applying `patches`
/// (bytes in the vector that our encoder writes differently, each documented at the call site) and keeping only the
/// first `len` bytes of the vector (compound padding the encoder does not produce).
fn assert_reencodes_with<M: Message>(v: &str, patches: &[(usize, &[u8])], len: Option<usize>) {
    let mut expected = hex(v);
    let (header, message) = decode_message::<M>(&expected).unwrap();
    for (at, bytes) in patches {
        expected[*at..at + bytes.len()].copy_from_slice(bytes);
    }
    expected.truncate(len.unwrap_or(expected.len()));
    assert_eq!(encode_message(&header, &message).unwrap(), expected);
}

fn assert_reencodes<M: Message>(v: &str) {
    assert_reencodes_with::<M>(v, &[], None);
}

fn assert_error_reencodes(v: &str, len: Option<usize>) -> (Header, ErrorResponse) {
    assert_error_bytes_reencode(&hex(v), &[], len)
}

/// Like `assert_error_reencodes` for raw bytes, with `patches` as in `assert_reencodes_with`.
fn assert_error_bytes_reencode(v: &[u8], patches: &[(usize, &[u8])], len: Option<usize>) -> (Header, ErrorResponse) {
    let mut bytes = v.to_vec();
    let (header, error) = decode_error_message(&bytes).unwrap();
    for (at, b) in patches {
        bytes[*at..at + b.len()].copy_from_slice(b);
    }
    bytes.truncate(len.unwrap_or(bytes.len()));
    assert_eq!(error.encode(&header).unwrap(), bytes);
    (header, error)
}

/// `s` as UTF-16LE, for searching security buffers.
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A Windows-only vector from `testdata/windows/` (see the README there). That directory is not part of the published
/// package; when it is missing this returns `None` after printing a note, and the caller skips its checks.
macro_rules! windows_vector {
    ($name:literal) => {
        windows_file(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/windows/", $name, ".bin"))
    };
}

fn windows_file(path: &str) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("note: {path} is missing (testdata/windows is not in the published package); skipping");
            None
        }
        Err(e) => panic!("{path}: {e}"),
    }
}

/// Decode raw bytes as `M` and return both.
fn decode_bytes<M: Message>(b: &[u8]) -> (Header, M) {
    decode_message::<M>(b).unwrap()
}

/// `assert_reencodes_with` for raw bytes.
fn assert_bytes_reencode<M: Message>(b: &[u8], patches: &[(usize, &[u8])], len: Option<usize>) {
    let mut expected = b.to_vec();
    let (header, message) = decode_message::<M>(&expected).unwrap();
    for (at, bytes) in patches {
        expected[*at..at + bytes.len()].copy_from_slice(bytes);
    }
    expected.truncate(len.unwrap_or(expected.len()));
    assert_eq!(encode_message(&header, &message).unwrap(), expected);
}

// ---------------------------------------------------------------------------------------------------------------
// Microsoft Open Specifications blog vectors.
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn blog_311_negotiate() {
    let (h, req) = decode::<NegotiateRequest>(BLOG_311_NEGOTIATE_REQUEST);
    assert_eq!((h.credit_charge, h.credits, h.message_id, h.id), (1, 0x80, 1, HeaderId::Sync { reserved: 0xFEFF, tree_id: 0 }));
    assert_eq!(req.dialects, [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]);
    assert_eq!(req.capabilities.bits(), 0x3F);
    assert_eq!(req.security_mode, SecurityMode::empty());
    assert_eq!(req.client_guid, hex("ECD86F326276024F9F7752B89BB33F3A")[..]);
    assert_eq!(
        req.contexts,
        [
            NegotiateContext::PreauthIntegrity {
                hash_algorithms: vec![HASH_SHA512],
                salt: hex("FA49E6578F1F3A9F4CD3E9CC14A67AA884B3D05844E0E5A118225C15887F32FF"),
            },
            NegotiateContext::Encryption { ciphers: vec![2, 1] },
        ]
    );
    assert_reencodes::<NegotiateRequest>(BLOG_311_NEGOTIATE_REQUEST);

    let (h, resp) = decode::<NegotiateResponse>(BLOG_311_NEGOTIATE_RESPONSE);
    assert!(h.is_response());
    assert_eq!(resp.dialect_revision, 0x0311);
    assert_eq!(Dialect::from_revision(resp.dialect_revision), Some(Dialect::Smb311));
    assert_eq!(resp.security_mode, SecurityMode::SIGNING_ENABLED);
    assert_eq!(resp.capabilities.bits(), 0x2F);
    assert_eq!((resp.max_transact_size, resp.max_read_size, resp.max_write_size), (0x80_0000, 0x80_0000, 0x80_0000));
    assert_eq!(resp.system_time, FileTime::from_raw(0x01D0_AECB_ADE5_DAD8));
    assert_eq!(resp.server_start_time, FileTime::from_raw(0x01D0_AE95_B04A_0909));
    assert_eq!(resp.security_buffer.len(), 0x140);
    assert_eq!(&resp.security_buffer[..2], [0x60, 0x82]);
    assert_eq!(
        resp.contexts,
        [
            NegotiateContext::PreauthIntegrity {
                hash_algorithms: vec![HASH_SHA512],
                salt: hex("60A3C3B95C3C7CCD51EC536648D9B3AC74C483CA5B65385A251117BEB30712E5"),
            },
            NegotiateContext::Encryption { ciphers: vec![2] },
        ]
    );
    assert_reencodes::<NegotiateResponse>(BLOG_311_NEGOTIATE_RESPONSE);
}

#[test]
fn blog_311_session_setup() {
    const SESSION_ID: u64 = 0x1000_0000_0019; // "SessionId 0x17592186044441" in the post is decimal
    for v in [BLOG_311_SESSION_SETUP_REQUEST_1, BLOG_311_SESSION_SETUP_REQUEST_2] {
        let (_, req) = decode::<SessionSetupRequest>(v);
        assert_eq!((req.flags, req.security_mode, req.capabilities, req.previous_session_id), (0, 1, Capabilities::DFS, 0));
        assert_reencodes::<SessionSetupRequest>(v);
    }
    let (_, req) = decode::<SessionSetupRequest>(BLOG_311_SESSION_SETUP_REQUEST_1);
    assert_eq!(req.security_buffer.len(), 0x4A);
    assert_eq!(&req.security_buffer[..2], [0x60, 0x48]);

    let b = hex(BLOG_311_SESSION_SETUP_RESPONSE_1);
    let h = Header::decode(&b).unwrap();
    assert_eq!((h.status, h.session_id), (NtStatus::MORE_PROCESSING_REQUIRED, SESSION_ID));
    assert!(has_normal_body(h.command, h.status));
    let resp = decode_body::<SessionSetupResponse>(&b).unwrap();
    assert_eq!((resp.session_flags, resp.security_buffer.len()), (SessionFlags::empty(), 0xB3));
    assert_reencodes::<SessionSetupResponse>(BLOG_311_SESSION_SETUP_RESPONSE_1);

    let (h, resp) = decode::<SessionSetupResponse>(BLOG_311_SESSION_SETUP_RESPONSE_2);
    assert_eq!(h.status, NtStatus::SUCCESS);
    assert!(h.flags.contains(HeaderFlags::SIGNED));
    assert_eq!(h.signature, hex("EBE146DA120BA25FC3376A49DFE31BC1")[..]);
    assert_eq!(resp.security_buffer, hex("A11B3019A0030A0100A3120410010000003B453CDC3524164200000000"));
    assert_reencodes::<SessionSetupResponse>(BLOG_311_SESSION_SETUP_RESPONSE_2);
}

#[test]
fn blog_30_write_and_read() {
    const FILE_ID: FileId = FileId::new(0x0200_0039_0000_0115, 0x0000_0239_0000_0001);
    const SESSION_ID: u64 = 0x0008_E400_1400_0011;
    let content = b"Smb3 encryption testing";

    let (h, write) = decode::<WriteRequest>(BLOG_30_WRITE_REQUEST);
    assert_eq!((h.message_id, h.tree_id(), h.session_id, h.credits), (4, Some(1), SESSION_ID, 0x40));
    assert_eq!((write.offset, write.file_id, write.flags, write.remaining_bytes), (0, FILE_ID, 0, 0));
    assert_eq!(write.data, content);
    assert_reencodes::<WriteRequest>(BLOG_30_WRITE_REQUEST);

    let (_, resp) = decode::<WriteResponse>(BLOG_30_WRITE_RESPONSE);
    assert_eq!(resp, WriteResponse { count: 23, remaining: 0 });
    assert_reencodes::<WriteResponse>(BLOG_30_WRITE_RESPONSE);

    let (_, read) = decode::<ReadRequest>(BLOG_30_READ_REQUEST);
    assert_eq!(read, ReadRequest { padding: 0, flags: 0, length: 23, offset: 0, file_id: FILE_ID, minimum_count: 0, remaining_bytes: 0 });
    assert_reencodes::<ReadRequest>(BLOG_30_READ_REQUEST);

    let (_, resp) = decode::<ReadResponse>(BLOG_30_READ_RESPONSE);
    assert_eq!(resp, ReadResponse { data_remaining: 0, data: content.to_vec() });
    assert_reencodes::<ReadResponse>(BLOG_30_READ_RESPONSE);
}

// ---------------------------------------------------------------------------------------------------------------
// Recorded vectors: smbclient and simsmb against Samba 4.25.3 (scripts/record-vectors).
// ---------------------------------------------------------------------------------------------------------------

/// Samba derives its server GUID from the NetBIOS name.
const SAMBA_SERVER_GUID: [u8; 16] = *b"simsmbsrv\0\0\0\0\0\0\0";

#[test]
fn samba_negotiate_every_dialect() {
    let cases = [
        (SC_202_NEGOTIATE_REQUEST, SC_202_NEGOTIATE_RESPONSE, Dialect::Smb202),
        (SC_210_NEGOTIATE_REQUEST, SC_210_NEGOTIATE_RESPONSE, Dialect::Smb210),
        (SC_300_NEGOTIATE_REQUEST, SC_300_NEGOTIATE_RESPONSE, Dialect::Smb300),
        (SC_302_NEGOTIATE_REQUEST, SC_302_NEGOTIATE_RESPONSE, Dialect::Smb302),
        (SC_311_NEGOTIATE_REQUEST, SC_311_NEGOTIATE_RESPONSE, Dialect::Smb311),
    ];
    for (request, response, dialect) in cases {
        let (h, req) = decode::<NegotiateRequest>(request);
        assert_eq!((h.message_id, h.credits, h.credit_charge), (0, 31, 0), "{dialect:?}");
        assert_eq!(req.dialects, [dialect.revision()]);
        assert_eq!(req.security_mode, SecurityMode::SIGNING_ENABLED);
        // smbclient sends a ClientGuid from 2.1 on and capabilities from 3.0 on.
        assert_eq!(req.client_guid == [0; 16], dialect == Dialect::Smb202, "{dialect:?}");
        let capabilities = Capabilities::DFS
            | Capabilities::LEASING
            | Capabilities::LARGE_MTU
            | Capabilities::MULTI_CHANNEL
            | Capabilities::PERSISTENT_HANDLES
            | Capabilities::DIRECTORY_LEASING
            | Capabilities::ENCRYPTION;
        let expected = if dialect >= Dialect::Smb300 { capabilities } else { Capabilities::empty() };
        assert_eq!(req.capabilities, expected, "{dialect:?}");
        assert_eq!(req.contexts.is_empty(), dialect != Dialect::Smb311, "{dialect:?}");
        assert_reencodes::<NegotiateRequest>(request);

        let (h, resp) = decode::<NegotiateResponse>(response);
        assert!(h.is_response());
        assert_eq!(Dialect::from_revision(resp.dialect_revision), Some(dialect));
        assert_eq!(resp.security_mode, SecurityMode::SIGNING_ENABLED | SecurityMode::SIGNING_REQUIRED);
        assert_eq!(resp.server_guid, SAMBA_SERVER_GUID);
        let max = if dialect == Dialect::Smb202 { 65536 } else { 8 << 20 };
        assert_eq!((resp.max_transact_size, resp.max_read_size, resp.max_write_size), (max, max, max), "{dialect:?}");
        assert!(resp.capabilities.contains(Capabilities::DFS));
        // 3.0 and 3.0.2 announce encryption as a capability, 3.1.1 as a negotiate context.
        assert_eq!(resp.capabilities.contains(Capabilities::ENCRYPTION), matches!(dialect, Dialect::Smb300 | Dialect::Smb302));
        assert_eq!(resp.server_start_time, FileTime::from_raw(0));
        assert_eq!(&resp.security_buffer[..2], [0x60, 0x48], "SPNEGO NegTokenInit hint");
        assert_reencodes::<NegotiateResponse>(response);
    }

    let (_, req) = decode::<NegotiateRequest>(SC_311_NEGOTIATE_REQUEST);
    let types: Vec<_> = req.contexts.iter().map(NegotiateContext::context_type).collect();
    assert_eq!(types, [1, 2, 8, 5, 0x100], "preauth, encryption, signing, netname, SMB3 POSIX");
    assert!(
        matches!(&req.contexts[0], NegotiateContext::PreauthIntegrity { hash_algorithms, salt } if hash_algorithms == &[HASH_SHA512] && salt.len() == 32)
    );
    assert_eq!(req.contexts[1], NegotiateContext::Encryption { ciphers: vec![2, 1, 4, 3] });
    assert_eq!(req.contexts[2], NegotiateContext::Signing { algorithms: vec![1, 0] });
    assert_eq!(req.contexts[3], NegotiateContext::NetName("SIMSMBSRV".into()));
    let (_, resp) = decode::<NegotiateResponse>(SC_311_NEGOTIATE_RESPONSE);
    assert!(
        matches!(&resp.contexts[0], NegotiateContext::PreauthIntegrity { hash_algorithms, salt } if hash_algorithms == &[HASH_SHA512] && salt.len() == 32)
    );
    assert_eq!(resp.contexts[1..3], [NegotiateContext::Encryption { ciphers: vec![2] }, NegotiateContext::Signing { algorithms: vec![1] }]);
    // The server acknowledges the SMB3 POSIX extensions context with the same 16-byte GUID.
    let posix = NegotiateContext::Other { context_type: 0x100, data: POSIX_CONTEXT_GUID.to_vec() };
    assert_eq!(resp.contexts[3..], [posix]);
}

/// SMB3 POSIX extensions: negotiate context data and create context name.
const POSIX_CONTEXT_GUID: [u8; 16] = [0x93, 0xAD, 0x25, 0x50, 0x9C, 0xB4, 0x11, 0xE7, 0xB4, 0x23, 0x83, 0xDE, 0x96, 0x8B, 0xCD, 0x7C];

#[test]
fn samba_negotiate_with_simsmb() {
    let (h, req) = decode::<NegotiateRequest>(SIMSMB_202_NEGOTIATE_REQUEST);
    assert_eq!((h.credits, req.dialects.as_slice(), req.security_mode), (1, &[0x0202][..], SecurityMode::SIGNING_REQUIRED));
    assert_eq!((req.client_guid, req.capabilities, req.contexts.len()), ([0; 16], Capabilities::empty(), 0));
    assert_reencodes::<NegotiateRequest>(SIMSMB_202_NEGOTIATE_REQUEST);
    let (_, resp) = decode::<NegotiateResponse>(SIMSMB_202_NEGOTIATE_RESPONSE);
    assert_eq!((resp.dialect_revision, resp.capabilities), (0x0202, Capabilities::DFS));
    assert_reencodes::<NegotiateResponse>(SIMSMB_202_NEGOTIATE_RESPONSE);

    let (_, req) = decode::<NegotiateRequest>(SIMSMB_311_NEGOTIATE_REQUEST);
    assert_eq!((req.dialects.as_slice(), req.capabilities), (&[0x0311][..], Capabilities::LARGE_MTU | Capabilities::ENCRYPTION));
    let types: Vec<_> = req.contexts.iter().map(NegotiateContext::context_type).collect();
    assert_eq!(types, [1, 2, 5, 8]);
    assert_eq!(req.contexts[2..], [NegotiateContext::NetName("SIMSMBSRV".into()), NegotiateContext::Signing { algorithms: vec![2, 1, 0] }]);
    assert_reencodes::<NegotiateRequest>(SIMSMB_311_NEGOTIATE_REQUEST);
    let (_, resp) = decode::<NegotiateResponse>(SIMSMB_311_NEGOTIATE_RESPONSE);
    assert_eq!(resp.dialect_revision, 0x0311);
    // Samba picks AES-128-GCM and AES-CMAC (not simsmb's first choice, AES-GMAC); no POSIX context was offered.
    assert_eq!(resp.contexts[1..], [NegotiateContext::Encryption { ciphers: vec![2] }, NegotiateContext::Signing { algorithms: vec![1] }]);
    assert_reencodes::<NegotiateResponse>(SIMSMB_311_NEGOTIATE_RESPONSE);
}

#[test]
fn samba_multi_protocol_negotiate() {
    // Answer to an SMB1 NEGOTIATE offering "SMB 2.002" and "SMB 2.???": dialect 0x02FF, no contexts.
    let (h, resp) = decode::<NegotiateResponse>(SC_MULTI_NEGOTIATE_RESPONSE_WILDCARD);
    assert_eq!((h.message_id, resp.dialect_revision), (0, DIALECT_WILDCARD));
    assert_eq!(Dialect::from_revision(resp.dialect_revision), None);
    assert!(resp.contexts.is_empty());
    assert_reencodes::<NegotiateResponse>(SC_MULTI_NEGOTIATE_RESPONSE_WILDCARD);
    // The SMB2 NEGOTIATE that follows uses MessageId 1 and offers every dialect.
    let (h, req) = decode::<NegotiateRequest>(SC_MULTI_NEGOTIATE_REQUEST);
    assert_eq!((h.message_id, req.dialects.as_slice()), (1, &[0x0202, 0x0210, 0x0300, 0x0302, 0x0311][..]));
    assert_eq!(req.contexts.len(), 5);
    assert_reencodes::<NegotiateRequest>(SC_MULTI_NEGOTIATE_REQUEST);
}

#[test]
fn samba_session_setup() {
    let (h, req) = decode::<SessionSetupRequest>(SC_311_SESSION_SETUP_REQUEST_1);
    assert_eq!(h.flags.priority(), 1, "3.1.1 priority bits survive decoding");
    assert_eq!((req.flags, req.security_mode, req.capabilities, req.previous_session_id), (0, 1, Capabilities::DFS, 0));
    assert_eq!(req.security_buffer[0], 0x60, "NegTokenInit");
    assert!(contains(&req.security_buffer, b"NTLMSSP\0\x01\0\0\0"));
    assert_reencodes::<SessionSetupRequest>(SC_311_SESSION_SETUP_REQUEST_1);

    let b = hex(SC_311_SESSION_SETUP_RESPONSE_1);
    let h = Header::decode(&b).unwrap();
    assert_eq!(h.status, NtStatus::MORE_PROCESSING_REQUIRED);
    assert!(has_normal_body(h.command, h.status) && !h.flags.contains(HeaderFlags::SIGNED));
    let resp = decode_body::<SessionSetupResponse>(&b).unwrap();
    assert_eq!(resp.security_buffer[0], 0xA1, "NegTokenResp");
    assert!(contains(&resp.security_buffer, b"NTLMSSP\0\x02\0\0\0"));
    // The CHALLENGE carries only made-up names: a standalone server is its own NetBIOS domain, the DNS domain is
    // empty and the DNS computer name is "localhost" (see scripts/record-vectors/hostname-shim.c).
    for name in ["SIMSMBSRV", "localhost"] {
        assert!(contains(&resp.security_buffer, &utf16(name)), "{name}");
    }
    assert_reencodes::<SessionSetupResponse>(SC_311_SESSION_SETUP_RESPONSE_1);

    let (h2, req) = decode::<SessionSetupRequest>(SC_311_SESSION_SETUP_REQUEST_2);
    assert_eq!((h2.session_id, h2.message_id), (h.session_id, 2));
    assert!(contains(&req.security_buffer, b"NTLMSSP\0\x03\0\0\0"));
    for name in ["simsmbtest", "SIMSMBTEST", "SIMSMBCLIENT"] {
        assert!(contains(&req.security_buffer, &utf16(name)), "{name}");
    }
    assert_reencodes::<SessionSetupRequest>(SC_311_SESSION_SETUP_REQUEST_2);

    let (h, resp) = decode::<SessionSetupResponse>(SC_311_SESSION_SETUP_RESPONSE_2);
    assert_eq!((h.status, h.session_id), (NtStatus::SUCCESS, h2.session_id));
    assert!(h.flags.contains(HeaderFlags::SIGNED));
    assert_eq!(resp.session_flags, SessionFlags::empty());
    // accept-completed with a mechListMIC (NTLMSSP signature version 1).
    assert_eq!(resp.security_buffer[..13], [0xA1, 0x1B, 0x30, 0x19, 0xA0, 0x03, 0x0A, 0x01, 0x00, 0xA3, 0x12, 0x04, 0x10]);
    assert_reencodes::<SessionSetupResponse>(SC_311_SESSION_SETUP_RESPONSE_2);

    let (h, error) = assert_error_reencodes(SIMSMB_311_SESSION_SETUP_LOGON_FAILURE, None);
    assert_eq!((h.command, h.status), (Command::SessionSetup, NtStatus::LOGON_FAILURE));
    assert!(has_error_body(h.command, h.status) && !h.flags.contains(HeaderFlags::SIGNED));
    assert_eq!(error, ErrorResponse::default());
}

#[test]
fn samba_ipc_and_srvsvc() {
    let (h, req) = decode::<TreeConnectRequest>(SC_311_TREE_CONNECT_REQUEST_IPC);
    assert!(h.flags.contains(HeaderFlags::SIGNED));
    assert_eq!(req, TreeConnectRequest { flags: 0, path: r"\\SIMSMBSRV\IPC$".into() });
    assert_reencodes::<TreeConnectRequest>(SC_311_TREE_CONNECT_REQUEST_IPC);
    let (h, resp) = decode::<TreeConnectResponse>(SC_311_TREE_CONNECT_RESPONSE_IPC);
    let tree_id = h.tree_id().unwrap();
    assert_eq!((resp.share_type, resp.share_flags, resp.maximal_access), (ShareType::Pipe, ShareFlags::empty(), 0x001F_00A9));
    assert_reencodes::<TreeConnectResponse>(SC_311_TREE_CONNECT_RESPONSE_IPC);

    let (h, req) = decode::<CreateRequest>(SC_311_CREATE_REQUEST_PIPE);
    assert_eq!(h.tree_id(), Some(tree_id));
    assert_eq!(
        (req.name.as_str(), req.desired_access, req.share_access),
        ("srvsvc", 0x0002_019F, share_access::READ | share_access::WRITE)
    );
    assert_eq!((req.create_disposition, req.create_options, req.impersonation_level), (disposition::OPEN, 0, impersonation::IMPERSONATION));
    assert_reencodes::<CreateRequest>(SC_311_CREATE_REQUEST_PIPE);
    let (_, resp) = decode::<CreateResponse>(SC_311_CREATE_RESPONSE_PIPE);
    let pipe = resp.file_id;
    assert_eq!((resp.file_attributes, resp.end_of_file, resp.contexts.len()), (FileAttributes::NORMAL, 0, 0));
    assert_reencodes::<CreateResponse>(SC_311_CREATE_RESPONSE_PIPE);

    // BIND / BIND_ACK, then NetrShareEnum, each in one FSCTL_PIPE_TRANSCEIVE (PDUs checked in rpc::tests).
    let pdu_types = [(SC_311_IOCTL_REQUEST_BIND, 0x0B), (SC_311_IOCTL_REQUEST_SHARE_ENUM, 0x00)];
    for (v, ptype) in pdu_types {
        let (_, req) = decode::<IoctlRequest>(v);
        assert_eq!((req.ctl_code, req.file_id, req.flags, req.max_output_response), (FSCTL_PIPE_TRANSCEIVE, pipe, IOCTL_IS_FSCTL, 4280));
        assert_eq!(req.input[..3], [5, 0, ptype]);
        assert_reencodes::<IoctlRequest>(v);
    }
    for (v, ptype, len) in [(SC_311_IOCTL_RESPONSE_BIND, 0x0C, 92), (SC_311_IOCTL_RESPONSE_SHARE_ENUM, 0x02, 264)] {
        let (_, resp) = decode::<IoctlResponse>(v);
        assert_eq!((resp.ctl_code, resp.file_id, resp.output.len()), (FSCTL_PIPE_TRANSCEIVE, pipe, len));
        assert_eq!(resp.output[..3], [5, 0, ptype]);
        assert!(resp.input.is_empty());
        assert_reencodes::<IoctlResponse>(v);
    }

    assert_reencodes::<TreeDisconnectRequest>(SC_311_TREE_DISCONNECT_REQUEST);
    let (h, _) = decode::<TreeDisconnectResponse>(SC_311_TREE_DISCONNECT_RESPONSE);
    assert_eq!(h.tree_id(), Some(tree_id));
    assert_reencodes::<TreeDisconnectResponse>(SC_311_TREE_DISCONNECT_RESPONSE);
}

#[test]
fn samba_validate_negotiate_and_ioctl_errors() {
    // FSCTL_VALIDATE_NEGOTIATE_INFO must echo the NEGOTIATE exchange of the same connection ([MS-SMB2] 3.2.5.14.12).
    let (_, req) = decode::<NegotiateRequest>(SC_300_NEGOTIATE_REQUEST);
    let (_, neg) = decode::<NegotiateResponse>(SC_300_NEGOTIATE_RESPONSE);
    let (h, ioctl) = decode::<IoctlRequest>(SC_300_IOCTL_REQUEST_VALIDATE_NEGOTIATE);
    assert_eq!(h.channel_sequence(), 0, "3.x requests carry ChannelSequence where responses carry Status");
    assert_eq!((ioctl.ctl_code, ioctl.file_id, ioctl.max_output_response), (FSCTL_VALIDATE_NEGOTIATE_INFO, FileId::ANY, 24));
    assert_eq!(ioctl.input.len(), 26, "one dialect, no padding");
    let vni = ValidateNegotiateInfoRequest::decode(&ioctl.input).unwrap();
    assert_eq!((vni.capabilities, vni.guid, vni.security_mode), (req.capabilities, req.client_guid, req.security_mode));
    assert_eq!(vni.dialects, req.dialects);
    assert_eq!(vni.encode().unwrap(), ioctl.input);
    assert_reencodes::<IoctlRequest>(SC_300_IOCTL_REQUEST_VALIDATE_NEGOTIATE);
    let (_, ioctl) = decode::<IoctlResponse>(SC_300_IOCTL_RESPONSE_VALIDATE_NEGOTIATE);
    let vni = ValidateNegotiateInfoResponse::decode(&ioctl.output).unwrap();
    let expected = ValidateNegotiateInfoResponse {
        capabilities: neg.capabilities,
        guid: neg.server_guid,
        security_mode: neg.security_mode,
        dialect: 0x0300,
    };
    assert_eq!(vni, expected);
    assert_eq!(vni.encode(), ioctl.output);
    assert_reencodes::<IoctlResponse>(SC_300_IOCTL_RESPONSE_VALIDATE_NEGOTIATE);

    // The patched header still decodes: ChannelSequence is the low 16 bits of the request's Status field.
    let mut b = hex(SC_300_IOCTL_REQUEST_VALIDATE_NEGOTIATE);
    b[8] = 4;
    assert_eq!(Header::decode(&b).unwrap().channel_sequence(), 4);

    // FSCTL_DFS_GET_REFERRALS for the server name on IPC$: Samba is no DFS root.
    let (_, req) = decode::<IoctlRequest>(SC_311_IOCTL_REQUEST_DFS_REFERRAL);
    assert_eq!((req.ctl_code, req.file_id, req.input[..2].to_vec()), (0x0006_0194, FileId::ANY, vec![3, 0]), "MaxReferralLevel 3");
    assert!(contains(&req.input, &utf16(r"\SIMSMBSRV\public")));
    assert_reencodes::<IoctlRequest>(SC_311_IOCTL_REQUEST_DFS_REFERRAL);
    let (h, error) = assert_error_reencodes(SC_311_IOCTL_DFS_REFERRAL_NOT_FOUND, None);
    assert_eq!((h.command, h.status, error), (Command::Ioctl, NtStatus(0xC000_0225), ErrorResponse::default()));

    // FSCTL_GET_SHADOW_COPY_DATA: Samba writes InputOffset and OutputOffset 0 for the empty buffers and sends a
    // one-byte Buffer; we write both offsets as 0x78 (where the buffers would start) and no Buffer.
    let (_, req) = decode::<IoctlRequest>(SC_311_IOCTL_REQUEST_SHADOW_COPY);
    assert_eq!((req.ctl_code, req.input.len(), req.max_output_response), (0x0014_4064, 0, 16));
    assert_reencodes_with::<IoctlRequest>(SC_311_IOCTL_REQUEST_SHADOW_COPY, &[(88, &[0x78]), (100, &[0x78])], Some(120));
    let (h, error) = assert_error_reencodes(SC_311_IOCTL_SHADOW_COPY_INVALID_DEVICE_REQUEST, None);
    assert_eq!((h.command, h.status, error), (Command::Ioctl, NtStatus::INVALID_DEVICE_REQUEST, ErrorResponse::default()));
}

#[test]
fn samba_disk_share() {
    let (_, req) = decode::<TreeConnectRequest>(SC_311_TREE_CONNECT_REQUEST_DISK);
    assert_eq!(req.path, r"\\SIMSMBSRV\public");
    assert_reencodes::<TreeConnectRequest>(SC_311_TREE_CONNECT_REQUEST_DISK);
    let (_, resp) = decode::<TreeConnectResponse>(SC_311_TREE_CONNECT_RESPONSE_DISK);
    assert_eq!((resp.share_type, resp.maximal_access), (ShareType::Disk, 0x001F_01FF));
    assert_reencodes::<TreeConnectResponse>(SC_311_TREE_CONNECT_RESPONSE_DISK);

    let (_, req) = decode::<CreateRequest>(SC_311_CREATE_REQUEST_ROOT);
    assert_eq!(
        (req.name.as_str(), req.create_options, req.file_attributes),
        ("", create_options::DIRECTORY_FILE, FileAttributes::DIRECTORY)
    );
    assert_reencodes::<CreateRequest>(SC_311_CREATE_REQUEST_ROOT);
    let (_, resp) = decode::<CreateResponse>(SC_311_CREATE_RESPONSE_ROOT);
    assert_eq!((resp.create_action, resp.file_attributes), (CreateAction::Opened, FileAttributes::DIRECTORY));
    assert!(resp.creation_time.is_set() && resp.contexts.is_empty());
    assert_reencodes::<CreateResponse>(SC_311_CREATE_RESPONSE_ROOT);

    let (_, req) = decode::<QueryDirectoryRequest>(SC_311_QUERY_DIRECTORY_REQUEST_ROOT);
    assert_eq!(
        (req.file_information_class, req.pattern.as_str(), req.file_id),
        (directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, "*", resp.file_id)
    );
    assert_reencodes::<QueryDirectoryRequest>(SC_311_QUERY_DIRECTORY_REQUEST_ROOT);
    let (_, list) = decode::<QueryDirectoryResponse>(SC_311_QUERY_DIRECTORY_RESPONSE_ROOT);
    let entries = decode_directory(directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, &list.output, 10).unwrap();
    let mut names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, [".", "..", "large.bin", "listing", "report.txt"]);
    let report = entries.iter().find(|e| e.name == "report.txt").unwrap();
    assert_eq!((report.size, report.attributes.is_directory()), (18, false));
    assert!(entries.iter().filter(|e| e.is_dot_or_dot_dot()).all(DirectoryEntry::is_directory));
    let (encoded, n) = encode_directory(directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, &entries, usize::MAX).unwrap();
    assert_eq!((n, decode_directory(directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, &encoded, 10).unwrap()), (5, entries));
    assert_reencodes::<QueryDirectoryResponse>(SC_311_QUERY_DIRECTORY_RESPONSE_ROOT);

    // Samba writes QUERY_INFO's InputBufferOffset as 0 for the empty input and appends a one-byte Buffer; we write
    // 0x68 and no Buffer, as Windows does (see `windows_pipe_open_and_standard_information`).
    let ours: &[(usize, &[u8])] = &[(72, &[0x68])];
    let (_, req) = decode::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_FS_SIZE);
    assert_eq!((req.info_type, req.file_info_class, req.output_buffer_length), (info_type::FILESYSTEM, 3, 0xFFFF));
    assert_reencodes_with::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_FS_SIZE, ours, Some(104));
    let (_, resp) = decode::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_FS_SIZE);
    let size = FileFsSizeInformation::decode(&resp.output).unwrap();
    assert_eq!((size.sectors_per_allocation_unit, size.bytes_per_sector), (2, 512));
    assert!(size.available_allocation_units < size.total_allocation_units);
    assert_eq!(size.encode().unwrap(), resp.output);
    assert_reencodes::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_FS_SIZE);

    let (_, req) = decode::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_ALL);
    assert_eq!((req.info_type, req.file_info_class), (info_type::FILE, FileAllInformation::CLASS));
    assert_reencodes_with::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_ALL, ours, Some(104));
    let (_, resp) = decode::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_ALL);
    let all = FileAllInformation::decode(&resp.output).unwrap();
    assert_eq!((all.file_name.as_str(), all.standard.end_of_file, all.standard.directory), (r"\report.txt", 18, false));
    assert_eq!((all.standard.number_of_links, all.standard.delete_pending), (1, false));
    assert_eq!(all.basic.file_attributes, FileAttributes::NORMAL);
    assert_eq!(all.encode().unwrap(), resp.output);
    assert_reencodes::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_ALL);

    // FileStreamInformation (no decoder): one entry, "::$DATA" of 18 bytes.
    let (_, req) = decode::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_STREAMS);
    assert_eq!(req.file_info_class, 22);
    assert_reencodes_with::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_STREAMS, ours, Some(104));
    let (_, resp) = decode::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_STREAMS);
    assert_eq!((resp.output.len(), &resp.output[..4], &resp.output[8..12]), (38, &[0; 4][..], &[18, 0, 0, 0][..]));
    assert!(contains(&resp.output, &utf16("::$DATA")));
    assert_reencodes::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_STREAMS);

    // smbclient terminates the CREATE name with a UTF-16 NUL that NameLength does not count; we do not send it.
    let (_, req) = decode::<CreateRequest>(SC_311_CREATE_REQUEST_WRITE);
    assert_eq!((req.name.as_str(), req.create_disposition), (r"docs\report.txt", disposition::OVERWRITE_IF));
    assert_reencodes_with::<CreateRequest>(SC_311_CREATE_REQUEST_WRITE, &[], Some(150));
    let (_, resp) = decode::<CreateResponse>(SC_311_CREATE_RESPONSE_WRITE);
    assert_eq!((resp.create_action, resp.file_attributes), (CreateAction::Created, FileAttributes::ARCHIVE));
    assert_reencodes::<CreateResponse>(SC_311_CREATE_RESPONSE_WRITE);
    let content = b"simsmb test vector data\n";
    let (_, write) = decode::<WriteRequest>(SC_311_WRITE_REQUEST);
    assert_eq!((write.offset, write.file_id, write.data.as_slice()), (0, resp.file_id, &content[..]));
    // smbclient writes WriteChannelInfoOffset 0 for the empty channel info; we write 0x70 (the buffer offset).
    assert_reencodes_with::<WriteRequest>(SC_311_WRITE_REQUEST, &[(104, &[0x70])], None);
    assert_eq!(decode::<WriteResponse>(SC_311_WRITE_RESPONSE).1, WriteResponse { count: 24, remaining: 0 });
    assert_reencodes::<WriteResponse>(SC_311_WRITE_RESPONSE);
    let (_, read) = decode::<ReadRequest>(SC_311_READ_REQUEST);
    assert_eq!((read.length, read.offset, read.minimum_count), (24, 0, 0));
    assert_reencodes::<ReadRequest>(SC_311_READ_REQUEST);
    assert_eq!(decode::<ReadResponse>(SC_311_READ_RESPONSE).1, ReadResponse { data_remaining: 0, data: content.to_vec() });
    assert_reencodes::<ReadResponse>(SC_311_READ_RESPONSE);

    let (_, set) = decode::<SetInfoRequest>(SC_311_SET_INFO_REQUEST_RENAME);
    let rename = FileRenameInformation::decode(&set.buffer).unwrap();
    assert_eq!(rename, FileRenameInformation { replace_if_exists: false, file_name: r"docs\summary.txt".into() });
    assert_eq!(rename.encode().unwrap(), set.buffer, "Samba zeroes the Reserved bytes");
    assert_reencodes::<SetInfoRequest>(SC_311_SET_INFO_REQUEST_RENAME);
    assert_reencodes::<SetInfoResponse>(SC_311_SET_INFO_RESPONSE_RENAME);
    let (_, set) = decode::<SetInfoRequest>(SC_311_SET_INFO_REQUEST_DISPOSITION);
    assert_eq!(FileDispositionInformation::decode(&set.buffer).unwrap(), FileDispositionInformation { delete_pending: true });
    assert_reencodes::<SetInfoRequest>(SC_311_SET_INFO_REQUEST_DISPOSITION);

    // 100 files and two directories in one response of 13 kB.
    let (_, req) = decode::<QueryDirectoryRequest>(SC_311_QUERY_DIRECTORY_REQUEST_LISTING);
    assert_eq!((req.pattern.as_str(), req.output_buffer_length), ("*", 8 << 20));
    assert_reencodes::<QueryDirectoryRequest>(SC_311_QUERY_DIRECTORY_REQUEST_LISTING);
    let (_, resp) = decode::<QueryDirectoryResponse>(SC_311_QUERY_DIRECTORY_RESPONSE_LISTING);
    let entries = decode_directory(directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, &resp.output, 1000).unwrap();
    assert_eq!(entries.len(), 104);
    let files: Vec<_> = entries.iter().filter(|e| e.name.starts_with("file")).collect();
    assert_eq!(files.len(), 100);
    assert!(files.iter().all(|e| e.size == 9 && e.attributes == FileAttributes::NORMAL && e.name.len() == 11));
    let mut dirs: Vec<_> = entries.iter().filter(|e| e.is_directory()).map(|e| e.name.as_str()).collect();
    dirs.sort_unstable();
    assert_eq!(dirs, [".", "..", "sub1", "sub2"]);
    assert!(matches!(
        decode_directory(directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, &resp.output, 103),
        Err(Error::LimitExceeded(_))
    ));
    assert_reencodes::<QueryDirectoryResponse>(SC_311_QUERY_DIRECTORY_RESPONSE_LISTING);

    let errors = [
        (SC_311_NO_MORE_FILES, Command::QueryDirectory, NtStatus::NO_MORE_FILES),
        (SC_311_QUERY_DIRECTORY_NO_SUCH_FILE, Command::QueryDirectory, NtStatus::NO_SUCH_FILE),
        (SC_311_CREATE_NOT_FOUND, Command::Create, NtStatus::OBJECT_NAME_NOT_FOUND),
    ];
    for (v, command, status) in errors {
        let (h, error) = assert_error_reencodes(v, None);
        assert_eq!((h.command, h.status, error), (command, status, ErrorResponse::default()));
        assert!(has_error_body(h.command, h.status));
    }
    let (_, req) = decode::<CreateRequest>(SC_311_CREATE_REQUEST_MISSING);
    assert_eq!(req.name, "missing.txt");
    assert_reencodes_with::<CreateRequest>(SC_311_CREATE_REQUEST_MISSING, &[], Some(142));

    // smbclient sends ECHO unsigned, and Samba answers unsigned.
    for v in [SC_311_ECHO_REQUEST, SC_311_ECHO_RESPONSE] {
        assert!(!Header::decode(&hex(v)).unwrap().flags.contains(HeaderFlags::SIGNED));
    }
    assert_reencodes::<EchoRequest>(SC_311_ECHO_REQUEST);
    assert_reencodes::<EchoResponse>(SC_311_ECHO_RESPONSE);
}

#[test]
fn samba_with_simsmb_client() {
    let (_, req) = decode::<CreateRequest>(SIMSMB_311_CREATE_REQUEST_FILE);
    assert_eq!(
        (req.name.as_str(), req.create_disposition, req.create_options),
        ("notes.txt", disposition::OVERWRITE_IF, create_options::NON_DIRECTORY_FILE)
    );
    assert_reencodes::<CreateRequest>(SIMSMB_311_CREATE_REQUEST_FILE);
    let (_, open) = decode::<CreateResponse>(SIMSMB_311_CREATE_RESPONSE_FILE);
    assert_eq!(open.create_action, CreateAction::Created);
    assert_reencodes::<CreateResponse>(SIMSMB_311_CREATE_RESPONSE_FILE);
    let file = open.file_id;

    let content = b"simsmb test vector data\n";
    let (_, write) = decode::<WriteRequest>(SIMSMB_311_WRITE_REQUEST);
    assert_eq!((write.file_id, write.data.as_slice()), (file, &content[..]));
    assert_reencodes::<WriteRequest>(SIMSMB_311_WRITE_REQUEST);
    assert_reencodes::<WriteResponse>(SIMSMB_311_WRITE_RESPONSE);
    assert_eq!(decode::<FlushRequest>(SIMSMB_311_FLUSH_REQUEST).1.file_id, file);
    assert_reencodes::<FlushRequest>(SIMSMB_311_FLUSH_REQUEST);
    assert_reencodes::<FlushResponse>(SIMSMB_311_FLUSH_RESPONSE);
    let (_, read) = decode::<ReadRequest>(SIMSMB_311_READ_REQUEST);
    assert_eq!((read.padding, read.length, read.file_id), (0x50, 4096, file));
    assert_reencodes::<ReadRequest>(SIMSMB_311_READ_REQUEST);
    assert_eq!(decode::<ReadResponse>(SIMSMB_311_READ_RESPONSE).1.data, content);
    assert_reencodes::<ReadResponse>(SIMSMB_311_READ_RESPONSE);
    let (h, error) = assert_error_reencodes(SIMSMB_311_READ_END_OF_FILE, None);
    assert_eq!((h.command, h.status, error), (Command::Read, NtStatus::END_OF_FILE, ErrorResponse::default()));

    let (_, req) = decode::<QueryInfoRequest>(SIMSMB_311_QUERY_INFO_REQUEST_NETWORK_OPEN);
    assert_eq!(req, QueryInfoRequest::for_class::<FileNetworkOpenInformation>(file, req.output_buffer_length));
    assert_reencodes::<QueryInfoRequest>(SIMSMB_311_QUERY_INFO_REQUEST_NETWORK_OPEN);
    let (_, resp) = decode::<QueryInfoResponse>(SIMSMB_311_QUERY_INFO_RESPONSE_NETWORK_OPEN);
    let info = FileNetworkOpenInformation::decode(&resp.output).unwrap();
    assert_eq!((info.end_of_file, info.allocation_size, info.file_attributes), (24, 4096, FileAttributes::ARCHIVE));
    assert_eq!(info.encode().unwrap(), resp.output);
    assert_reencodes::<QueryInfoResponse>(SIMSMB_311_QUERY_INFO_RESPONSE_NETWORK_OPEN);

    let set_info = [
        (SIMSMB_311_SET_INFO_REQUEST_BASIC, FileBasicInformation::CLASS),
        (SIMSMB_311_SET_INFO_REQUEST_END_OF_FILE, FileEndOfFileInformation::CLASS),
        (SIMSMB_311_SET_INFO_REQUEST_RENAME, FileRenameInformation::CLASS),
    ];
    for (v, class) in set_info {
        let (_, set) = decode::<SetInfoRequest>(v);
        assert_eq!((set.info_type, set.file_info_class, set.file_id), (info_type::FILE, class, file));
        assert_reencodes::<SetInfoRequest>(v);
    }
    let buffer = |v| decode::<SetInfoRequest>(v).1.buffer;
    assert_eq!(FileBasicInformation::decode(&buffer(SIMSMB_311_SET_INFO_REQUEST_BASIC)).unwrap(), FileBasicInformation::default());
    assert_eq!(FileEndOfFileInformation::decode(&buffer(SIMSMB_311_SET_INFO_REQUEST_END_OF_FILE)).unwrap().end_of_file, 12);
    let rename = FileRenameInformation::decode(&buffer(SIMSMB_311_SET_INFO_REQUEST_RENAME)).unwrap();
    assert_eq!(rename, FileRenameInformation { replace_if_exists: true, file_name: "summary.txt".into() });

    let (_, close) = decode::<CloseRequest>(SIMSMB_311_CLOSE_REQUEST_POSTQUERY);
    assert_eq!(close, CloseRequest { flags: CLOSE_FLAG_POSTQUERY_ATTRIB, file_id: file });
    assert_reencodes::<CloseRequest>(SIMSMB_311_CLOSE_REQUEST_POSTQUERY);
    let (_, close) = decode::<CloseResponse>(SIMSMB_311_CLOSE_RESPONSE_POSTQUERY);
    assert_eq!((close.flags, close.end_of_file, close.allocation_size), (CLOSE_FLAG_POSTQUERY_ATTRIB, 12, 4096));
    assert_eq!(close.file_attributes, FileAttributes::ARCHIVE);
    assert!(close.creation_time.is_set() && close.change_time.is_set());
    assert_reencodes::<CloseResponse>(SIMSMB_311_CLOSE_RESPONSE_POSTQUERY);

    assert_reencodes::<LogoffRequest>(SIMSMB_311_LOGOFF_REQUEST);
    let (h, _) = decode::<LogoffResponse>(SIMSMB_311_LOGOFF_RESPONSE);
    assert!(h.flags.contains(HeaderFlags::SIGNED));
    assert_reencodes::<LogoffResponse>(SIMSMB_311_LOGOFF_RESPONSE);
}

#[test]
fn samba_security_descriptor() {
    let (_, req) = decode::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_SECURITY);
    assert_eq!((req.info_type, req.file_info_class, req.additional_information), (info_type::SECURITY, 0, 7), "owner, group, DACL");
    assert_reencodes_with::<QueryInfoRequest>(SC_311_QUERY_INFO_REQUEST_SECURITY, &[(72, &[0x68])], Some(104));
    let (_, resp) = decode::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_SECURITY);
    let sd = resp.output;
    // Self-relative, revision 1, DACL present and protected; owner at 0x14, group at 0x30, DACL at 0x40.
    assert_eq!(sd[..20], [1, 0, 0x04, 0x90, 0x14, 0, 0, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0]);
    assert_eq!(sd[0x30..0x40], [1, 2, 0, 0, 0, 0, 0, 22, 2, 0, 0, 0, 20, 0, 0, 0], "group S-1-22-2-20 (Unix group 20)");
    assert_eq!((sd.len(), sd[0x44]), (152, 3), "three ACEs");
    assert_reencodes::<QueryInfoResponse>(SC_311_QUERY_INFO_RESPONSE_SECURITY);

    // No recorded client sets a security descriptor; the request shape is checked with the recorded descriptor.
    let set =
        SetInfoRequest { info_type: info_type::SECURITY, file_info_class: 0, additional_information: 4, file_id: req.file_id, buffer: sd };
    let header = Header::new(Command::SetInfo);
    assert_eq!(decode_message::<SetInfoRequest>(&encode_message(&header, &set).unwrap()).unwrap().1, set);
}

#[test]
fn samba_change_notify_and_cancel() {
    // CHANGE_NOTIFY is not implemented, but its messages carry the async header forms.
    let request = Header::decode(&hex(SC_210_CHANGE_NOTIFY_REQUEST)).unwrap();
    assert_eq!((request.command, request.message_id), (Command::ChangeNotify, 11));
    // Interim STATUS_PENDING: async header, ERROR body, unsigned. Samba leaves a stale byte ('!') in the one-byte
    // ErrorData; we write zero.
    let (h, error) = assert_error_bytes_reencode(&hex(SC_210_CHANGE_NOTIFY_PENDING), &[(72, &[0])], None);
    assert_eq!((h.status, h.async_id(), h.tree_id(), h.message_id), (NtStatus::PENDING, Some(10), None, 10));
    assert!(h.flags.contains(HeaderFlags::ASYNC_COMMAND) && !h.flags.contains(HeaderFlags::SIGNED));
    assert!(has_error_body(h.command, h.status));
    assert_eq!(error, ErrorResponse::default());
    assert_eq!(hex(SC_210_CHANGE_NOTIFY_PENDING)[72], b'!');

    // The final response for the same AsyncId, signed: one FILE_NOTIFY_INFORMATION, FILE_ACTION_ADDED "changed.txt".
    let b = hex(SC_210_CHANGE_NOTIFY_RESPONSE);
    let h = Header::decode(&b).unwrap();
    assert_eq!((h.command, h.status, h.async_id()), (Command::ChangeNotify, NtStatus::SUCCESS, Some(10)));
    assert!(h.flags.contains(HeaderFlags::SIGNED) && has_normal_body(h.command, h.status));
    assert_eq!(b[64..72], [9, 0, 0x48, 0, 0x24, 0, 0, 0]);
    assert_eq!((&b[72..80], &b[80..84]), (&[0, 0, 0, 0, 1, 0, 0, 0][..], &[22, 0, 0, 0][..]));
    assert_eq!(b[84..106], utf16("changed.txt")[..]);

    // The recording proxy cancelled the second watch (AsyncId 11); Samba completes it with STATUS_CANCELLED.
    let (h, _) = decode::<CancelRequest>(PROXY_210_CANCEL_REQUEST);
    assert_eq!((h.async_id(), h.message_id, h.credits), (Some(11), 11, 0));
    assert!(h.flags.contains(HeaderFlags::SIGNED));
    assert_reencodes::<CancelRequest>(PROXY_210_CANCEL_REQUEST);
    let (h, error) = assert_error_reencodes(SC_210_CHANGE_NOTIFY_CANCELLED, None);
    assert_eq!(
        (h.command, h.status, h.async_id(), error),
        (Command::ChangeNotify, NtStatus::CANCELLED, Some(11), ErrorResponse::default())
    );
}

#[test]
fn samba_posix_create_context() {
    let (_, req) = decode::<CreateRequest>(SC_311_CREATE_REQUEST_POSIX);
    assert_eq!(req.contexts, [CreateContext { name: POSIX_CONTEXT_GUID.to_vec(), data: vec![0; 4] }]);
    assert_reencodes::<CreateRequest>(SC_311_CREATE_REQUEST_POSIX);
    let (_, resp) = decode::<CreateResponse>(SC_311_CREATE_RESPONSE_POSIX);
    let [context] = resp.contexts.as_slice() else { panic!("{:?}", resp.contexts) };
    assert_eq!((context.name.as_slice(), context.data.len()), (&POSIX_CONTEXT_GUID[..], 56));
    // nlinks, reparse tag, POSIX mode 0755 (directory), then owner and group SIDs.
    assert_eq!(context.data[..12], [6, 0, 0, 0, 0, 0, 0, 0, 0xED, 0x11, 0, 0]);
    assert_reencodes::<CreateResponse>(SC_311_CREATE_RESPONSE_POSIX);
}

#[test]
fn samba_transform_header() {
    for (v, len) in [(SC_311_TRANSFORM_REQUEST, 104), (SC_311_TRANSFORM_RESPONSE, 80)] {
        let b = hex(v);
        let t = crate::crypto::TransformHeader::decode(&b).unwrap();
        assert_eq!((t.original_message_size as usize, t.flags, b.len()), (len, 1, len + 52));
        assert_eq!(t.nonce[12..], [0; 4], "an AES-GCM nonce is 12 bytes; the rest of the field is zero");
        assert_eq!(t.encode()[..], b[..52]);
        assert!(Header::decode(&b).is_err(), "not an SMB2 header");
    }
    let request = crate::crypto::TransformHeader::decode(&hex(SC_311_TRANSFORM_REQUEST)).unwrap();
    let response = crate::crypto::TransformHeader::decode(&hex(SC_311_TRANSFORM_RESPONSE)).unwrap();
    assert_eq!(request.session_id, response.session_id);
}

// ---------------------------------------------------------------------------------------------------------------
// Windows-only vectors (testdata/windows, not in the published package).
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn windows_pipe_open_and_standard_information() {
    let (Some(create), Some(query), Some(answer)) = (
        windows_vector!("w10_create_response_pipe"),
        windows_vector!("w10_query_info_request_standard"),
        windows_vector!("w10_query_info_response_standard"),
    ) else {
        return;
    };
    let (_, resp) = decode_bytes::<CreateResponse>(&create);
    let pipe = FileId::new(0x0000_001D_0000_0001, 0x0000_001D_0000_0001);
    assert_eq!((resp.create_action, resp.file_id, resp.file_attributes), (CreateAction::Opened, pipe, FileAttributes::NORMAL));
    assert!(resp.contexts.is_empty() && !resp.creation_time.is_set());
    // Windows leaves two bytes of stale data in Reserved2 (offset 64 + 60); we write zeros.
    assert_ne!(create[124..128], [0; 4]);
    assert_bytes_reencode::<CreateResponse>(&create, &[(124, &[0; 4])], None);

    // Windows sends QUERY_INFO without a Buffer byte and with InputBufferOffset 0x68, exactly as we encode it.
    let (_, req) = decode_bytes::<QueryInfoRequest>(&query);
    assert_eq!(req, QueryInfoRequest::for_class::<FileStandardInformation>(pipe, 24));
    assert_eq!(query.len(), 104);
    assert_bytes_reencode::<QueryInfoRequest>(&query, &[], None);
    // A named pipe reports DeletePending.
    let (_, resp) = decode_bytes::<QueryInfoResponse>(&answer);
    let standard = FileStandardInformation::decode(&resp.output).unwrap();
    assert_eq!(
        standard,
        FileStandardInformation { allocation_size: 4096, end_of_file: 0, number_of_links: 1, delete_pending: true, directory: false }
    );
    assert_eq!(standard.encode().unwrap(), resp.output);
    assert_bytes_reencode::<QueryInfoResponse>(&answer, &[], None);
}

#[test]
fn windows_network_interfaces() {
    let (Some(request), Some(response)) =
        (windows_vector!("w10_ioctl_request_network_interfaces"), windows_vector!("w10_ioctl_response_network_interfaces"))
    else {
        return;
    };
    let (_, req) = decode_bytes::<IoctlRequest>(&request);
    assert_eq!((req.ctl_code, req.file_id, req.flags, req.max_output_response), (0x0014_01FC, FileId::ANY, IOCTL_IS_FSCTL, 65536));
    assert!(req.input.is_empty());
    assert_bytes_reencode::<IoctlRequest>(&request, &[], None);
    let (_, resp) = decode_bytes::<IoctlResponse>(&response);
    assert_eq!(resp.output.len(), 416 - 112);
    assert_bytes_reencode::<IoctlResponse>(&response, &[], None);
}

#[test]
fn windows_create_contexts() {
    let (Some(request), Some(response), Some(durable_request), Some(durable_response)) = (
        windows_vector!("dac_create_request_contexts"),
        windows_vector!("dac_create_response_contexts"),
        windows_vector!("dac_create_request_durable"),
        windows_vector!("dac_create_response_durable"),
    ) else {
        return;
    };
    let names = |c: &[CreateContext]| c.iter().map(|c| String::from_utf8(c.name.clone()).unwrap()).collect::<Vec<_>>();
    let (_, req) = decode_bytes::<CreateRequest>(&request);
    assert_eq!((req.name.as_str(), req.requested_oplock_level), ("finance", oplock_level::LEASE));
    assert_eq!(names(&req.contexts), ["MxAc", "QFid", "RqLs"]);
    // Two bytes of padding between the name and the first context are not zero.
    assert_ne!(request[134..136], [0, 0]);
    assert_bytes_reencode::<CreateRequest>(&request, &[(134, &[0, 0])], None);
    let (_, req) = decode_bytes::<CreateRequest>(&durable_request);
    assert_eq!(names(&req.contexts), ["DH2Q", "MxAc", "RqLs"]);
    assert_bytes_reencode::<CreateRequest>(&durable_request, &[(134, &[0, 0])], None);

    let (_, resp) = decode_bytes::<CreateResponse>(&response);
    assert_eq!(names(&resp.contexts), ["MxAc", "QFid", "RqLs"]);
    assert_eq!(resp.contexts[0].data, [0, 0, 0, 0, 0xFF, 0x01, 0x1F, 0x00], "QueryStatus 0, MaximalAccess 0x001F01FF");
    assert_eq!((resp.contexts[1].data.len(), resp.contexts[2].data.len()), (32, 52));
    assert_eq!((resp.create_action, resp.file_attributes), (CreateAction::Opened, FileAttributes::DIRECTORY));
    assert_eq!(resp.creation_time, FileTime::from_raw(131_891_684_821_455_140));
    assert_bytes_reencode::<CreateResponse>(&response, &[], None);
    let (_, resp) = decode_bytes::<CreateResponse>(&durable_response);
    assert_eq!(names(&resp.contexts), ["MxAc", "DH2Q", "RqLs"]);
    assert_bytes_reencode::<CreateResponse>(&durable_response, &[], None);
}

#[test]
fn windows_compounded_requests() {
    let (Some(dir_request_1), Some(dir_request_2), Some(dir_response_1), Some(dir_response_2)) = (
        windows_vector!("dac_query_directory_request_compound_1"),
        windows_vector!("dac_query_directory_request_compound_2"),
        windows_vector!("dac_query_directory_response_compound_1"),
        windows_vector!("dac_query_directory_response_compound_2"),
    ) else {
        return;
    };
    let (Some(info_request_1), Some(info_request_2), Some(info_response_2)) = (
        windows_vector!("dac_query_info_request_compound_1"),
        windows_vector!("dac_query_info_request_compound_2"),
        windows_vector!("dac_query_info_response_compound_2"),
    ) else {
        return;
    };
    // The first message of a compound chain is rejected: NextCommand is not zero.
    for v in [&dir_request_1, &dir_response_1, &info_request_1] {
        assert!(matches!(Header::decode(v), Err(Error::Malformed("compounded messages are not supported"))));
    }
    // With NextCommand cleared, the body (padding included) decodes; the entries are FileIdBothDirectoryInformation.
    let mut b = dir_response_1.clone();
    b[20..24].fill(0);
    let output = decode_message::<QueryDirectoryResponse>(&b).unwrap().1.output;
    let entries = decode_directory(directory_class::FILE_ID_BOTH_DIRECTORY_INFORMATION, &output, 10).unwrap();
    assert_eq!(entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), [".", ".."]);
    assert_eq!(entries.iter().map(|e| e.short_name.as_str()).collect::<Vec<_>>(), [".", ".."]);
    assert!(entries.iter().all(|e| e.is_directory() && e.is_dot_or_dot_dot()));
    assert_eq!((entries[0].file_index, entries[1].file_index), (1, 2));
    assert_eq!(entries[1].file_id, 8_597_602_304);

    let (h, req) = decode_bytes::<QueryDirectoryRequest>(&dir_request_2);
    assert!(h.flags.contains(HeaderFlags::RELATED_OPERATIONS));
    assert_eq!((req.file_information_class, req.pattern.as_str(), req.output_buffer_length), (0x25, "*", 128));
    assert_bytes_reencode::<QueryDirectoryRequest>(&dir_request_2, &[], None);
    // The last message of the chain still carries 7 bytes of compound padding after its 9-byte ERROR body.
    let (h, _) = assert_error_bytes_reencode(&dir_response_2, &[], Some(73));
    assert_eq!(h.status, NtStatus::NO_MORE_FILES);

    // Related QUERY_INFO with a padding byte and InputBufferOffset 0: decodes, not canonical.
    let (_, req) = decode_bytes::<QueryInfoRequest>(&info_request_2);
    assert_eq!((req.info_type, req.file_info_class), (info_type::FILESYSTEM, 5));
    let (_, resp) = decode_bytes::<QueryInfoResponse>(&info_response_2);
    assert_eq!(&resp.output[12..20], [b'N', 0, b'T', 0, b'F', 0, b'S', 0]);
    assert_bytes_reencode::<QueryInfoResponse>(&info_response_2, &[], Some(92));
}

#[test]
fn windows_rename_with_stale_reserved_bytes() {
    let Some(request) = windows_vector!("dac_set_info_request_rename") else { return };
    let (_, set) = decode_bytes::<SetInfoRequest>(&request);
    assert_eq!((set.info_type, set.file_info_class), (FileRenameInformation::INFO_TYPE, FileRenameInformation::CLASS));
    let rename = FileRenameInformation::decode(&set.buffer).unwrap();
    assert_eq!(rename, FileRenameInformation { replace_if_exists: false, file_name: "engineering".into() });
    // The 7 Reserved bytes hold stale data ("MUST be ignored"); our encoding zeroes them.
    let mut expected = set.buffer.clone();
    assert_ne!(expected[1..8], [0; 7]);
    expected[1..8].fill(0);
    assert_eq!(rename.encode().unwrap(), expected);
    assert_bytes_reencode::<SetInfoRequest>(&request, &[], None);
}

// ---------------------------------------------------------------------------------------------------------------
// Every decoder over every vector: truncation, StructureSize, boundary values and random mutations.
// ---------------------------------------------------------------------------------------------------------------

type DecodeFn = fn(&[u8]) -> bool;

fn ok<M: Message>(b: &[u8]) -> bool {
    decode_message::<M>(b).is_ok()
}

fn error_ok(b: &[u8]) -> bool {
    decode_error_message(b).is_ok()
}

/// Each well-formed vector (name, bytes) with its decoder and the shortest length that may decode (normally the full
/// length; shorter where trailing bytes are padding that decoders tolerate). Windows-only vectors are included when
/// `testdata/windows` exists.
fn decodable() -> Vec<(&'static str, Vec<u8>, DecodeFn, usize)> {
    let full = usize::MAX;
    macro_rules! v {
        ($($name:ident: $decode:expr, $min:expr;)*) => { vec![$((stringify!($name), hex($name), $decode as DecodeFn, $min)),*] };
    }
    let mut all = v![
        BLOG_311_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        BLOG_311_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        BLOG_311_SESSION_SETUP_REQUEST_1: ok::<SessionSetupRequest>, full;
        BLOG_311_SESSION_SETUP_RESPONSE_1: ok::<SessionSetupResponse>, full;
        BLOG_311_SESSION_SETUP_REQUEST_2: ok::<SessionSetupRequest>, full;
        BLOG_311_SESSION_SETUP_RESPONSE_2: ok::<SessionSetupResponse>, full;
        BLOG_30_WRITE_REQUEST: ok::<WriteRequest>, full;
        BLOG_30_WRITE_RESPONSE: ok::<WriteResponse>, full;
        BLOG_30_READ_REQUEST: ok::<ReadRequest>, 112; // one-byte Buffer
        BLOG_30_READ_RESPONSE: ok::<ReadResponse>, full;
        SC_202_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SC_202_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        SC_210_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SC_210_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        SC_300_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SC_300_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        SC_302_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SC_302_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        SC_311_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SC_311_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        SIMSMB_202_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SIMSMB_202_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        SIMSMB_311_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SIMSMB_311_NEGOTIATE_RESPONSE: ok::<NegotiateResponse>, full;
        SC_MULTI_NEGOTIATE_RESPONSE_WILDCARD: ok::<NegotiateResponse>, full;
        SC_MULTI_NEGOTIATE_REQUEST: ok::<NegotiateRequest>, full;
        SC_311_SESSION_SETUP_REQUEST_1: ok::<SessionSetupRequest>, full;
        SC_311_SESSION_SETUP_RESPONSE_1: ok::<SessionSetupResponse>, full;
        SC_311_SESSION_SETUP_REQUEST_2: ok::<SessionSetupRequest>, full;
        SC_311_SESSION_SETUP_RESPONSE_2: ok::<SessionSetupResponse>, full;
        SIMSMB_311_SESSION_SETUP_LOGON_FAILURE: error_ok, 72; // padding byte after an empty ErrorData
        SC_311_TREE_CONNECT_REQUEST_IPC: ok::<TreeConnectRequest>, full;
        SC_311_TREE_CONNECT_RESPONSE_IPC: ok::<TreeConnectResponse>, full;
        SC_311_CREATE_REQUEST_PIPE: ok::<CreateRequest>, full;
        SC_311_CREATE_RESPONSE_PIPE: ok::<CreateResponse>, full;
        SC_311_IOCTL_REQUEST_BIND: ok::<IoctlRequest>, full;
        SC_311_IOCTL_RESPONSE_BIND: ok::<IoctlResponse>, full;
        SC_311_IOCTL_REQUEST_SHARE_ENUM: ok::<IoctlRequest>, full;
        SC_311_IOCTL_RESPONSE_SHARE_ENUM: ok::<IoctlResponse>, full;
        SC_311_TREE_DISCONNECT_REQUEST: ok::<TreeDisconnectRequest>, full;
        SC_311_TREE_DISCONNECT_RESPONSE: ok::<TreeDisconnectResponse>, full;
        SC_300_IOCTL_REQUEST_VALIDATE_NEGOTIATE: ok::<IoctlRequest>, full;
        SC_300_IOCTL_RESPONSE_VALIDATE_NEGOTIATE: ok::<IoctlResponse>, full;
        SC_311_IOCTL_REQUEST_DFS_REFERRAL: ok::<IoctlRequest>, full;
        SC_311_IOCTL_DFS_REFERRAL_NOT_FOUND: error_ok, 72;
        SC_311_TREE_CONNECT_REQUEST_DISK: ok::<TreeConnectRequest>, full;
        SC_311_TREE_CONNECT_RESPONSE_DISK: ok::<TreeConnectResponse>, full;
        SC_311_CREATE_REQUEST_ROOT: ok::<CreateRequest>, full;
        SC_311_CREATE_RESPONSE_ROOT: ok::<CreateResponse>, full;
        SC_311_QUERY_DIRECTORY_REQUEST_ROOT: ok::<QueryDirectoryRequest>, full;
        SC_311_QUERY_DIRECTORY_RESPONSE_ROOT: ok::<QueryDirectoryResponse>, full;
        SC_311_NO_MORE_FILES: error_ok, 72;
        SC_311_QUERY_INFO_REQUEST_FS_SIZE: ok::<QueryInfoRequest>, 104; // one-byte Buffer
        SC_311_QUERY_INFO_RESPONSE_FS_SIZE: ok::<QueryInfoResponse>, full;
        SC_311_QUERY_INFO_REQUEST_ALL: ok::<QueryInfoRequest>, 104;
        SC_311_QUERY_INFO_RESPONSE_ALL: ok::<QueryInfoResponse>, full;
        SC_311_QUERY_INFO_REQUEST_STREAMS: ok::<QueryInfoRequest>, 104;
        SC_311_QUERY_INFO_RESPONSE_STREAMS: ok::<QueryInfoResponse>, full;
        SC_311_IOCTL_REQUEST_SHADOW_COPY: ok::<IoctlRequest>, 120; // one-byte Buffer
        SC_311_IOCTL_SHADOW_COPY_INVALID_DEVICE_REQUEST: error_ok, 72;
        SC_311_CREATE_REQUEST_WRITE: ok::<CreateRequest>, 150; // name terminator
        SC_311_CREATE_RESPONSE_WRITE: ok::<CreateResponse>, full;
        SC_311_WRITE_REQUEST: ok::<WriteRequest>, full;
        SC_311_WRITE_RESPONSE: ok::<WriteResponse>, full;
        SC_311_READ_REQUEST: ok::<ReadRequest>, 112; // one-byte Buffer
        SC_311_READ_RESPONSE: ok::<ReadResponse>, full;
        SC_311_SET_INFO_REQUEST_RENAME: ok::<SetInfoRequest>, full;
        SC_311_SET_INFO_RESPONSE_RENAME: ok::<SetInfoResponse>, full;
        SC_311_SET_INFO_REQUEST_DISPOSITION: ok::<SetInfoRequest>, full;
        SC_311_QUERY_DIRECTORY_REQUEST_LISTING: ok::<QueryDirectoryRequest>, full;
        SC_311_QUERY_DIRECTORY_RESPONSE_LISTING: ok::<QueryDirectoryResponse>, full;
        SC_311_QUERY_DIRECTORY_NO_SUCH_FILE: error_ok, 72;
        SC_311_CREATE_REQUEST_MISSING: ok::<CreateRequest>, 142;
        SC_311_CREATE_NOT_FOUND: error_ok, 72;
        SC_311_ECHO_REQUEST: ok::<EchoRequest>, full;
        SC_311_ECHO_RESPONSE: ok::<EchoResponse>, full;
        SIMSMB_311_CREATE_REQUEST_FILE: ok::<CreateRequest>, full;
        SIMSMB_311_CREATE_RESPONSE_FILE: ok::<CreateResponse>, full;
        SIMSMB_311_WRITE_REQUEST: ok::<WriteRequest>, full;
        SIMSMB_311_WRITE_RESPONSE: ok::<WriteResponse>, full;
        SIMSMB_311_FLUSH_REQUEST: ok::<FlushRequest>, full;
        SIMSMB_311_FLUSH_RESPONSE: ok::<FlushResponse>, full;
        SIMSMB_311_READ_REQUEST: ok::<ReadRequest>, 112; // one-byte Buffer
        SIMSMB_311_READ_RESPONSE: ok::<ReadResponse>, full;
        SIMSMB_311_READ_END_OF_FILE: error_ok, 72;
        SIMSMB_311_QUERY_INFO_REQUEST_NETWORK_OPEN: ok::<QueryInfoRequest>, full;
        SIMSMB_311_QUERY_INFO_RESPONSE_NETWORK_OPEN: ok::<QueryInfoResponse>, full;
        SIMSMB_311_SET_INFO_REQUEST_BASIC: ok::<SetInfoRequest>, full;
        SIMSMB_311_SET_INFO_REQUEST_END_OF_FILE: ok::<SetInfoRequest>, full;
        SIMSMB_311_SET_INFO_REQUEST_RENAME: ok::<SetInfoRequest>, full;
        SIMSMB_311_CLOSE_REQUEST_POSTQUERY: ok::<CloseRequest>, full;
        SIMSMB_311_CLOSE_RESPONSE_POSTQUERY: ok::<CloseResponse>, full;
        SIMSMB_311_LOGOFF_REQUEST: ok::<LogoffRequest>, full;
        SIMSMB_311_LOGOFF_RESPONSE: ok::<LogoffResponse>, full;
        SC_311_QUERY_INFO_REQUEST_SECURITY: ok::<QueryInfoRequest>, 104;
        SC_311_QUERY_INFO_RESPONSE_SECURITY: ok::<QueryInfoResponse>, full;
        SC_210_CHANGE_NOTIFY_PENDING: error_ok, 72;
        PROXY_210_CANCEL_REQUEST: ok::<CancelRequest>, full;
        SC_210_CHANGE_NOTIFY_CANCELLED: error_ok, 72;
        SC_311_CREATE_REQUEST_POSIX: ok::<CreateRequest>, full;
        SC_311_CREATE_RESPONSE_POSIX: ok::<CreateResponse>, full;
    ];
    let windows: [(&'static str, Option<Vec<u8>>, DecodeFn, usize); 10] = [
        ("w10_create_response_pipe", windows_vector!("w10_create_response_pipe"), ok::<CreateResponse>, full),
        ("w10_query_info_request_standard", windows_vector!("w10_query_info_request_standard"), ok::<QueryInfoRequest>, full),
        ("w10_query_info_response_standard", windows_vector!("w10_query_info_response_standard"), ok::<QueryInfoResponse>, full),
        ("w10_ioctl_request_network_interfaces", windows_vector!("w10_ioctl_request_network_interfaces"), ok::<IoctlRequest>, full),
        ("w10_ioctl_response_network_interfaces", windows_vector!("w10_ioctl_response_network_interfaces"), ok::<IoctlResponse>, full),
        ("dac_create_request_contexts", windows_vector!("dac_create_request_contexts"), ok::<CreateRequest>, full),
        ("dac_create_response_contexts", windows_vector!("dac_create_response_contexts"), ok::<CreateResponse>, full),
        ("dac_create_request_durable", windows_vector!("dac_create_request_durable"), ok::<CreateRequest>, full),
        ("dac_create_response_durable", windows_vector!("dac_create_response_durable"), ok::<CreateResponse>, full),
        ("dac_set_info_request_rename", windows_vector!("dac_set_info_request_rename"), ok::<SetInfoRequest>, full),
    ];
    let compound: [(&'static str, Option<Vec<u8>>, DecodeFn, usize); 4] = [
        (
            "dac_query_directory_request_compound_2",
            windows_vector!("dac_query_directory_request_compound_2"),
            ok::<QueryDirectoryRequest>,
            full,
        ),
        ("dac_query_directory_response_compound_2", windows_vector!("dac_query_directory_response_compound_2"), error_ok, 72),
        ("dac_query_info_request_compound_2", windows_vector!("dac_query_info_request_compound_2"), ok::<QueryInfoRequest>, 104),
        ("dac_query_info_response_compound_2", windows_vector!("dac_query_info_response_compound_2"), ok::<QueryInfoResponse>, 92),
    ];
    all.extend(windows.into_iter().chain(compound).filter_map(|(name, bytes, decode, min)| Some((name, bytes?, decode, min))));
    all
}

#[test]
fn every_vector_decodes_and_every_truncation_fails() {
    for (name, b, decode, min_len) in decodable() {
        assert!(decode(&b), "{name} does not decode");
        let min_len = min_len.min(b.len());
        assert!(decode(&b[..min_len]), "{name} at its minimum length");
        for len in 0..min_len {
            assert!(!decode(&b[..len]), "{name} truncated to {len} bytes decodes");
        }
    }
}

#[test]
fn wrong_structure_size_is_rejected() {
    for (name, b, decode, _) in decodable() {
        for delta in [1u16, 2, 0x100, 0x8000] {
            let mut bad = b.clone();
            let size = u16::from_le_bytes([bad[64], bad[65]]) ^ delta;
            bad[64..66].copy_from_slice(&size.to_le_bytes());
            assert!(!decode(&bad), "{name} with StructureSize {size}");
        }
    }
}

/// Run every decoder in the crate over `b`. For message types, a successful decode must re-encode to bytes that
/// decode to the same value.
fn decode_everything(b: &[u8]) {
    fn stable<M: Message + PartialEq + Debug>(b: &[u8]) {
        if let Ok(m) = decode_body::<M>(b) {
            let header = Header::decode(b).unwrap_or_else(|_| Header::new(M::COMMAND));
            let again = encode_message(&header, &m).unwrap();
            assert_eq!(decode_body::<M>(&again).unwrap(), m);
        }
    }
    let _ = Header::decode(b);
    stable::<NegotiateRequest>(b);
    stable::<NegotiateResponse>(b);
    stable::<SessionSetupRequest>(b);
    stable::<SessionSetupResponse>(b);
    stable::<LogoffRequest>(b);
    stable::<LogoffResponse>(b);
    stable::<TreeConnectRequest>(b);
    stable::<TreeConnectResponse>(b);
    stable::<TreeDisconnectRequest>(b);
    stable::<TreeDisconnectResponse>(b);
    stable::<CreateRequest>(b);
    stable::<CreateResponse>(b);
    stable::<CloseRequest>(b);
    stable::<CloseResponse>(b);
    stable::<FlushRequest>(b);
    stable::<FlushResponse>(b);
    stable::<ReadRequest>(b);
    stable::<ReadResponse>(b);
    stable::<WriteRequest>(b);
    stable::<WriteResponse>(b);
    stable::<QueryDirectoryRequest>(b);
    stable::<QueryDirectoryResponse>(b);
    stable::<QueryInfoRequest>(b);
    stable::<QueryInfoResponse>(b);
    stable::<SetInfoRequest>(b);
    stable::<SetInfoResponse>(b);
    stable::<IoctlRequest>(b);
    stable::<IoctlResponse>(b);
    stable::<EchoRequest>(b);
    stable::<EchoResponse>(b);
    stable::<CancelRequest>(b);
    stable::<OplockBreakNotification>(b);
    stable::<LeaseBreakNotification>(b);
    let _ = BreakNotification::decode(b);
    if let Ok(e) = ErrorResponse::decode(b) {
        let again = e.encode(&Header::new(Command::Create)).unwrap();
        assert_eq!(ErrorResponse::decode(&again).unwrap(), e);
    }
    let body = b.get(HEADER_LEN..).unwrap_or_default();
    let mut outputs = vec![body];
    let directory = decode_body::<QueryDirectoryResponse>(b).map(|r| r.output);
    if let Ok(output) = &directory {
        outputs.push(output);
    }
    for buf in outputs {
        for class in [0x01, 0x02, 0x03, 0x0C, 0x25, 0x26] {
            if let Ok(entries) = decode_directory(class, buf, 200) {
                let (again, n) = encode_directory(class, &entries, usize::MAX).unwrap();
                assert_eq!(n, entries.len());
                assert_eq!(decode_directory(class, &again, 200).unwrap(), entries);
            }
        }
        let _ = decode_create_contexts(buf);
        let _ = FileBasicInformation::decode(buf);
        let _ = FileStandardInformation::decode(buf);
        let _ = FileNetworkOpenInformation::decode(buf);
        let _ = FileEndOfFileInformation::decode(buf);
        let _ = FileDispositionInformation::decode(buf);
        let _ = FileRenameInformation::decode(buf);
        let _ = FileAllInformation::decode(buf);
        let _ = FileFsSizeInformation::decode(buf);
        let _ = FileFsFullSizeInformation::decode(buf);
        let _ = ValidateNegotiateInfoRequest::decode(buf);
        let _ = ValidateNegotiateInfoResponse::decode(buf);
    }
}

/// All vectors, including the ones that do not decode as a whole (compound heads, CHANGE_NOTIFY, TRANSFORM), plus
/// self-encoded messages for types no recording contains.
fn corpus() -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = decodable().into_iter().map(|(_, b, _, _)| b).collect();
    let compound_heads = [
        windows_vector!("dac_query_directory_request_compound_1"),
        windows_vector!("dac_query_directory_response_compound_1"),
        windows_vector!("dac_query_info_request_compound_1"),
    ];
    for mut b in compound_heads.into_iter().flatten() {
        all.push(b.clone());
        b[20..24].fill(0);
        all.push(b);
    }
    all.extend(windows_vector!("dac_query_info_response_compound_1"));
    for v in [SC_210_CHANGE_NOTIFY_REQUEST, SC_210_CHANGE_NOTIFY_RESPONSE, SC_311_TRANSFORM_REQUEST, SC_311_TRANSFORM_RESPONSE] {
        all.push(hex(v));
    }
    let mut break_header = Header::new(Command::OplockBreak);
    break_header.message_id = UNSOLICITED_MESSAGE_ID;
    all.push(encode_message(&break_header, &OplockBreakNotification { oplock_level: 1, file_id: FileId::new(1, 2) }).unwrap());
    all.push(encode_message(&break_header, &LeaseBreakNotification { body: vec![7; 42] }).unwrap());
    let error = ErrorResponse {
        contexts: vec![
            ErrorContext { error_id: 0, data: vec![1, 2, 3] },
            ErrorContext { error_id: error_id::SHARE_REDIRECT, data: vec![4; 16] },
        ],
        data: vec![],
    };
    all.push(error.encode(&Header::new(Command::TreeConnect)).unwrap());
    let mut neg = Header::new(Command::Negotiate);
    neg.flags = HeaderFlags::SERVER_TO_REDIR;
    let response = NegotiateResponse {
        contexts: vec![
            NegotiateContext::PreauthIntegrity { hash_algorithms: vec![1], salt: vec![2; 32] },
            NegotiateContext::Encryption { ciphers: vec![2] },
            NegotiateContext::Signing { algorithms: vec![2] },
            NegotiateContext::NetName("server".into()),
            NegotiateContext::Other { context_type: 0x99, data: vec![1, 2, 3] },
        ],
        ..decode::<NegotiateResponse>(SC_311_NEGOTIATE_RESPONSE).1
    };
    all.push(encode_message(&neg, &response).unwrap());
    let mut entries = vec![DirectoryEntry::new("."), DirectoryEntry::new("..")];
    entries[1].short_name = "..".into();
    for class in [0x01, 0x02, 0x03, 0x25, 0x26] {
        let (output, _) = encode_directory(class, &entries, usize::MAX).unwrap();
        all.push(encode_message(&Header::new(Command::QueryDirectory), &QueryDirectoryResponse { output }).unwrap());
    }
    all
}

/// Deterministic xorshift64* generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn boundary_values_at_every_field_offset() {
    // Write interesting 16- and 32-bit values at every even offset of the first 192 body bytes: offsets into the
    // header, just past the end, u16/u32::MAX, zero, small odd values.
    for b in corpus() {
        decode_everything(&b);
        let len = b.len() as u32;
        let values = [0u32, 1, 7, 8, 63, 64, 0x48, 0x70, 0x78, len - 1, len, len + 1, 0xFFFF, 0x7FFF_FFFF, u32::MAX];
        for at in (HEADER_LEN..b.len().min(HEADER_LEN + 192)).step_by(2) {
            for &v in &values {
                let mut m = b.clone();
                m[at..(at + 2).min(b.len())].copy_from_slice(&v.to_le_bytes()[..(b.len() - at).min(2)]);
                decode_everything(&m);
                if at + 4 <= b.len() {
                    m[at..at + 4].copy_from_slice(&v.to_le_bytes());
                    decode_everything(&m);
                }
            }
        }
    }
}

#[test]
fn random_mutations_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for b in corpus() {
        let rounds = if b.len() > 2048 { 40 } else { 400 };
        for _ in 0..rounds {
            let mut m = b.clone();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(m.len());
                match rng.below(6) {
                    0 => m[at] ^= 1 << rng.below(8),
                    1 => m[at] = rng.next() as u8,
                    2 => m[at] = [0x00, 0x01, 0x7F, 0x80, 0xFF][rng.below(5)],
                    3 => m.truncate(at.max(1)),
                    4 => m.extend((0..rng.below(16)).map(|_| rng.next() as u8)),
                    _ => {
                        // A random little-endian 32-bit value at a random aligned offset in the body.
                        let at = HEADER_LEN + (rng.below(m.len().saturating_sub(HEADER_LEN + 4).max(1)) & !3);
                        if at + 4 <= m.len() {
                            m[at..at + 4].copy_from_slice(&(rng.next() as u32 >> rng.below(32)).to_le_bytes());
                        }
                    }
                }
            }
            decode_everything(&m);
        }
    }
}
