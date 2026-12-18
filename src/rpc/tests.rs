//! Cross-module tests: PDUs recorded against Samba (and Windows-only ones from `testdata/windows`), hand-built NDR 2.0
//! NetrShareEnum vectors, client ↔ server runs, malformed input and a deterministic mutation loop.

use super::ndr::NdrWriter;
use super::pdu::*;
use super::srvsvc::*;
use crate::Error;

// ---------------------------------------------------------------------------------------------------------------
// Recorded PDUs: smbclient 4.25.3 and simsmb against Samba 4.25.3, SMB 3.1.1, srvsvc over FSCTL_PIPE_TRANSCEIVE on
// IPC$, recorded with scripts/record-vectors/record.sh (see src/smb2/tests/vectors.rs for the SMB2 messages that
// carry them). Samba negotiates NDR 2.0, so the NetrShareEnum stubs are checked against the NDR 2.0 codec.
// ---------------------------------------------------------------------------------------------------------------

/// BIND from smbclient (FSCTL_PIPE_TRANSCEIVE input of `SC_311_IOCTL_REQUEST_BIND`) (116 bytes).
const SAMBA_BIND: &str = "\
    05000B03100000007400000001000000B810B810000000000200000000000100C84F324B7016D30112785A47BF6EE188\
    03000000045D888AEB1CC9119FE808002B1048600200000001000100C84F324B7016D30112785A47BF6EE18803000000\
    2C1CB76C12984045030000000000000001000000";

/// BIND_ACK from Samba (output of `SC_311_IOCTL_RESPONSE_BIND`) (92 bytes).
const SAMBA_BIND_ACK: &str = "\
    05000C03100000005C00000001000000B810B8101C2B00000D005C706970655C73727673766300000200000000000000\
    045D888AEB1CC9119FE808002B10486002000000030003000000000000000000000000000000000000000000";

/// NetrShareEnum REQUEST from smbclient (input of `SC_311_IOCTL_REQUEST_SHARE_ENUM`) (92 bytes).
const SAMBA_REQUEST: &str = "\
    05000003100000005C000000020000004400000000000F00000002000A000000000000000A000000530049004D005300\
    4D00420053005200560000000100000001000000040002000000000000000000FFFFFFFF0800020000000000";

/// NetrShareEnum RESPONSE from Samba (output of `SC_311_IOCTL_RESPONSE_SHARE_ENUM`) (264 bytes).
const SAMBA_RESPONSE: &str = "\
    05000203100000000801000002000000F00000000000000001000000010000000C000200020000001000020002000000\
    1400020000000000180002001C00020003000080200002000700000000000000070000007000750062006C0069006300\
    00000000140000000000000014000000730069006D0073006D00620020007000750062006C0069006300200073006800\
    61007200650000000500000000000000050000004900500043002400000000001D000000000000001D00000049005000\
    43002000530065007200760069006300650020002800730069006D0073006D006200200076006500630074006F007200\
    730029000000000002000000240002000000000000000000";

/// BIND from simsmb (`simsmb SMB3_11`, message 16.11) (72 bytes).
const SIMSMB_BIND: &str = "\
    05000B03100000004800000001000000B810B810000000000100000000000100C84F324B7016D30112785A47BF6EE188\
    03000000045D888AEB1CC9119FE808002B10486002000000";

/// Samba's BIND_ACK to it (message 16.12) (68 bytes).
const SIMSMB_BIND_ACK: &str = "\
    05000C03100000004400000001000000B810B810CFE900000D005C706970655C73727673766300000100000000000000\
    045D888AEB1CC9119FE808002B10486002000000";

/// NetrShareEnum REQUEST from simsmb (message 16.13) (96 bytes).
const SIMSMB_REQUEST: &str = "\
    050000031000000060000000020000004800000000000F00000002000C000000000000000C0000005C005C0053004900\
    4D0053004D00420053005200560000000100000001000000040002000000000000000000FFFFFFFF0800020000000000";

/// Samba's RESPONSE to it (message 16.14) (264 bytes).
const SIMSMB_RESPONSE: &str = "\
    05000203100000000801000002000000F00000000000000001000000010000000C000200020000001000020002000000\
    1400020000000000180002001C00020003000080200002000700000000000000070000007000750062006C0069006300\
    00000000140000000000000014000000730069006D0073006D00620020007000750062006C0069006300200073006800\
    61007200650000000500000000000000050000004900500043002400000000001D000000000000001D00000049005000\
    43002000530065007200760069006300650020002800730069006D0073006D006200200076006500630074006F007200\
    730029000000000002000000240002000000000000000000";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Bind time feature negotiation 6cb71c2c-9812-4540-0300-000000000000 v1.0 ([MS-RPCE] 3.3.1.5.3, bitmask 0x0003).
const BIND_TIME_FEATURES: SyntaxId =
    SyntaxId { uuid: Uuid::new(0x6CB7_1C2C, 0x9812, 0x4540, [3, 0, 0, 0, 0, 0, 0, 0]), major: 1, minor: 0 };
const NO_SYNTAX: SyntaxId = SyntaxId { uuid: Uuid::new(0, 0, 0, [0; 8]), major: 0, minor: 0 };

fn samba_shares() -> Vec<Share> {
    vec![Share::new("public", 0, "simsmb public share"), Share::new("IPC$", 0x8000_0003, "IPC Service (simsmb vectors)")]
}

#[test]
fn samba_bind_and_ack() {
    let bind = hex(SAMBA_BIND);
    let pdu = Pdu::decode(&bind).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 1));
    let Body::Bind(b) = &pdu.body else { panic!("{pdu:?}") };
    assert_eq!((b.max_xmit_frag, b.max_recv_frag, b.assoc_group_id), (4280, 4280, 0));
    let ctx = |id, t| PresentationContext { context_id: id, abstract_syntax: SRVSVC_SYNTAX, transfer_syntaxes: vec![t] };
    assert_eq!(b.contexts, [ctx(0, NDR_SYNTAX), ctx(1, BIND_TIME_FEATURES)]);
    assert_eq!(pdu.encode().unwrap(), bind);
    // Our test server accepts the NDR 2.0 context and rejects the feature negotiation context.
    let reply = SrvsvcServer::new(vec![]).handle(&bind).unwrap();
    let Body::BindAck(ack) = Pdu::decode(&reply).unwrap().body else { panic!() };
    let results: Vec<_> = ack.results.iter().map(|r| (r.result, r.reason, r.transfer_syntax)).collect();
    assert_eq!(results, [(0, 0, NDR_SYNTAX), (2, 2, NO_SYNTAX)]);

    let ack_bytes = hex(SAMBA_BIND_ACK);
    let pdu = Pdu::decode(&ack_bytes).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 1));
    let Body::BindAck(ack) = &pdu.body else { panic!("{pdu:?}") };
    assert_eq!((ack.max_xmit_frag, ack.max_recv_frag, ack.assoc_group_id), (4280, 4280, 0x2B1C));
    assert_eq!(ack.secondary_address, b"\\pipe\\srvsvc\0", "13 bytes, then one pad byte to offset 40");
    assert_eq!(
        ack.results,
        [
            ContextResult { result: 0, reason: 0, transfer_syntax: NDR_SYNTAX },
            // negotiate_ack (3) with the bind time feature bitmask 0x0003 in the reason field.
            ContextResult { result: 3, reason: 3, transfer_syntax: NO_SYNTAX },
        ]
    );
    assert_eq!(pdu.encode().unwrap(), ack_bytes);
    // Our client offers one context, so an ack with two results is malformed for it.
    let mut client = SrvsvcClient::new("srv", 100, 1 << 20).unwrap();
    client.bind().unwrap();
    assert!(matches!(client.receive(&ack_bytes), Err(Error::Malformed(_))));
}

#[test]
fn samba_ndr20_request_and_response() {
    let request = hex(SAMBA_REQUEST);
    let pdu = Pdu::decode(&request).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 2));
    let Body::Request(q) = &pdu.body else { panic!() };
    assert_eq!((q.alloc_hint, q.context_id, q.opnum, q.stub.len()), (68, 0, 15, 68));
    assert_eq!(pdu.encode().unwrap(), request);
    // smbclient sends the server name without the leading backslashes.
    let stub = ShareEnumRequest::decode(&q.stub).unwrap();
    assert_eq!(stub, ShareEnumRequest { server_name: Some("SIMSMBSRV".into()), prefered_maximum_length: u32::MAX, resume_handle: Some(0) });
    assert_eq!(stub.encode().unwrap(), q.stub);

    let response = hex(SAMBA_RESPONSE);
    let pdu = Pdu::decode(&response).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 2));
    let Body::Response(p) = &pdu.body else { panic!() };
    assert_eq!((p.alloc_hint, p.context_id, p.cancel_count, p.stub.len()), (240, 0, 0, 240));
    assert_eq!(pdu.encode().unwrap(), response);
    let decoded = ShareEnumResponse::decode(&p.stub, 10).unwrap();
    assert_eq!(decoded, ShareEnumResponse { shares: samba_shares(), total_entries: 2, resume_handle: Some(0), status: 0 });
    assert!(decoded.shares[0].is_disk() && !decoded.shares[0].is_special());
    assert!(decoded.shares[1].is_ipc() && decoded.shares[1].is_special());
    assert!(matches!(ShareEnumResponse::decode(&p.stub, 1), Err(Error::LimitExceeded(_))));
    // Samba numbers its referents from 0x0002000C, we from 0x00020000: same structure, different bytes.
    let ours = decoded.encode().unwrap();
    assert_eq!((ours.len(), ShareEnumResponse::decode(&ours, 10).unwrap()), (p.stub.len(), decoded));
    assert_eq!((&p.stub[8..12], &ours[8..12]), (&[0x0C, 0, 2, 0][..], &[0, 0, 2, 0][..]));
    for chunk in [1, 5, 16, 17, 264] {
        let mut r = Reassembler::response(2, 0, DEFAULT_FRAG, 4096);
        let mut out = None;
        for part in response.chunks(chunk) {
            out = r.push(part).unwrap();
        }
        assert_eq!(out.unwrap().stub, response[24..]);
    }
}

#[test]
fn simsmb_client_against_samba() {
    // Our client produces the recorded BIND and REQUEST byte for byte and accepts Samba's replies.
    let mut client = SrvsvcClient::new("SIMSMBSRV", 100, 1 << 20).unwrap();
    assert_eq!(client.bind().unwrap(), hex(SIMSMB_BIND));
    assert_eq!(client.receive(&hex(SIMSMB_BIND_ACK)).unwrap(), Action::Send(vec![hex(SIMSMB_REQUEST)]));
    assert_eq!(client.receive(&hex(SIMSMB_RESPONSE)).unwrap(), Action::Done(samba_shares()));
    // Samba answers the BIND with the requested context only, and both clients get the same RESPONSE stub.
    let Body::BindAck(ack) = Pdu::decode(&hex(SIMSMB_BIND_ACK)).unwrap().body else { panic!() };
    assert_eq!(ack.results, [ContextResult { result: 0, reason: 0, transfer_syntax: NDR_SYNTAX }]);
    assert_eq!(SIMSMB_RESPONSE, SAMBA_RESPONSE);
    // Delivered in pieces, as pipe reads may split it.
    let mut client = SrvsvcClient::new("SIMSMBSRV", 100, 1 << 20).unwrap();
    client.bind().unwrap();
    client.receive(&hex(SIMSMB_BIND_ACK)).unwrap();
    let response = hex(SIMSMB_RESPONSE);
    let (head, tail) = response.split_at(100);
    assert_eq!(client.receive(head).unwrap(), Action::Receive);
    assert_eq!(client.receive(tail).unwrap(), Action::Done(samba_shares()));
}

// ---------------------------------------------------------------------------------------------------------------
// Windows-only PDUs (testdata/windows, not in the published package): a BIND offering NDR64 and the NDR64 call.
// ---------------------------------------------------------------------------------------------------------------

/// A Windows-only vector from `testdata/windows/` (see the README there); `None`, with a note, when the directory is
/// missing (published package).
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

/// NDR64 transfer syntax 71710533-beba-4937-8319-b5dbef9ccc36 v1.0 ([MS-RPCE] 2.2.5).
const NDR64_SYNTAX: SyntaxId =
    SyntaxId { uuid: Uuid::new(0x7171_0533, 0xBEBA, 0x4937, [0x83, 0x19, 0xB5, 0xDB, 0xEF, 0x9C, 0xCC, 0x36]), major: 1, minor: 0 };

#[test]
fn windows_bind() {
    let Some(bind) = windows_vector!("w10_rpc_bind") else { return };
    let pdu = Pdu::decode(&bind).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 2));
    let Body::Bind(b) = &pdu.body else { panic!("{pdu:?}") };
    assert_eq!((b.max_xmit_frag, b.max_recv_frag, b.assoc_group_id), (4280, 4280, 0));
    let ctx = |id, t| PresentationContext { context_id: id, abstract_syntax: SRVSVC_SYNTAX, transfer_syntaxes: vec![t] };
    assert_eq!(b.contexts, [ctx(0, NDR_SYNTAX), ctx(1, NDR64_SYNTAX), ctx(2, BIND_TIME_FEATURES)]);
    assert_eq!(pdu.encode().unwrap(), bind);

    // Our test server accepts the NDR 2.0 context and rejects the other two.
    let reply = SrvsvcServer::new(vec![]).handle(&bind).unwrap();
    let ack = Pdu::decode(&reply).unwrap();
    assert_eq!(ack.call_id, 2);
    let Body::BindAck(ack) = ack.body else { panic!() };
    assert_eq!(ack.secondary_address, b"\\PIPE\\srvsvc\0");
    let results: Vec<_> = ack.results.iter().map(|r| (r.result, r.reason, r.transfer_syntax)).collect();
    assert_eq!(results, [(0, 0, NDR_SYNTAX), (2, 2, NO_SYNTAX), (2, 2, NO_SYNTAX)]);
}

#[test]
fn windows_bind_ack() {
    let Some(ack_bytes) = windows_vector!("w10_rpc_bind_ack") else { return };
    let pdu = Pdu::decode(&ack_bytes).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 2));
    let Body::BindAck(ack) = &pdu.body else { panic!("{pdu:?}") };
    assert_eq!((ack.max_xmit_frag, ack.max_recv_frag, ack.assoc_group_id), (4280, 4280, 0x9CF3));
    assert_eq!(ack.secondary_address, b"\\PIPE\\srvsvc\0", "13 bytes, then one pad byte to offset 40");
    assert_eq!(
        ack.results,
        [
            ContextResult { result: 2, reason: 2, transfer_syntax: NO_SYNTAX },
            ContextResult { result: 0, reason: 0, transfer_syntax: NDR64_SYNTAX },
            ContextResult { result: 3, reason: 3, transfer_syntax: NO_SYNTAX },
        ]
    );
    assert_eq!(pdu.encode().unwrap(), ack_bytes);

    // The client offered one context; with the call id patched to ours it still refuses this ack (three results).
    let mut patched = ack_bytes.clone();
    patched[12] = 1;
    let mut client = SrvsvcClient::new("srv", 100, 1 << 20).unwrap();
    client.bind().unwrap();
    assert!(matches!(client.receive(&patched), Err(Error::Malformed(_))));
    // Unpatched: the call id does not match.
    let mut client = SrvsvcClient::new("srv", 100, 1 << 20).unwrap();
    client.bind().unwrap();
    assert!(client.receive(&ack_bytes).is_err());
}

#[test]
fn windows_ndr64_request_and_response() {
    let (Some(request), Some(response)) = (windows_vector!("w10_rpc_request"), windows_vector!("w10_rpc_response")) else {
        return;
    };
    let pdu = Pdu::decode(&request).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 2));
    let Body::Request(q) = &pdu.body else { panic!() };
    assert_eq!((q.alloc_hint, q.context_id, q.opnum, q.stub.len()), (128, 1, 15, 128));
    assert_eq!(pdu.encode().unwrap(), request);
    // NDR64 is not NDR 2.0: the 8-byte pointer makes the string offset non-zero.
    assert!(ShareEnumRequest::decode(&q.stub).is_err());

    let pdu = Pdu::decode(&response).unwrap();
    assert_eq!((pdu.flags, pdu.call_id), (PFC_SINGLE, 2));
    let Body::Response(p) = &pdu.body else { panic!() };
    assert_eq!((p.alloc_hint, p.context_id, p.cancel_count, p.stub.len()), (412, 1, 0, 412));
    assert_eq!(pdu.encode().unwrap(), response);
    for chunk in [1, 5, 16, 17, 436] {
        let mut r = Reassembler::response(2, 1, DEFAULT_FRAG, 4096);
        let mut out = None;
        for part in response.chunks(chunk) {
            out = r.push(part).unwrap();
        }
        assert_eq!(out.unwrap().stub, response[24..]);
    }
    assert!(ShareEnumResponse::decode(&p.stub, 100).is_err(), "NDR64 stub is rejected by the NDR 2.0 decoder");
}

// ---------------------------------------------------------------------------------------------------------------
// Hand-built NDR 2.0 stubs, field by field from [MS-SRVS] 3.1.4.8 / 2.2.4 and C706 chapter 14, independent of any
// recording.
// ---------------------------------------------------------------------------------------------------------------

#[rustfmt::skip]
const NDR20_REQUEST: [u8; 60] = [
    0x00, 0x00, 0x02, 0x00,             // ServerName: unique pointer, referent 0x00020000
    0x06, 0x00, 0x00, 0x00,             //   max_count 6
    0x00, 0x00, 0x00, 0x00,             //   offset 0
    0x06, 0x00, 0x00, 0x00,             //   actual_count 6
    0x5c, 0x00, 0x5c, 0x00, 0x53, 0x00, 0x52, 0x00, 0x56, 0x00, 0x00, 0x00, // "\\SRV" + NUL
    0x01, 0x00, 0x00, 0x00,             // InfoStruct (ref, not marshalled) -> Level 1
    0x01, 0x00, 0x00, 0x00,             //   union discriminant 1
    0x04, 0x00, 0x02, 0x00,             //   Level1: unique pointer, referent 0x00020004
    0x00, 0x00, 0x00, 0x00,             //   (deferred) SHARE_INFO_1_CONTAINER.EntriesRead 0
    0x00, 0x00, 0x00, 0x00,             //   Buffer: null
    0xff, 0xff, 0xff, 0xff,             // PreferedMaximumLength MAX_PREFERRED_LENGTH
    0x08, 0x00, 0x02, 0x00,             // ResumeHandle: unique pointer, referent 0x00020008
    0x00, 0x00, 0x00, 0x00,             //   *ResumeHandle 0
];

#[rustfmt::skip]
const NDR20_RESPONSE: [u8; 192] = [
    0x01, 0x00, 0x00, 0x00,             //   0 Level 1
    0x01, 0x00, 0x00, 0x00,             //   4 union discriminant 1
    0x00, 0x00, 0x02, 0x00,             //   8 Level1 container: referent 0x00020000
    0x02, 0x00, 0x00, 0x00,             //  12 EntriesRead 2
    0x04, 0x00, 0x02, 0x00,             //  16 Buffer: referent 0x00020004
    0x02, 0x00, 0x00, 0x00,             //  20 array conformance (max_count) 2
    0x08, 0x00, 0x02, 0x00,             //  24 [0] shi1_netname referent
    0x00, 0x00, 0x00, 0x80,             //  28 [0] shi1_type STYPE_DISKTREE | STYPE_SPECIAL
    0x0c, 0x00, 0x02, 0x00,             //  32 [0] shi1_remark referent
    0x10, 0x00, 0x02, 0x00,             //  36 [1] shi1_netname referent
    0x03, 0x00, 0x00, 0x80,             //  40 [1] shi1_type STYPE_IPC | STYPE_SPECIAL
    0x14, 0x00, 0x02, 0x00,             //  44 [1] shi1_remark referent
    0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, //  48 netname[0]: 7, 0, 7
    0x41, 0x00, 0x44, 0x00, 0x4d, 0x00, 0x49, 0x00, 0x4e, 0x00, 0x24, 0x00, 0x00, 0x00, //  60 "ADMIN$" NUL
    0x00, 0x00,                         //  74 pad to 4
    0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, //  76 remark[0]: 13, 0, 13
    0x52, 0x00, 0x65, 0x00, 0x6d, 0x00, 0x6f, 0x00, 0x74, 0x00, 0x65, 0x00, 0x20, 0x00, //  88 "Remote "
    0x41, 0x00, 0x64, 0x00, 0x6d, 0x00, 0x69, 0x00, 0x6e, 0x00, 0x00, 0x00, // 102 "Admin" NUL
    0x00, 0x00,                         // 114 pad
    0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, // 116 netname[1]: 5, 0, 5
    0x49, 0x00, 0x50, 0x00, 0x43, 0x00, 0x24, 0x00, 0x00, 0x00, // 128 "IPC$" NUL
    0x00, 0x00,                         // 138 pad
    0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00, // 140 remark[1]: 11, 0, 11
    0x52, 0x00, 0x65, 0x00, 0x6d, 0x00, 0x6f, 0x00, 0x74, 0x00, 0x65, 0x00, 0x20, 0x00, // 152 "Remote "
    0x49, 0x00, 0x50, 0x00, 0x43, 0x00, 0x00, 0x00, // 166 "IPC" NUL
    0x00, 0x00,                         // 174 pad
    0x02, 0x00, 0x00, 0x00,             // 176 TotalEntries 2
    0x18, 0x00, 0x02, 0x00,             // 180 ResumeHandle: referent 0x00020018
    0x00, 0x00, 0x00, 0x00,             // 184 *ResumeHandle 0
    0x00, 0x00, 0x00, 0x00,             // 188 WERROR ERROR_SUCCESS
];

fn two_shares() -> Vec<Share> {
    vec![Share::new("ADMIN$", 0x8000_0000, "Remote Admin"), Share::new("IPC$", 0x8000_0003, "Remote IPC")]
}

#[test]
fn ndr20_request_vector() {
    let request = ShareEnumRequest { server_name: Some("\\\\SRV".into()), prefered_maximum_length: u32::MAX, resume_handle: Some(0) };
    assert_eq!(request.encode().unwrap(), NDR20_REQUEST);
    assert_eq!(ShareEnumRequest::decode(&NDR20_REQUEST).unwrap(), request);
    // The client builds exactly this stub inside its first REQUEST.
    let mut client = SrvsvcClient::new("SRV", 10, 1 << 16).unwrap();
    let bind = client.bind().unwrap();
    let ack = SrvsvcServer::new(vec![]).handle(&bind).unwrap();
    let Action::Send(pdus) = client.receive(&ack).unwrap() else { panic!() };
    let pdu = Pdu::decode(&pdus[0]).unwrap();
    assert_eq!(pdu.call_id, 2);
    assert_eq!(pdu.body, Body::Request(Request { alloc_hint: 60, context_id: 0, opnum: 15, stub: NDR20_REQUEST.to_vec() }));
    // A null server name and a null resume handle are also valid.
    let bare = ShareEnumRequest { server_name: None, prefered_maximum_length: 0, resume_handle: None };
    assert_eq!(ShareEnumRequest::decode(&bare.encode().unwrap()).unwrap(), bare);
}

#[test]
fn ndr20_response_vector() {
    let response = ShareEnumResponse { shares: two_shares(), total_entries: 2, resume_handle: Some(0), status: 0 };
    assert_eq!(response.encode().unwrap(), NDR20_RESPONSE);
    assert_eq!(ShareEnumResponse::decode(&NDR20_RESPONSE, 2).unwrap(), response);
    let shares = response.shares;
    assert!(shares[0].is_disk() && shares[0].is_special() && !shares[0].is_ipc() && !shares[0].is_temporary());
    assert!(shares[1].is_ipc() && shares[1].is_special() && !shares[1].is_disk() && !shares[1].is_printer());
    assert!(Share::new("tmp", 0x4000_0001, "").is_printer() && Share::new("tmp", 0x4000_0001, "").is_temporary());
    assert!(matches!(ShareEnumResponse::decode(&NDR20_RESPONSE, 1), Err(Error::LimitExceeded(_))));
}

#[test]
fn response_round_trips() {
    let sets = [
        vec![],
        vec![Share::new("public", 0, "")],
        vec![Share::new("𝄞 музыка 音楽", 0, "😀 remark"), Share::new("e", 3, ""), Share::new("x", 0xFFFF_FFFF, "y")],
        (0..300).map(|i| Share::new(format!("share{i}"), i, "r".repeat(i as usize % 17))).collect(),
    ];
    for shares in sets {
        for (resume_handle, status) in [(None, 0), (Some(7), 0), (Some(1), ERROR_MORE_DATA)] {
            let total_entries = u32::try_from(shares.len()).unwrap() + 3;
            let response = ShareEnumResponse { shares: shares.clone(), total_entries, resume_handle, status };
            let stub = response.encode().unwrap();
            assert_eq!(ShareEnumResponse::decode(&stub, shares.len()).unwrap(), response);
        }
    }
}

/// Response stub with a null remark pointer for the second entry and a null resume handle.
fn null_remark_stub() -> Vec<u8> {
    let mut w = NdrWriter::new();
    w.u32(1).u32(1).unique_ptr(true).u32(2).unique_ptr(true).u32(2);
    w.unique_ptr(true).u32(0).unique_ptr(true);
    w.unique_ptr(true).u32(0).unique_ptr(false);
    w.string("a").unwrap().string("remark").unwrap().string("b").unwrap();
    w.u32(2).unique_ptr(false).u32(0);
    w.into_vec()
}

#[test]
fn invalid_share_names_are_malformed() {
    // A share name is a single path component: empty names, separators and NUL are refused. The NDR writer will
    // not encode NUL, so it is patched into the stub.
    for name in ["", "a\\b", "\\", "a/b", "/", "..\\..\\x"] {
        for shares in [vec![Share::new(name, 0, "")], vec![Share::new("ok", 0, "r"), Share::new(name, 0, "")]] {
            let stub = ShareEnumResponse { shares, total_entries: 2, resume_handle: None, status: 0 }.encode().unwrap();
            assert!(matches!(ShareEnumResponse::decode(&stub, 10), Err(Error::Malformed(_))), "{name:?}");
        }
    }
    let stub =
        ShareEnumResponse { shares: vec![Share::new("ab", 0, "")], total_entries: 1, resume_handle: None, status: 0 }.encode().unwrap();
    let at = stub.windows(4).position(|w| w == [b'a', 0, b'b', 0]).unwrap();
    let mut nul = stub.clone();
    nul[at + 2] = 0;
    assert!(matches!(ShareEnumResponse::decode(&nul, 10), Err(Error::Malformed(_))));
    assert_eq!(ShareEnumResponse::decode(&stub, 10).unwrap().shares[0].name, "ab");
}

#[test]
fn null_remark_pointer_decodes_as_empty() {
    let response = ShareEnumResponse::decode(&null_remark_stub(), 10).unwrap();
    assert_eq!(response.shares, [Share::new("a", 0, "remark"), Share::new("b", 0, "")]);
    assert_eq!(response.resume_handle, None);
}

#[test]
fn error_statuses() {
    // Only the WERROR is meaningful in a failed response.
    for code in [5, 87, 124, 2123, 0xDEAD] {
        let stub = ShareEnumResponse { shares: vec![], total_entries: 0, resume_handle: None, status: code }.encode().unwrap();
        assert_eq!(ShareEnumResponse::decode(&stub, 0).unwrap().status, code);
        let mut garbage = vec![0xEE; 13];
        garbage.extend(code.to_le_bytes());
        assert_eq!(ShareEnumResponse::decode(&garbage, 0).unwrap().status, code);
    }
    assert!(werror_error(5).to_string().contains("ACCESS_DENIED"));
    assert!(werror_error(1).to_string().contains("unrecognised"));
    assert!(ShareEnumResponse::decode(&[0, 0, 0], 0).is_err());
}

/// Patch a little-endian u32 in a copy of `stub`.
fn patched(stub: &[u8], at: usize, v: u32) -> Vec<u8> {
    let mut b = stub.to_vec();
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    b
}

#[test]
fn malformed_responses() {
    let ok = |b: &[u8]| ShareEnumResponse::decode(b, 100);
    let bad = |b: Vec<u8>| assert!(ok(&b).is_err(), "{b:02x?}");
    bad(patched(&NDR20_RESPONSE, 0, 2)); // level 2
    bad(patched(&NDR20_RESPONSE, 4, 2)); // discriminant differs from level
    bad(patched(&NDR20_RESPONSE, 8, 0)); // null container
    bad(patched(&NDR20_RESPONSE, 12, 3)); // EntriesRead differs from the conformance
    bad(patched(&NDR20_RESPONSE, 16, 0)); // entries without a buffer
    bad(patched(&NDR20_RESPONSE, 20, 3)); // conformance differs
    bad(patched(&NDR20_RESPONSE, 20, u32::MAX)); // conformance beyond the limit and the bytes
    bad(patched(&patched(&NDR20_RESPONSE, 12, u32::MAX), 20, u32::MAX));
    bad(patched(&NDR20_RESPONSE, 24, 0)); // null share name
    bad(patched(&NDR20_RESPONSE, 52, 1)); // string offset != 0
    bad(patched(&NDR20_RESPONSE, 56, 8)); // actual_count > max_count
    bad(patched(&patched(&NDR20_RESPONSE, 48, u32::MAX), 56, u32::MAX)); // string count beyond remaining
    bad(patched(&NDR20_RESPONSE, 56, 6)); // shorter string: everything after is misaligned
    bad(patched(&NDR20_RESPONSE, 180, 0)); // null resume handle: one u32 left over
    bad([NDR20_RESPONSE.as_slice(), &[0, 0, 0, 0]].concat()); // trailing bytes (status read as 0)
    // A dangling remark referent: the deferred string is missing.
    bad(patched(&null_remark_stub(), 44, 0x0002_0020));
    // Count limit: three entries when two are allowed.
    let three =
        ShareEnumResponse { shares: [two_shares(), two_shares()].concat()[..3].to_vec(), total_entries: 3, resume_handle: None, status: 0 };
    assert!(matches!(ShareEnumResponse::decode(&three.encode().unwrap(), 2), Err(Error::LimitExceeded(_))));
    // Odd byte length: a terminator split in half at the end of the stub.
    let mut odd = NdrWriter::new();
    odd.u32(1).u32(1).unique_ptr(true).u32(1).unique_ptr(true).u32(1).unique_ptr(true).u32(0).unique_ptr(false).u32(2).u32(0).u32(2);
    let mut odd = odd.into_vec();
    odd.extend([0x41, 0x00, 0x00]);
    odd.extend([0, 0, 0, 0]);
    bad(odd);
}

#[test]
fn truncated_responses_never_succeed() {
    for stub in [NDR20_RESPONSE.to_vec(), null_remark_stub()] {
        for cut in 0..stub.len() {
            // A truncated stub either fails to parse or ends in bytes that read as a failing WERROR.
            match ShareEnumResponse::decode(&stub[..cut], 100) {
                Err(_) => {}
                Ok(r) => assert!(r.status != 0 && r.status != ERROR_MORE_DATA && r.shares.is_empty(), "cut {cut}"),
            }
        }
    }
    for cut in 0..NDR20_REQUEST.len() {
        assert!(ShareEnumRequest::decode(&NDR20_REQUEST[..cut]).is_err(), "cut {cut}");
    }
}

#[test]
fn malformed_requests() {
    let bad = |b: Vec<u8>| assert!(ShareEnumRequest::decode(&b).is_err());
    bad(patched(&NDR20_REQUEST, 8, 1)); // offset
    bad(patched(&NDR20_REQUEST, 12, 7)); // actual > max
    bad(patched(&NDR20_REQUEST, 28, 2)); // level 2
    bad(patched(&NDR20_REQUEST, 36, 0)); // null container
    bad(patched(&NDR20_REQUEST, 44, 0x0002_000C)); // non-empty input buffer
    bad([NDR20_REQUEST.as_slice(), &[0]].concat());
}

// ---------------------------------------------------------------------------------------------------------------
// Client <-> server.
// ---------------------------------------------------------------------------------------------------------------

/// Drive a client against a server, delivering every reply in `chunk`-byte reads.
fn run(client: &mut SrvsvcClient, server: &mut SrvsvcServer, chunk: usize) -> crate::Result<Vec<Share>> {
    let mut outgoing = vec![client.bind()?];
    for _ in 0..10_000 {
        let mut reply = Vec::new();
        for pdu in outgoing.drain(..) {
            reply.extend(server.handle(&pdu)?);
        }
        let parts: Vec<&[u8]> = reply.chunks(chunk).collect();
        for (i, part) in parts.iter().enumerate() {
            match client.receive(part)? {
                Action::Receive => assert!(i + 1 < parts.len(), "client wants more than the server sent"),
                action => {
                    assert_eq!(i + 1, parts.len(), "client finished early");
                    match action {
                        Action::Send(pdus) => outgoing = pdus,
                        Action::Done(shares) => return Ok(shares),
                        Action::Receive => unreachable!(),
                    }
                }
            }
        }
    }
    panic!("no progress");
}

fn many_shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| {
            Share::new(format!("share-{i}-𝄞"), [0, 3, 0x8000_0000][i % 3], if i % 4 == 0 { String::new() } else { format!("remark {i}") })
        })
        .collect()
}

#[test]
fn end_to_end() {
    for n in [0, 1, 2, 57, 300] {
        let shares = many_shares(n);
        for (page, xmit, chunk) in
            [(usize::MAX, DEFAULT_FRAG, usize::MAX), (usize::MAX, 64, 1), (7, 4280, 3), (1, 1432, 1000), (50, 40, 17)]
        {
            let mut server = SrvsvcServer::new(shares.clone()).with_page_size(page).with_max_xmit_frag(xmit);
            let mut client = SrvsvcClient::new("server", 1000, 1 << 20).unwrap();
            assert_eq!(run(&mut client, &mut server, chunk).unwrap(), shares, "n {n} page {page} xmit {xmit} chunk {chunk}");
            assert!(matches!(client.receive(&[]), Err(Error::Malformed(_))), "no data accepted once done");
        }
    }
}

#[test]
fn end_to_end_fragmented_request() {
    // A long server name makes the request exceed the 4280-byte fragment size.
    let name = "s".repeat(5000);
    let mut client = SrvsvcClient::new(&name, 10, 1 << 16).unwrap();
    let bind = client.bind().unwrap();
    let mut server = SrvsvcServer::new(two_shares());
    let Action::Send(pdus) = client.receive(&server.handle(&bind).unwrap()).unwrap() else { panic!() };
    assert_eq!(pdus.len(), 3);
    assert!(pdus.iter().all(|p| p.len() <= usize::from(DEFAULT_FRAG)));
    assert!(server.handle(&pdus[0]).unwrap().is_empty() && server.handle(&pdus[1]).unwrap().is_empty());
    assert_eq!(client.receive(&server.handle(&pdus[2]).unwrap()).unwrap(), Action::Done(two_shares()));
}

#[test]
fn share_limits() {
    for page in [usize::MAX, 10] {
        let mut server = SrvsvcServer::new(many_shares(100)).with_page_size(page);
        let mut client = SrvsvcClient::new("srv", 99, 1 << 20).unwrap();
        assert!(matches!(run(&mut client, &mut server, usize::MAX), Err(Error::LimitExceeded(_))), "page {page}");
        assert!(matches!(client.receive(&[]), Err(Error::Poisoned)));
        let mut server = SrvsvcServer::new(many_shares(100)).with_page_size(page);
        assert_eq!(run(&mut SrvsvcClient::new("srv", 100, 1 << 20).unwrap(), &mut server, usize::MAX).unwrap().len(), 100);
    }
    let mut server = SrvsvcServer::new(many_shares(100));
    assert!(matches!(run(&mut SrvsvcClient::new("srv", 1000, 1000).unwrap(), &mut server, usize::MAX), Err(Error::LimitExceeded(_))));
}

/// Client after BIND / BIND_ACK, with the request it sent.
fn bound_client() -> (SrvsvcClient, Vec<u8>) {
    let mut client = SrvsvcClient::new("srv", 100, 1 << 20).unwrap();
    let bind = client.bind().unwrap();
    let Action::Send(mut pdus) = client.receive(&SrvsvcServer::new(vec![]).handle(&bind).unwrap()).unwrap() else { panic!() };
    (client, pdus.remove(0))
}

fn response_pdu(call_id: u32, response: &ShareEnumResponse) -> Vec<u8> {
    fragments(call_id, 0, None, &response.encode().unwrap(), DEFAULT_FRAG).unwrap().concat()
}

#[test]
fn client_rejects_bad_bind_replies() {
    let ack = |results: Vec<ContextResult>, max_recv_frag| {
        let ack =
            BindAck { max_xmit_frag: 4280, max_recv_frag, assoc_group_id: 1, secondary_address: b"\\PIPE\\srvsvc\0".to_vec(), results };
        Pdu { flags: PFC_SINGLE, call_id: 1, body: Body::BindAck(ack) }.encode().unwrap()
    };
    let accepted = ContextResult { result: 0, reason: 0, transfer_syntax: NDR_SYNTAX };
    let cases = [
        (ack(vec![ContextResult { result: 2, reason: 2, transfer_syntax: NO_SYNTAX }], 4280), "provider rejection"),
        (ack(vec![ContextResult { result: 1, reason: 0, transfer_syntax: NDR_SYNTAX }], 4280), "user rejection"),
        (ack(vec![ContextResult { result: 0, reason: 0, transfer_syntax: NDR64_SYNTAX }], 4280), "accepted with NDR64"),
        (ack(vec![], 4280), "no results"),
        (ack(vec![accepted, accepted], 4280), "two results"),
        (ack(vec![accepted], 1431), "fragment size below MustRecvFragSize"),
        ([ack(vec![accepted], 4280), vec![0]].concat(), "trailing data"),
        (Pdu { flags: PFC_SINGLE, call_id: 1, body: Body::BindNak(BindNak { reason: 4 }) }.encode().unwrap(), "BIND_NAK"),
        (
            Pdu {
                flags: PFC_SINGLE,
                call_id: 1,
                body: Body::Fault(Fault { alloc_hint: 0, context_id: 0, cancel_count: 0, status: NCA_S_PROTO_ERROR }),
            }
            .encode()
            .unwrap(),
            "FAULT",
        ),
        (Pdu { flags: PFC_FIRST_FRAG, call_id: 1, body: Body::BindNak(BindNak { reason: 4 }) }.encode().unwrap(), "fragmented"),
    ];
    for (bytes, what) in cases {
        let mut client = SrvsvcClient::new("srv", 100, 1 << 20).unwrap();
        client.bind().unwrap();
        let err = client.receive(&bytes).unwrap_err();
        if what == "BIND_NAK" {
            assert!(err.to_string().contains("protocol version"), "{err}");
        }
        assert!(matches!(client.receive(&bytes), Err(Error::Poisoned)), "{what}");
    }
    // Accepted ack, delivered byte by byte.
    let mut client = SrvsvcClient::new("srv", 100, 1 << 20).unwrap();
    client.bind().unwrap();
    let bytes = ack(vec![accepted], 1432);
    for b in &bytes[..bytes.len() - 1] {
        assert_eq!(client.receive(std::slice::from_ref(b)).unwrap(), Action::Receive);
    }
    assert!(matches!(client.receive(&bytes[bytes.len() - 1..]).unwrap(), Action::Send(_)));
    // Misuse.
    assert!(client.bind().is_err());
    assert!(SrvsvcClient::new("", 1, 1).is_err() && SrvsvcClient::new("\\\\", 1, 1).is_err() && SrvsvcClient::new("a\0", 1, 1).is_err());
    assert!(SrvsvcClient::new("srv", 1, 1).unwrap().receive(&[]).is_err(), "receive before bind");
}

#[test]
fn client_rejects_bad_responses() {
    let ok = ShareEnumResponse { shares: two_shares(), total_entries: 2, resume_handle: Some(2), status: 0 };
    let more = |shares: Vec<Share>, resume_handle| ShareEnumResponse { shares, total_entries: 9, resume_handle, status: ERROR_MORE_DATA };
    let fault =
        |status| Pdu { flags: PFC_SINGLE, call_id: 2, body: Body::Fault(Fault { alloc_hint: 0, context_id: 0, cancel_count: 0, status }) };
    let cases: Vec<(Vec<u8>, &str)> = vec![
        // (reply bytes, case); the ACCESS_DENIED and op_rng_error cases must name the code in the error.
        (response_pdu(3, &ok), "wrong call id"),
        (response_pdu(2, &ShareEnumResponse { status: 5, ..ok.clone() }), "ACCESS_DENIED"),
        (response_pdu(2, &more(vec![], Some(1))), "MORE_DATA without entries"),
        (response_pdu(2, &more(two_shares(), None)), "MORE_DATA without handle"),
        (fault(NCA_S_OP_RNG_ERROR).encode().unwrap(), "op_rng_error"),
        (fault(5).encode().unwrap(), "ACCESS_DENIED"),
        ([response_pdu(2, &ok), response_pdu(2, &ok)].concat(), "two responses"),
        (fragments(2, 1, None, &ok.encode().unwrap(), DEFAULT_FRAG).unwrap().concat(), "wrong context"),
        (Pdu::decode(&response_pdu(2, &ok)).map(|mut p| (p.flags = PFC_LAST_FRAG, p).1).unwrap().encode().unwrap(), "missing first flag"),
    ];
    for (bytes, what) in cases {
        let (mut client, _) = bound_client();
        let err = client.receive(&bytes).unwrap_err();
        if what.contains("ACCESS_DENIED") || what.contains("op_rng") {
            assert!(err.to_string().contains(what), "{what}: {err}");
        }
        assert!(matches!(client.receive(&response_pdu(2, &ok)), Err(Error::Poisoned)), "{what}");
    }
    // Sanity: the unmodified response completes.
    let (mut client, _) = bound_client();
    assert_eq!(client.receive(&response_pdu(2, &ok)).unwrap(), Action::Done(two_shares()));
    // MORE_DATA resumes with the returned handle on the next call id.
    let (mut client, _) = bound_client();
    let Action::Send(next) = client.receive(&response_pdu(2, &more(two_shares(), Some(0x55)))).unwrap() else { panic!() };
    let pdu = Pdu::decode(&next[0]).unwrap();
    let Body::Request(q) = pdu.body else { panic!() };
    assert_eq!((pdu.call_id, ShareEnumRequest::decode(&q.stub).unwrap().resume_handle), (3, Some(0x55)));
}

#[test]
fn server_faults() {
    let mut server = SrvsvcServer::new(two_shares());
    let request = |ctx, opnum, stub: &[u8]| fragments(9, ctx, Some(opnum), stub, DEFAULT_FRAG).unwrap().concat();
    let status = |bytes: Vec<u8>| match Pdu::decode(&bytes).unwrap().body {
        Body::Fault(f) => f.status,
        other => panic!("{other:?}"),
    };
    assert_eq!(status(server.handle(&request(0, 15, &NDR20_REQUEST)).unwrap()), NCA_S_UNK_IF, "request before bind");
    let mut client = SrvsvcClient::new("srv", 1, 1).unwrap();
    server.handle(&client.bind().unwrap()).unwrap();
    assert_eq!(status(server.handle(&request(0, 16, &NDR20_REQUEST)).unwrap()), NCA_S_OP_RNG_ERROR);
    assert_eq!(status(server.handle(&request(0, 15, &NDR20_REQUEST[..20])).unwrap()), NCA_S_FAULT_NDR);
    assert_eq!(status(server.handle(&request(1, 15, &NDR20_REQUEST)).unwrap()), NCA_S_UNK_IF);
    let reply = Pdu::decode(&server.handle(&request(0, 15, &NDR20_REQUEST)).unwrap()).unwrap();
    let Body::Response(p) = reply.body else { panic!() };
    assert_eq!(
        ShareEnumResponse::decode(&p.stub, 10).unwrap(),
        ShareEnumResponse { shares: two_shares(), total_entries: 2, resume_handle: Some(2), status: 0 }
    );
    // Fragments of different calls interleaved, and non-PDU input.
    let frags = fragments(9, 0, Some(15), &[0; 5000], DEFAULT_FRAG).unwrap();
    assert!(server.handle(&frags[0]).unwrap().is_empty());
    assert!(server.handle(&frags[0]).is_err());
    assert!(SrvsvcServer::new(vec![]).handle(&hex(SAMBA_RESPONSE)).is_err());
    assert!(SrvsvcServer::new(vec![]).handle(&[0xFF; 16]).is_err());
}

// ---------------------------------------------------------------------------------------------------------------
// Deterministic mutation loop: no input may panic.
// ---------------------------------------------------------------------------------------------------------------

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut b = input.to_vec();
        for _ in 0..=self.below(4) {
            match self.below(6) {
                0 if !b.is_empty() => {
                    let i = self.below(b.len());
                    b[i] ^= 1 << self.below(8);
                }
                1 if !b.is_empty() => {
                    let i = self.below(b.len());
                    b[i] = [0, 1, 0x7F, 0x80, 0xFF][self.below(5)];
                }
                2 if b.len() >= 4 => {
                    let i = self.below(b.len() - 3);
                    let v = [0, 1, 2, 0xFFFF, 0x7FFF_FFFF, u32::MAX, 0x0002_0000][self.below(7)];
                    b[i..i + 4].copy_from_slice(&u32::to_le_bytes(v));
                }
                3 => b.truncate(self.below(b.len() + 1)),
                4 if !b.is_empty() => {
                    let i = self.below(b.len());
                    b.remove(i);
                }
                _ => {
                    let i = self.below(b.len() + 1);
                    b.insert(i, self.next() as u8);
                }
            }
        }
        b
    }
}

#[test]
fn mutated_inputs_never_panic() {
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    let big =
        ShareEnumResponse { shares: many_shares(40), total_entries: 40, resume_handle: Some(3), status: ERROR_MORE_DATA }.encode().unwrap();
    let stubs = [NDR20_RESPONSE.to_vec(), null_remark_stub(), big.clone()];
    let fragmented = fragments(2, 0, None, &big, 128).unwrap().concat();
    let mut pdus: Vec<Vec<u8>> = [SAMBA_BIND, SAMBA_BIND_ACK, SAMBA_REQUEST, SAMBA_RESPONSE, SIMSMB_BIND, SIMSMB_BIND_ACK, SIMSMB_REQUEST]
        .into_iter()
        .map(hex)
        .collect();
    let windows = [windows_vector!("w10_rpc_bind"), windows_vector!("w10_rpc_bind_ack"), windows_vector!("w10_rpc_request")];
    pdus.extend(windows.into_iter().flatten());
    pdus.extend(windows_vector!("w10_rpc_response"));
    let simsmb_ack = hex(SIMSMB_BIND_ACK);
    for i in 0..20_000 {
        let stub = rng.mutate(&stubs[i % stubs.len()]);
        let _ = ShareEnumResponse::decode(&stub, 50);
        let _ = ShareEnumRequest::decode(&rng.mutate(&NDR20_REQUEST));
        let pdu = rng.mutate(&pdus[i % pdus.len()]);
        let _ = Pdu::decode(&pdu);
        let _ = SrvsvcServer::new(two_shares()).handle(&pdu);
        // Through the client: mutated fragmented responses delivered in random chunks.
        let (mut client, _) = bound_client();
        let wire = rng.mutate(&fragmented);
        let chunk = 1 + rng.below(300);
        for part in wire.chunks(chunk) {
            if client.receive(part).is_err() {
                break;
            }
        }
        let mut client = SrvsvcClient::new("srv", 10, 4096).unwrap();
        client.bind().unwrap();
        let _ = client.receive(&rng.mutate(&simsmb_ack));
    }
}
