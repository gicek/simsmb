//! Client ↔ `MemoryServer`: large transfers, multi-credit charges and credit-window accounting.

#[path = "common/memory.rs"]
mod memory;

use memory::*;
use simsmb::testing::{CreditPolicy, Fault, ShareConfig};
use simsmb::*;
use std::sync::{Arc, Mutex};

const MIB: usize = 1 << 20;

/// Fields of a plain (unencrypted) SMB2 header.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct Hdr {
    command: u16,
    charge: u16,
    credits: u16,
    flags: u32,
    message_id: u64,
    status: u32,
}

fn hdr(m: &[u8]) -> Hdr {
    assert_eq!(&m[..4], b"\xFESMB", "not a plain SMB2 message");
    let u16_at = |at: usize| u16::from_le_bytes([m[at], m[at + 1]]);
    let u32_at = |at: usize| u32::from_le_bytes(m[at..at + 4].try_into().unwrap());
    Hdr {
        charge: u16_at(6),
        status: u32_at(8),
        command: u16_at(12),
        credits: u16_at(14),
        flags: u32_at(16),
        message_id: u64::from_le_bytes(m[24..32].try_into().unwrap()),
    }
}

/// Replay the traffic and check the client's side of the credit rules ([MS-SMB2] 3.2.4.1.5, 3.2.5.1.4): every
/// request uses MessageIds inside the granted window, consecutive ids advance by the charge, the charge covers the
/// payload when multi-credit is in use, and no READ/WRITE exceeds `max_io`. Returns the credits left.
fn check_credits(wire: &Wire, multi_credit: bool, dialect: Dialect, max_read: u32, max_write: u32) -> u64 {
    assert_eq!(wire.sent.len(), wire.received.len(), "one response per request in these tests");
    let mut granted_end = 1u64; // window {0}
    let mut next_id = 0u64;
    for (request, response) in wire.sent.iter().zip(&wire.received) {
        let q = hdr(request);
        let r = hdr(response);
        assert_eq!(q.message_id, next_id, "message ids must be consecutive");
        let consumed = u64::from(q.charge.max(1));
        let payload = match q.command {
            8 => u32::from_le_bytes(request[68..72].try_into().unwrap()) as usize, // READ Length
            9 => u32::from_le_bytes(request[68..72].try_into().unwrap()) as usize, // WRITE Length
            _ => 0,
        };
        if q.command == 8 {
            assert!(payload <= max_read as usize, "READ of {payload} > {max_read}");
        }
        if q.command == 9 {
            assert!(payload <= max_write as usize, "WRITE of {payload} > {max_write}");
        }
        if q.command == 0 {
            // NEGOTIATE: Connection.SupportsMultiCredit is not known yet; CreditCharge 0 ([MS-SMB2] 3.2.4.1.5).
            assert_eq!(q.charge, 0);
        } else if multi_credit {
            assert!(q.charge >= 1, "multi-credit requests carry CreditCharge >= 1");
            assert!(u64::from(q.charge) * 65536 >= payload as u64, "charge {} for {payload} bytes", q.charge);
            if matches!(q.command, 8 | 9) {
                assert!(u64::from(q.charge) <= (payload as u64).saturating_sub(1) / 65536 + 1, "overcharged");
            }
        } else {
            assert!(payload <= 65536, "{payload} bytes without multi-credit");
            let expected = if dialect == Dialect::Smb202 { 0 } else { 1 };
            assert_eq!(q.charge, expected, "CreditCharge without multi-credit");
        }
        assert!(q.credits >= 1, "requests always ask for credits");
        assert!(q.message_id + consumed <= granted_end, "request {q:?} outside the window ending at {granted_end}");
        next_id += consumed;
        assert_eq!(r.message_id, q.message_id);
        granted_end += u64::from(r.credits);
    }
    granted_end - next_id
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 16) as u8).collect()
}

struct Case {
    size: usize,
    large_mtu: bool,
    server_max: u32,
    client_max: u32,
    dialect: Dialect,
}

fn transfer(case: &Case) {
    let what = format!(
        "{} bytes, large_mtu {}, server {}, client {}, {}",
        case.size, case.large_mtu, case.server_max, case.client_max, case.dialect
    );
    let server =
        server().with_large_mtu(case.large_mtu).with_max_read_size(case.server_max).with_max_write_size(case.server_max).into_shared();
    let limits = Limits::default()
        .with_max_read_bytes(case.client_max)
        .with_max_write_bytes(case.client_max)
        .with_max_message_bytes(case.client_max.max(1 << 20) as usize + 64 * 1024);
    let config = config().with_dialects([case.dialect]).with_limits(limits);
    let transport = TestTransport::new(&server);
    let log = Arc::clone(&transport.wire);
    let mut client = try_connect_with(transport, config).unwrap_or_else(|e| panic!("{what}: {e}"));
    let s = client.session();
    let multi = case.large_mtu && case.dialect != Dialect::Smb202;
    assert_eq!(s.large_mtu, multi, "{what}");
    let cap = if multi { case.server_max.min(case.client_max) } else { case.server_max.min(case.client_max).min(65536) };
    assert_eq!((s.max_read_size, s.max_write_size), (cap, cap), "{what}");
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    let options = CreateOptions::new().write(true).disposition(Disposition::Create).file();
    let f = block_on(client.create(tree, "big.bin", &options)).unwrap().file_id;
    let data = pattern(case.size, case.size as u8);
    // One WRITE / READ is clamped to the negotiated maximum.
    let n = block_on(client.write(tree, f, 0, &data)).unwrap() as usize;
    assert_eq!(n, case.size.min(cap as usize), "{what}");
    block_on(client.write_all(tree, f, n as u64, &data[n..])).unwrap_or_else(|e| panic!("{what}: write {e}"));
    let one = block_on(client.read(tree, f, 0, u32::MAX)).unwrap();
    assert_eq!(one.len(), case.size.min(cap as usize), "{what}");
    let back = block_on(client.read_range(tree, f, 0, case.size + 1)).unwrap_or_else(|e| panic!("{what}: read {e}"));
    assert!(back == data, "{what}: data mismatch");
    block_on(client.close(tree, f)).unwrap();
    assert!(lock(&server).file(SHARE, "big.bin").unwrap() == data, "{what}");
    let wire = log.lock().unwrap().clone();
    let requests = wire.sent.len();
    let io = case.size.div_ceil(cap as usize);
    assert!(requests >= 2 * io && requests <= 2 * io + 12, "{what}: {requests} requests for {io} chunks");
    check_credits(&wire, multi, case.dialect, cap, cap);
}

#[test]
fn large_transfers_with_and_without_large_mtu() {
    let cases = [
        Case { size: MIB, large_mtu: true, server_max: 1 << 20, client_max: 1 << 20, dialect: Dialect::Smb311 },
        Case { size: 3 * MIB + 123, large_mtu: true, server_max: 1 << 20, client_max: 1 << 20, dialect: Dialect::Smb302 },
        Case { size: 3 * MIB + 123, large_mtu: false, server_max: 1 << 20, client_max: 1 << 20, dialect: Dialect::Smb311 },
        Case { size: 2 * MIB, large_mtu: true, server_max: 65536, client_max: 1 << 20, dialect: Dialect::Smb210 },
        Case { size: 2 * MIB + 1, large_mtu: true, server_max: 100_000, client_max: 1 << 20, dialect: Dialect::Smb300 },
        Case { size: 2 * MIB, large_mtu: true, server_max: 1 << 20, client_max: 200_000, dialect: Dialect::Smb311 },
        Case { size: 16 * MIB, large_mtu: true, server_max: 8 << 20, client_max: 8 << 20, dialect: Dialect::Smb311 },
        Case { size: 16 * MIB - 1, large_mtu: true, server_max: 4 << 20, client_max: 8 << 20, dialect: Dialect::Smb210 },
        Case { size: MIB + 7, large_mtu: true, server_max: 1 << 20, client_max: 1 << 20, dialect: Dialect::Smb202 },
        Case { size: MIB, large_mtu: false, server_max: 4096, client_max: 1 << 20, dialect: Dialect::Smb311 },
    ];
    for case in &cases {
        transfer(case);
    }
}

#[test]
fn large_encrypted_transfer() {
    let server = server().with_share(ShareConfig::disk("enc").with_encryption(true)).into_shared();
    let limits = Limits::default().with_max_read_bytes(4 << 20).with_max_write_bytes(4 << 20).with_max_message_bytes(5 << 20);
    let mut client = connect(&server, config().with_limits(limits).with_ciphers([Cipher::Aes256Gcm]));
    let tree = block_on(client.tree_connect("enc")).unwrap();
    assert!(client.tree_info(tree).unwrap().encrypted);
    let f = block_on(client.create(tree, "e.bin", &CreateOptions::new().write(true).disposition(Disposition::Create))).unwrap().file_id;
    let data = pattern(3 * MIB + 5, 9);
    block_on(client.write_all(tree, f, 0, &data)).unwrap();
    assert!(block_on(client.read_range(tree, f, 0, data.len())).unwrap() == data);
    block_on(client.close(tree, f)).unwrap();
}

/// Credits the client holds after `wire`.
fn credits_left(log: &Arc<Mutex<Wire>>, multi: bool) -> u64 {
    check_credits(&log.lock().unwrap(), multi, Dialect::Smb311, u32::MAX, u32::MAX)
}

#[test]
fn fixed_small_credit_grants() {
    for (grant, max) in [(1u16, 1u16), (1, 4), (2, 2), (3, 8), (16, 16), (0, 1)] {
        let what = format!("grant {grant} max {max}");
        let server = server().with_credit_policy(CreditPolicy::Fixed { grant, max_outstanding: max }).into_shared();
        let transport = TestTransport::new(&server);
        let log = Arc::clone(&transport.wire);
        let connection = transport.memory().connection();
        let mut client = try_connect_with(transport, config()).unwrap_or_else(|e| panic!("{what}: {e}"));
        let tree = block_on(client.tree_connect(SHARE)).unwrap();
        let f = block_on(client.create(tree, "f", &CreateOptions::new().write(true).disposition(Disposition::Create))).unwrap().file_id;
        let data = pattern(2 * MIB + 3, 1);
        block_on(client.write_all(tree, f, 0, &data)).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(block_on(client.read_range(tree, f, 0, data.len())).unwrap() == data, "{what}");
        let root = block_on(client.create(tree, "", &CreateOptions::new())).unwrap().file_id;
        assert_eq!(block_on(client.query_directory(tree, root, "*")).unwrap().len(), 1, "{what}: `f` (`.` and `..` are dropped)");
        let shares = block_on(client.list_shares()).unwrap();
        assert_eq!(shares.len(), 2, "{what}");
        let left = credits_left(&log, true);
        assert!(left >= 1 && left <= u64::from(max.max(1)), "{what}: {left} credits left");
        // No request ever charged more than the server's window allows.
        let wire = log.lock().unwrap();
        let largest = wire.sent.iter().map(|m| hdr(m).charge).max().unwrap();
        assert!(largest <= max.max(1), "{what}: charge {largest}");
        assert!(lock(&server).is_connected(connection), "{what}");
    }
}

#[test]
fn zero_credit_grants_surface_an_error() {
    // Zero credits for the NEGOTIATE response: SESSION_SETUP cannot be sent.
    let first = server().into_shared();
    let transport = TestTransport::new(&first).with_fault_at(0, Fault::ZeroCredits);
    let log = Arc::clone(&transport.wire);
    expect_kind(try_connect_with(transport, config()), "LimitExceeded");
    assert_eq!(log.lock().unwrap().sent.len(), 1);
    assert_eq!(lock(&first).session_count(), 0);

    // After session setup: drain the credits with zero grants.
    let server = memory::server().into_shared();
    let transport = TestTransport::new(&server);
    let log = Arc::clone(&transport.wire);
    let mut client = try_connect_with(transport, config()).unwrap();
    let held = credits_left(&log, true);
    assert!(held > 2);
    for _ in 0..held {
        lock(&server).inject(Fault::ZeroCredits);
        block_on(client.echo()).unwrap();
    }
    assert_eq!(credits_left(&log, true), 0);
    let sent = log.lock().unwrap().sent.len();
    for _ in 0..3 {
        expect_kind(block_on(client.echo()), "LimitExceeded");
        expect_kind(block_on(client.tree_connect(SHARE)), "LimitExceeded");
    }
    // Nothing was sent and the server never saw a request outside the window.
    assert_eq!(log.lock().unwrap().sent.len(), sent);
    assert_eq!(lock(&server).connection_count(), 1);
    assert!(lock(&server).pending_faults().is_empty());
}

#[test]
fn reads_shrink_to_the_credits_held() {
    let server = server().with_file(SHARE, "f", &pattern(MIB, 3)).into_shared();
    let transport = TestTransport::new(&server);
    let log = Arc::clone(&transport.wire);
    let mut client = try_connect_with(transport, config()).unwrap();
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    let f = block_on(client.create(tree, "f", &CreateOptions::new())).unwrap().file_id;
    while credits_left(&log, true) > 2 {
        lock(&server).inject(Fault::ZeroCredits);
        block_on(client.echo()).unwrap();
    }
    let before = log.lock().unwrap().sent.len();
    let one = block_on(client.read(tree, f, 0, MIB as u32)).unwrap();
    assert_eq!(one.len(), 2 * 65536);
    assert_eq!(hdr(&log.lock().unwrap().sent[before]).charge, 2);
    // The server grants what was asked for again, so the next read is full size.
    let all = block_on(client.read_range(tree, f, 0, MIB)).unwrap();
    assert!(all == pattern(MIB, 3));
    let wire = log.lock().unwrap().clone();
    assert_eq!(hdr(&wire.sent[before + 1]).charge, 16);
    check_credits(&wire, true, Dialect::Smb311, MIB as u32, MIB as u32);
}

#[test]
fn credit_window_with_requested_policy_caps() {
    for max in [1u16, 2, 5, 17, 64] {
        let server = server().with_credit_policy(CreditPolicy::Requested { max_outstanding: max }).into_shared();
        let transport = TestTransport::new(&server);
        let log = Arc::clone(&transport.wire);
        let mut client = try_connect_with(transport, config()).unwrap();
        let tree = block_on(client.tree_connect(SHARE)).unwrap();
        let f = block_on(client.create(tree, "f", &CreateOptions::new().write(true).disposition(Disposition::Create))).unwrap().file_id;
        let data = pattern(MIB + 1, 2);
        block_on(client.write_all(tree, f, 0, &data)).unwrap();
        assert!(block_on(client.read_range(tree, f, 0, data.len())).unwrap() == data);
        let largest = log.lock().unwrap().sent.iter().map(|m| hdr(m).charge).max().unwrap();
        assert!(largest <= max.min(16), "max {max}: charge {largest}");
        check_credits(&log.lock().unwrap(), true, Dialect::Smb311, MIB as u32, MIB as u32);
        let _ = client.session();
    }
}
