# Design

simsmb is a pure-Rust SMB 2/3 client. It speaks the protocol over a caller-provided message transport and owns no
sockets, threads, timers or runtime. This document describes the architecture and the security rules the code
enforces. Section references such as [MS-SMB2] 3.2.5.1.3 point to the Microsoft Open Specifications.

## Scope

Supported:

- Dialects 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1. The default offer is 2.1, 3.0, 3.0.2 and 3.1.1.
- NTLMv2 authentication inside SPNEGO, with MIC, key exchange and mechListMIC.
- Signing on every authenticated session: HMAC-SHA256 (2.x), AES-128-CMAC (3.x) and AES-128-GMAC (3.1.1).
- Encryption with AES-128-CCM (3.0, 3.0.2, 3.1.1) and AES-128-GCM, AES-256-CCM, AES-256-GCM (3.1.1).
- 3.1.1 pre-authentication integrity (SHA-512) with signing and encryption negotiate contexts; 3.0/3.0.2 downgrade
  detection with FSCTL_VALIDATE_NEGOTIATE_INFO.
- Tree connect and disconnect, create, close, flush, read, write, query directory, query and set file information
  (basic, end of file, disposition, rename), echo, logoff.
- Share enumeration through DCE/RPC over the `srvsvc` named pipe on IPC$ (NetrShareEnum, level 1).

Not supported: SMB1, Kerberos, NTLMv1 and LM, anonymous and guest sessions, QUIC, RDMA, compression, multichannel,
durable and persistent handles, oplocks and leases (the client always requests `SMB2_OPLOCK_LEVEL_NONE`), DFS
referrals, change notification, byte-range locks, server-side copy, and request pipelining (one request is in flight
at a time).

## Principles

- **Sans-IO.** No sockets, files, environment variables, threads or async runtime. Randomness and the clock come
  from an `Environment` supplied by the caller (`SystemEnvironment` behind the default `getrandom` feature).
  Timeouts are the transport's responsibility.
- **No `unsafe`, no FFI.** Cryptography comes from RustCrypto (the `digest 0.11` / `cipher 0.5` generation).
- **Fail closed.** A signature mismatch, missing signature or encryption, dialect or algorithm downgrade,
  unexpected message id, malformed field or exceeded limit is an error. After any error that can leave the
  connection out of sync the client is *poisoned*: every later call returns `Error::Poisoned` and
  `Client::is_usable` returns `false`. Error statuses returned by the server do not poison.
- **Bounded.** Every length and offset read from the wire is checked against the containing buffer before use.
  Allocations driven by the peer are capped by `Limits`. Parsers do not recurse on peer data.
- **Secrets.** Passwords, NT hashes, session keys and derived keys live in `Zeroizing` containers and never appear
  in `Debug` output or error messages. The `zeroize` features of `hmac`, `sha2`, `md-5` and `md4` wipe hash and
  HMAC states on drop, and key-producing hashes write straight into `Zeroizing` buffers. Copies the compiler makes
  when values move, and transient blocks inside RustCrypto (such as HMAC's padded key during setup), are not wiped.
- **Cancel safety.** A flag is set before a request is sent and cleared only after its response has been fully
  validated. If a client future is dropped in between, the client is poisoned.
- **Small public API.** Wire codecs are internal. The public surface is the client and its configuration, result
  types, `NtStatus`, framing helpers, the step driver and, behind the `testing` feature, the in-memory server.

## Layout

```
src/lib.rs         crate documentation and re-exports
src/error.rs       Error, Command, NtStatus
src/dialect.rs     Dialect
src/codec.rs       bounded little-endian Reader / Writer, UTF-16LE helpers
src/env.rs         Environment, SystemEnvironment, FixedEnvironment (tests)
src/framing.rs     Direct TCP framing (four-byte length header)
src/crypto/        key derivation, pre-authentication hash, signing, transform header, encryption, nonces
src/auth/          credentials, NTLM (client and server roles), SPNEGO (DER subset)
src/smb2/          SMB2 header, every message used (both directions), file information classes
src/rpc/           DCE/RPC connection-oriented PDUs, NDR20 subset, srvsvc NetrShareEnum
src/client/        sans-IO engine, handshake, async Client, Transport, step Driver
src/testing/       in-memory SMB server with fault injection (feature `testing`)
src/fuzzing.rs     cargo-fuzz entry points (feature `fuzzing`, not a stable API)
tests/             integration tests; live Samba and smbclient tests are #[ignore]
fuzz/              cargo-fuzz targets (separate workspace)
scripts/           live-test runner (throw-away Samba servers) and vector recording
```

Every codec encodes and decodes both requests and responses. The client uses request encoders and response decoders,
the in-memory server the opposite pair, and the tests round-trip both.

## Cryptography

- **Key derivation** ([MS-SMB2] 3.1.4.2): SP800-108 counter mode with HMAC-SHA256. 3.0/3.0.2 use the labels
  `SMB2AESCMAC`/`SmbSign`, `SMB2AESCCM`/`ServerIn ` (client to server), `SMB2AESCCM`/`ServerOut` and
  `SMB2APP`/`SmbRpc`; 3.1.1 uses `SMBSigningKey`, `SMBC2SCipherKey`, `SMBS2CCipherKey` and `SMBAppKey` with the
  pre-authentication hash as context. Signing keys are 128-bit; AES-256 ciphers derive 256-bit cipher keys from the
  full session key. 2.x signs with the session key directly.
- **Signing** ([MS-SMB2] 3.1.4.1): HMAC-SHA256 truncated to 16 bytes, AES-128-CMAC, or AES-128-GMAC whose nonce is
  the MessageId followed by a 32-bit word with bit 0 set for server-to-client messages and bit 1 for CANCEL.
  Verification is constant-time.
- **Encryption** ([MS-SMB2] 3.1.4.3, 2.2.41): the transform header's bytes 20..52 are the AAD. Nonces are a random
  prefix from the `Environment` followed by a counter (11 bytes for CCM, 12 for GCM); exhausting the counter
  poisons the session, so a nonce never repeats under one key. Decryption checks the protocol id, flags,
  OriginalMessageSize and SessionId, and rejects nested transform and compressed messages.

## Authentication

NTLMv2 only ([MS-NLMP]). The client refuses a CHALLENGE without extended session security, Unicode, target info,
signing or 128-bit keys, or without the NetBIOS domain and computer names. It copies the server's AV pairs (and
rejects duplicates), sets MsvAvFlags to 0x2 (MIC present), adds MsvAvTargetName `cifs/<server>` and a zero
MsvAvChannelBindings, and uses the server's timestamp when present (then the LM response is 24 zero bytes). The MIC
covers NEGOTIATE ‖ CHALLENGE ‖ AUTHENTICATE. With KEY_EXCH the exported session key is random and RC4-encrypted.
The user name is upper-cased per UTF-16 code unit with 1:1 mappings only, as Windows does; the domain is not.

SPNEGO offers only NTLMSSP. Because the NTLM MIC is always sent, the client always sends a mechListMIC and requires
and verifies the server's ([MS-SPNG] 3.1.5.1).

## Client engine

- **Negotiate** ([MS-SMB2] 3.2.5.2): the chosen dialect, cipher and signing algorithm must be ones the client
  offered; 3.1.1 requires exactly one SHA-512 pre-authentication context; compression, RDMA and transport contexts
  are refused.
- **Pre-authentication integrity** ([MS-SMB2] 3.2.5.3): the SHA-512 chain covers the exact bytes of NEGOTIATE and
  every SESSION_SETUP exchange except the final response, which must be signed with the derived key.
- **Validate negotiate** ([MS-SMB2] 3.2.5.5, 3.2.5.14.12): for 3.0 and 3.0.2 (and any downgrade from a 3.x offer)
  the client sends FSCTL_VALIDATE_NEGOTIATE_INFO with the first tree connect and compares every field of the signed
  reply. Any failure of that exchange poisons the client, so validation cannot be skipped.
- **Sessions**: guest and null sessions are refused. `EncryptionPolicy::Required` fails right after NEGOTIATE,
  before any credentials are sent, if the server cannot encrypt with a configured cipher.
- **Responses**: each response must match the outstanding MessageId, command, SessionId and TreeId (or AsyncId).
  After session setup every response must be signed correctly or encrypted; when encryption is in effect for the
  session or tree, requests are encrypted and unencrypted responses are rejected. Interim `STATUS_PENDING` responses
  are consumed up to `Limits::max_interim_responses`. Unsolicited oplock and lease breaks are authenticated if they
  claim the session, then discarded.
- **Credits** ([MS-SMB2] 3.2.4.1.5, 3.2.5.1.4): message ids advance by the CreditCharge; the client never exceeds
  the granted window and asks for enough credits for its next large request. Read and write sizes are capped by the
  negotiated maximums, by `Limits` and by the credits held.
- **Semantic checks**: READ returning more than requested, WRITE reporting more than sent, a TREE_CONNECT reusing a
  connected TreeId and a CREATE granting an oplock or lease are malformed. Directory entry names must have 1 to 255
  UTF-16 code units without `\`, `/` or NUL ([MS-FSCC] 2.1.5.2); `.` and `..` are dropped from listings. Share names
  follow the same character rule. File ranges beyond the signed 64-bit offset range are refused locally.

## Known limits

These are inherent to SMB with NTLM:

- SESSION_SETUP error responses cannot be signed, because no session key exists yet. An `Error::Status` from
  `connect` is therefore unauthenticated: an on-path attacker can forge `STATUS_LOGON_FAILURE` or
  `STATUS_ACCOUNT_LOCKED_OUT`. Do not treat it as proof of an account's state.
- The NTLM AUTHENTICATE message (user, domain, workstation and the NTLMv2 response, which allows offline password
  guessing) is sent before encryption can be established, even with `EncryptionPolicy::Required`.
- Interim `STATUS_PENDING` responses cannot be signed ([MS-SMB2] 3.2.5.1.3). An on-path attacker can use them to
  delay a request or poison the connection, which is no worse than cutting it. Their credit grants raise the window
  only up to the client's credit target.

## In-memory server

`testing::MemoryServer` is a strict SMB server built on the same codecs, written independently of the client from
[MS-SMB2] 3.3. It has user accounts (verified with the NTLM server role), disk shares backed by an in-memory file
tree, IPC$ with `srvsvc`, and configurable dialects, ciphers, signing algorithms, share and session encryption,
I/O sizes, credit policy and NTLM options. `MemoryServer::connect` returns a `MemoryTransport` that implements
`Transport`. Fault injection covers corrupted and stripped signatures, unencrypted responses, wrong message ids,
interim responses, unsolicited oplock breaks, truncation, negotiate tampering, injected statuses, zero credit
grants, oversized lengths and transport failures.

## Testing

1. Published vectors for every cryptographic primitive and NTLM computation ([MS-NLMP] 4.2.4, Microsoft's SMB 3.0
   and 3.1.1 key, signing and encryption examples, NIST and RFC vectors). Values no publication covers were computed
   independently outside Rust.
2. Codec round trips for every message and information class, real wire bytes recorded from Samba, and
   malformed-input tests: truncation at every byte, out-of-range offsets, NextEntryOffset loops, invalid UTF-16 and
   random mutation.
3. The client against `MemoryServer` for every dialect, cipher and signing algorithm, every operation and every
   fault-injection hook.
4. Live interop (`scripts/samba-test.sh`): the client against throw-away Samba servers, and `MemoryServer` against
   Samba's `smbclient`, for every dialect, cipher and signing algorithm the peer supports.
5. cargo-fuzz targets for every decoder reachable from server input, plus stateful client and server sessions.

## References

[MS-SMB2], [MS-NLMP], [MS-SPNG], [MS-RPCE], [MS-SRVS], [MS-DTYP], [MS-FSCC], [MS-FSA], RFC 4178, C706 (DCE 1.1 RPC).
Samba is used only as a test peer; no code from GPL or LGPL projects is used.
