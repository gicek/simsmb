# simsmb fuzz targets

Coverage-guided fuzzing with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer). This directory is a
separate cargo workspace; the targets are thin wrappers around `simsmb::fuzzing` (crate feature `fuzzing`, hidden,
not a stable API), which documents each entry point and its input format.

Requirements: a nightly toolchain and `cargo install cargo-fuzz`.

```sh
cd fuzz
cargo +nightly fuzz build                       # build every target
cargo +nightly fuzz run smb2_response corpus/smb2_response seeds/smb2_response -- \
    -max_total_time=300 -rss_limit_mb=2048 -timeout=5
./run.sh 600                                    # every target in parallel for 10 minutes
./run.sh 300 transform signature                # selected targets
```

`run.sh` writes logs to `artifacts/logs/<target>.log` and crash inputs to `artifacts/<target>/`. `corpus/` and
`artifacts/` are generated and ignored by git; `seeds/` is the committed starting corpus.

## Targets

| Target | What it reaches |
| --- | --- |
| `smb2_response` | SMB2 header, every response body, ERROR (with contexts), oplock/lease break, and the payloads inside: SPNEGO tokens, information classes, directory listings, VALIDATE_NEGOTIATE_INFO, RPC PDUs. Asserts decode → encode → decode is stable. |
| `smb2_request` | Every request body as the in-memory server decodes it, with SPNEGO, SET_INFO classes, IOCTL inputs. Same round-trip assertion. |
| `directory` | Directory listing decoders for every class (with round trip), information classes, create contexts, VALIDATE_NEGOTIATE_INFO. |
| `transform` | Transform header and decryption with every cipher; encrypt/decrypt round trip; any one-bit change must fail. |
| `signature` | Verification with HMAC-SHA256, AES-CMAC, AES-GMAC for both directions; sign → verify must succeed, a flipped bit must fail. |
| `ntlm_challenge` | CHALLENGE_MESSAGE and AV pairs as the client processes them, including building AUTHENTICATE. |
| `ntlm_authenticate` | NEGOTIATE / AUTHENTICATE_MESSAGE as the in-memory server verifies them against a fixed challenge. |
| `spnego` | SPNEGO DER, the client `Authenticator` (start/step/finish) and the server `ServerAuthenticator`. |
| `rpc_reassembler` | DCE/RPC header and PDU decoding (with round trip), `PduBuffer`, request/response fragment reassembly. |
| `srvsvc_response` | NetrShareEnum response NDR decoding (with round trip) and the whole `SrvsvcClient` state machine. |
| `srvsvc_server` | NetrShareEnum request decoding and `SrvsvcServer::handle`. |
| `framing` | Direct TCP `FrameDecoder` across arbitrary chunking, `frame_len`, frame round trip. |
| `client_session` | A full client workflow (connect, shares, tree, create/read/write/info/set-info/flush/close, directory listing, rename/delete, echo, disconnect, logoff) whose server messages all come from the input. Seeds are recorded sessions that replay byte for byte, so mutations start deep. |
| `client_proxy` | The same workflow against a real `MemoryServer` through a proxy that mutates responses as the input directs and then re-signs or re-encrypts them with the session keys, so the fuzzer reaches post-authentication response handling without forging signatures. |
| `server_session` | Raw request messages to `MemoryServer::handle` on a fresh connection. |
| `server_signed` | A real handshake, then requests from the input with MessageId/SessionId/TreeId patched and signed or encrypted with the session keys. |

The first input byte of the four stateful targets selects the dialect offer, cipher, signing algorithm and share
(`profile` in `src/fuzzing.rs`).

## Seeds

`seeds/` is generated from real exchanges with the in-memory server and the codecs' encoders:

```sh
cargo test --features fuzzing --lib fuzzing::tests::write_seeds -- --ignored
```

`cargo test --all-features` checks that every target has seeds, that every seed runs, that the recorded client
sessions replay to the end, and that the signed-server seeds are accepted request by request.

## Reproducing a crash

```sh
cargo +nightly fuzz run <target> artifacts/<target>/crash-...
```

Every fixed crash gets a regression unit test in the `src/` module that owns the code.
