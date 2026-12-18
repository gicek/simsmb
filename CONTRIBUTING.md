# Contributing

Read [docs/DESIGN.md](docs/DESIGN.md) first. It lists the goals, non-goals, module contracts and security rules.

## Principles

- Sans-IO: no sockets, files, environment variables, threads, timers or async runtime. Randomness and time come
  from the caller's `Environment`.
- No `unsafe` code and no FFI. Cryptography comes from RustCrypto only.
- Every byte from the server is untrusted: check lengths and offsets before use, cap allocations with `Limits`,
  and never recurse on peer-controlled data.
- Secrets are zeroized and never appear in `Debug` output or errors.
- Fail closed: a failed security check is an error, and an error that can desynchronise the connection poisons it.
- Test expectations come from published vectors or from the independent reference scripts in
  `scripts/reference/`, never from this crate's own output.
- Protocol behaviour follows the Microsoft Open Specifications. Cite the section (for example `[MS-SMB2] 3.2.5.1.3`)
  in comments where the code enforces a rule. Do not copy code from GPL or LGPL projects.

## Before you open a pull request

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo +1.88 test --all-features   # the minimum supported Rust version
RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo +nightly doc --no-deps --all-features
scripts/samba-test.sh             # live interop against a throw-away Samba server
```

Changes to code that parses peer input should also be fuzzed: see [fuzz/README.md](fuzz/README.md).

The recorded SMB2 messages and RPC PDUs in `src/smb2/tests/vectors.rs` and `src/rpc/tests.rs` come from
`scripts/record-vectors/record.sh` (smbclient and simsmb against a throw-away Samba, through a recording proxy; made-up
names only, checked with `scripts/record-vectors/check-privacy.sh`). The few Windows-only messages live in
`testdata/windows/`, which is not part of the published crate; the tests that use them skip when it is missing.
