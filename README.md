# simsmb

A pure-Rust, sans-IO SMB 2/3 client. It speaks SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1 with NTLMv2 authentication,
mandatory signing and optional encryption over a transport you provide. It opens no sockets and starts no threads,
timers or async runtime.

- **Security first.** Every authenticated message is signed (HMAC-SHA256, AES-CMAC or AES-GMAC) or encrypted
  (AES-128/256-CCM/GCM). SMB 3.1.1 pre-authentication integrity and 3.0/3.0.2 negotiate validation detect
  downgrades. Guest, anonymous and NTLMv1 sessions are refused. Any failed check fails closed and poisons the
  connection.
- **Bounded.** Every server-supplied length and offset is validated; allocations are capped by `Limits`.
- **Small and auditable.** No `unsafe`, no FFI. Cryptography comes from RustCrypto; the dependency tree has a
  single version of every crate.
- **Runtime-agnostic.** `Client` is async over any `Transport`; `Driver` runs the same workflows step by step for
  blocking or callback-based I/O.

## Example

```rust
use simsmb::{Client, ClientConfig, CreateOptions, Credentials, SystemEnvironment, Transport};

async fn example(transport: impl Transport) -> simsmb::Result<()> {
    let config = ClientConfig::new("fileserver", Credentials::new("alice", "secret").with_domain("EXAMPLE"));
    let mut client = Client::connect(config, transport, SystemEnvironment).await?;
    for share in client.list_shares().await? {
        println!("{} ({})", share.name, share.remark);
    }
    let tree = client.tree_connect("public").await?;
    let file = client.create(tree, "docs/readme.txt", &CreateOptions::new()).await?;
    let data = client.read_range(tree, file.file_id, 0, file.info.size as usize).await?;
    client.close(tree, file.file_id).await?;
    client.logoff().await?;
    Ok(())
}
```

A `Transport` sends and receives one unframed SMB message at a time. Over TCP port 445, add and strip the
four-byte Direct TCP header with `simsmb::framing`. See [`examples/tokio_list.rs`](examples/tokio_list.rs) (tokio)
and [`examples/blocking_list.rs`](examples/blocking_list.rs) (`std::net` with `Driver`).

## Scope

Supported: negotiate, NTLMv2 session setup inside SPNEGO, tree connect, create, close, flush, read, write, query
directory, query and set file information (basic, end of file, delete, rename), echo, logoff and share enumeration
(DCE/RPC `srvsvc` NetrShareEnum over IPC$).

Not supported: SMB1, Kerberos, NTLMv1, guest and anonymous sessions, QUIC, RDMA, compression, multichannel, durable
handles, oplocks and leases, DFS, change notification, byte-range locks. One request is in flight at a time.

## Features

| Feature | Default | Purpose |
| --- | --- | --- |
| `getrandom` | yes | `SystemEnvironment`: operating-system randomness and the system clock |
| `testing` | no | `simsmb::testing::MemoryServer`, a strict in-memory SMB server for tests |

## Testing

`cargo test --all-features` runs spec test vectors (MS-SMB2, MS-NLMP, NIST, RFC), codec round trips, malformed-input
and mutation tests, and the client against the in-memory server across every dialect, cipher, signing algorithm and
fault-injection hook. `scripts/samba-test.sh` runs the client against real Samba servers; `fuzz/` holds cargo-fuzz
targets for every decoder. See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DESIGN.md](docs/DESIGN.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
