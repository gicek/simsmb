# Windows-only test vectors

Messages that show Windows behaviour Samba does not produce, so they cannot be re-recorded with
`scripts/record-vectors/record.sh`. Each file is one SMB2 message (from the 64-byte header on, without the Direct TCP
length) or one DCE/RPC PDU, byte for byte. The unit tests in `src/smb2/tests/mod.rs` and `src/rpc/tests.rs` load them
at run time and skip with a note when this directory is missing.

**This directory is excluded from the published crate** (`include` in `Cargo.toml` does not list `testdata/`), and the
files carry no license of their own.

Source: Wireshark sample captures from wiki.wireshark.org:

- `w10_*`: `smb-on-windows-10.pcapng` (SampleCaptures page), SMB 3.1.1 between two Windows 10 machines
  (sha256 b9fc2686ca634fed3d52b423625b719bc3be709aab1745557a10d41b450c7fe7). The `w10_rpc_*` PDUs were copied from the
  SMB2 WRITE / IOCTL payloads at file offsets 0x1e6f2 (BIND), 0x1e9b6 (BIND_ACK), 0x1eaf6 (REQUEST) and 0x1edb2
  (RESPONSE).
- `dac_*`: `smb2_dac_sample.pcap.gz` (SMB2 page), SMB 3.0 between a Windows client and server.

Messages were extracted from the Direct TCP stream; compounded frames were split at NextCommand, keeping the padding
before the next message with the earlier one.

| File | Windows behaviour it shows |
| --- | --- |
| `w10_create_response_pipe.bin` | CREATE response for a named pipe with stale bytes in Reserved2. |
| `w10_query_info_request_standard.bin`, `w10_query_info_response_standard.bin` | QUERY_INFO encoded as Windows does it (InputBufferOffset 0x68, no Buffer byte; Samba writes offset 0 and one Buffer byte); DeletePending set on a named pipe. |
| `w10_ioctl_request_network_interfaces.bin`, `w10_ioctl_response_network_interfaces.bin` | FSCTL_QUERY_NETWORK_INTERFACE_INFO, which Windows clients send after every session setup and neither smbclient nor simsmb sends; Windows' IOCTL offsets and interface list. |
| `dac_create_request_contexts.bin`, `dac_create_request_durable.bin` | CREATE requests with non-zero padding between the name and the create contexts, asking for MxAc/QFid/RqLs and DH2Q (durable v2) + lease. |
| `dac_create_response_contexts.bin`, `dac_create_response_durable.bin` | The Windows server's MxAc/QFid/RqLs and MxAc/DH2Q/RqLs response contexts (neither recorded client asks for leases or durable handles). |
| `dac_query_directory_*_compound_*.bin`, `dac_query_info_*_compound_*.bin` | Compounded CREATE + QUERY_DIRECTORY / QUERY_INFO chains with 8-byte padding (smbclient 4.25 and simsmb never compound); a related QUERY_INFO with InputBufferOffset 0 and a padding byte. |
| `dac_set_info_request_rename.bin` | FileRenameInformation with stale bytes in its 7 Reserved bytes. |
| `w10_rpc_bind.bin`, `w10_rpc_bind_ack.bin` | srvsvc BIND offering NDR 2.0, NDR64 and bind time feature negotiation, and the BIND_ACK accepting NDR64 with a negotiate_ack (Samba clients offer NDR 2.0 only). |
| `w10_rpc_request.bin`, `w10_rpc_response.bin` | NetrShareEnum REQUEST / RESPONSE with NDR64 stubs. |
