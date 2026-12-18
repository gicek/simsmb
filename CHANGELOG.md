# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added

- SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1 client over a caller-provided `Transport`, with an async `Client` and a
  runtime-free step `Driver`.
- NTLMv2 authentication in SPNEGO with MIC, key exchange and mechListMIC.
- Signing with HMAC-SHA256, AES-128-CMAC and AES-128-GMAC; encryption with AES-128/256-CCM/GCM; 3.1.1
  pre-authentication integrity and 3.0/3.0.2 negotiate validation.
- File operations, directory listing and share enumeration over DCE/RPC `srvsvc`.
- `CreateOptions::open_reparse_point` opens a symbolic link, junction or other reparse point itself.
- `testing::MemoryServer`, an in-memory SMB server with fault injection and symbolic links (`put_link`, `with_link`)
  that stop with `STATUS_STOPPED_ON_SYMLINK` unless opened as reparse points.
- `Client::is_usable` reports whether an earlier failure poisoned the connection.

[Unreleased]: https://github.com/gicek/simsmb/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/gicek/simsmb/releases/tag/v0.1.0
