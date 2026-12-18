# Reference computations

Some test expectations have no published vector: our exact NTLM AUTHENTICATE message and MIC, SPNEGO tokens and
mechListMIC values, HMAC-SHA256 and AES-GMAC signatures, and AES-256 keys and transforms. They were computed with
these independent Python implementations, written from the specifications without using any Rust code. Each script
first reproduces the published vectors it builds on, so a mistake in the script shows up before it produces a value.

| Script | Produces expectations for | Run |
| --- | --- | --- |
| `ntlm_ref.py` | `src/auth/tests.rs`, `src/auth/ntlm/tests.rs` | `uv run --with pycryptodome python -I scripts/reference/ntlm_ref.py` |
| `smb_crypto_ref.py` | `src/crypto/vectors.rs` (values marked *independent*) | `uv run --with cryptography python -I scripts/reference/smb_crypto_ref.py` |

`smb_crypto_inputs.json` holds the published Microsoft vectors the second script starts from ("SMB 3.1.1 Encryption
in Windows 10", Appendix A).
