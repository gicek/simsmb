# Independent SMB 2/3 signing and key-derivation expectations ([MS-SMB2] 3.1.4.1-3.1.4.3), computed with
# pyca/cryptography and Python's hashlib/hmac, without any Rust code. Inputs are published Microsoft vectors
# (smb_crypto_inputs.json); the script first reproduces the published signature and keys, then derives the values
# no publication covers (HMAC-SHA256 and AES-GMAC signatures, AES-256 keys and transforms) used in
# src/crypto/vectors.rs.
#
#   uv run --with cryptography python -I scripts/reference/smb_crypto_ref.py
import json, hashlib, hmac, os
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM
H = bytes.fromhex
inp = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'smb_crypto_inputs.json')))
g = inp['gcm']
def kdf(key, label, ctx, L):
    out, i = b'', 1
    while len(out) < L // 8:
        out += hmac.new(key, i.to_bytes(4, 'big') + label + b'\x00' + ctx + L.to_bytes(4, 'big'), hashlib.sha256).digest(); i += 1
    return out[:L // 8]
def prep(msg):
    m = bytearray(msg); m[16] |= 0x08; m[48:64] = bytes(16); return m
def hmac_sig(key, msg):
    m = prep(msg); return hmac.new(key, bytes(m), hashlib.sha256).digest()[:16]
def cmac_sig(key, msg):
    m = prep(msg); c = CMAC(algorithms.AES(key)); c.update(bytes(m)); return c.finalize()
def gmac_sig(key, msg, server, cancel):
    m = prep(msg)
    nonce = bytes(m[24:32]) + (int(server) | (int(cancel) << 1)).to_bytes(4, 'little')
    return AESGCM(key).encrypt(nonce, b'', bytes(m))  # empty plaintext => output is the 16-byte tag
out = {}
session_key = H(g['session_key']); signing_key = H(g['signing_key']); preauth = H(g['preauth'])
response = H(g['signed_response'])            # SESSION_SETUP response (server -> client)
request = H(g['write_request'])              # WRITE request (client -> server), unsigned
cancel = bytearray(request[:64]) + bytes([4, 0, 0, 0]); cancel[12:14] = (0x0C).to_bytes(2, 'little')  # CANCEL request
cancel = bytes(cancel)
out['request'] = request.hex(); out['response'] = response.hex(); out['cancel'] = cancel.hex()
out['hmac_response'] = hmac_sig(session_key, response).hex()
out['hmac_request'] = hmac_sig(session_key, request).hex()
out['cmac_request'] = cmac_sig(signing_key, request).hex()
out['cmac_response'] = cmac_sig(signing_key, response).hex()
assert out['cmac_response'] == g['signed_response_signature'].lower()  # sanity: matches the published signature
out['gmac_response'] = gmac_sig(signing_key, response, True, False).hex()
out['gmac_request'] = gmac_sig(signing_key, request, False, False).hex()
out['gmac_cancel'] = gmac_sig(signing_key, cancel, False, True).hex()
# 256-bit cipher keys for SMB 3.1.1 (L = 256), signing/application stay L = 128.
for name, sk in (('k16', session_key), ('k32', session_key + bytes(range(0xA0, 0xB0)))):
    s16 = sk[:16]
    out[name] = {
        'session_key': sk.hex(),
        'signing': kdf(s16, b'SMBSigningKey\0', preauth, 128).hex(),
        'application': kdf(s16, b'SMBAppKey\0', preauth, 128).hex(),
        'enc256': kdf(sk, b'SMBC2SCipherKey\0', preauth, 256).hex(),
        'dec256': kdf(sk, b'SMBS2CCipherKey\0', preauth, 256).hex(),
        'enc128': kdf(s16, b'SMBC2SCipherKey\0', preauth, 128).hex(),
        'dec128': kdf(s16, b'SMBS2CCipherKey\0', preauth, 128).hex(),
    }
assert out['k16']['signing'] == g['signing_key'].lower()
assert out['k16']['enc128'] == g['encryption_key'].lower()
# AES-256 transforms of the published WRITE request, using the published nonces of the 128-bit vectors.
sid = (0x100000000025).to_bytes(8, 'little')
def transform(key, nonce_field, n, plaintext, ccm):
    hdr = nonce_field + len(plaintext).to_bytes(4, 'little') + b'\0\0' + b'\x01\x00' + sid
    aead = AESCCM(key, 16) if ccm else AESGCM(key)
    ct = aead.encrypt(nonce_field[:n], plaintext, hdr)
    return b'\xfdSMB' + ct[-16:] + hdr + ct[:-16]
gcm_nonce = H(g['write_request_transform'])[20:36]
ccm_nonce = H(inp['ccm']['write_request_transform'])[20:36]
out['aes256gcm_transform'] = transform(H(out['k16']['enc256']), gcm_nonce, 12, request, False).hex()
out['aes256ccm_transform'] = transform(H(out['k16']['enc256']), ccm_nonce, 11, request, True).hex()
out['aes256gcm_nonce'] = gcm_nonce.hex(); out['aes256ccm_nonce'] = ccm_nonce.hex()
print(json.dumps(out, indent=1))
