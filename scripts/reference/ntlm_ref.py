# Independent NTLMv2 / SPNEGO reference, written from MS-NLMP / RFC 4178 text, used to produce
# expected values for simsmb tests. Run: uv run --with pycryptodome python -I scripts/reference/ntlm_ref.py
import hashlib, hmac, struct
from Crypto.Hash import MD4
from Crypto.Cipher import ARC4

def h(b): return b.hex()
def md4(b): return MD4.new(b).digest()
def md5(b): return hashlib.md5(b).digest()
def hm(k, b): return hmac.new(k, b, hashlib.md5).digest()
def rc4(k, b): return ARC4.new(k).encrypt(b)
def u(s): return s.encode('utf-16-le')

def ntowfv2(pw, user, dom): return hm(md4(u(pw)), u(user.upper()) + u(dom))

def av(pairs):
    out = b''
    for i, v in pairs: out += struct.pack('<HH', i, len(v)) + v
    return out + b'\0\0\0\0'

def temp(ts, cc, pairs): return b'\x01\x01' + b'\0'*6 + struct.pack('<Q', ts) + cc + b'\0'*4 + av(pairs) + b'\0'*4

# ---- 1. sanity: reproduce MS-NLMP 4.2.4 published values
k = ntowfv2('Password', 'User', 'Domain')
sc = bytes.fromhex('0123456789abcdef'); cc = b'\xaa'*8
srv_pairs = [(2, u('Domain')), (1, u('Server'))]
t = temp(0, cc, srv_pairs)
proof = hm(k, sc + t)
sbk = hm(k, proof)
print('4.2.4 NTOWFv2', h(k)); print('4.2.4 NTProofStr', h(proof)); print('4.2.4 SessionBaseKey', h(sbk))
print('4.2.4 LMv2', h(hm(k, sc + cc) + cc)); print('4.2.4 EncKey', h(rc4(sbk, b'\x55'*16)))
C2S_SIGN = b"session key to client-to-server signing key magic constant\0"
S2C_SIGN = b"session key to server-to-client signing key magic constant\0"
C2S_SEAL = b"session key to client-to-server sealing key magic constant\0"
S2C_SEAL = b"session key to server-to-client sealing key magic constant\0"

# ---- 2. deterministic client scenario using the published CHALLENGE
challenge = bytes.fromhex(
    '4e544c4d53535000020000000c000c003800000033828ae20123456789abcdef'
    '00000000000000002400240044000000060070170000000f5300650072007600'
    '6500720002000c0044006f006d00610069006e0001000c005300650072007600'
    '6500720000000000')
CLIENT_FLAGS = 0xE2888235
version = bytes([10, 0]) + struct.pack('<H', 20348) + b'\0\0\0' + bytes([15])
negotiate = b'NTLMSSP\0' + struct.pack('<II', 1, CLIENT_FLAGS) + struct.pack('<HHI', 0, 0, 40)*2 + version
assert len(negotiate) == 40
print('NEGOTIATE', h(negotiate))

chal_flags = struct.unpack('<I', challenge[20:24])[0]
neg = chal_flags & CLIENT_FLAGS
ts = (1_700_000_000 + 11644473600) * 10**7
spn = 'cifs/Server'
pairs = srv_pairs + [(6, struct.pack('<I', 2)), (10, b'\0'*16), (9, u(spn))]
t = temp(ts, cc, pairs)
proof = hm(k, sc + t); nt = proof + t; sbk = hm(k, proof)
lm = hm(k, sc + cc) + cc
exported = b'\x55'*16
enc = rc4(sbk, exported)
dom, usr, ws = u('Domain'), u('User'), u('COMPUTER')
hdr = 88
payload = [dom, usr, ws, lm, nt, enc]
offs = []; off = hdr
for p in payload: offs.append(off); off += len(p)
def fld(p, o): return struct.pack('<HHI', len(p), len(p), o)
D, U, W, L, N, E = [fld(p, o) for p, o in zip(payload, offs)]
auth = b'NTLMSSP\0' + struct.pack('<I', 3) + L + N + D + U + W + E + struct.pack('<I', neg) + version
mic_zero = auth + b'\0'*16 + b''.join(payload)
mic = hm(exported, negotiate + challenge + mic_zero)
auth_full = auth + mic + b''.join(payload)
print('AUTH_FLAGS', hex(neg))
print('MIC', h(mic))
print('AUTHENTICATE', h(auth_full))

def sig(sign_key, seal_key, seq, msg, keyexch=True):
    cks = hm(sign_key, struct.pack('<I', seq) + msg)[:8]
    if keyexch: cks = rc4(seal_key, cks)  # fresh handle: first use
    return struct.pack('<I', 1) + cks + struct.pack('<I', seq)

# DER, written independently
def der_len(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length() + 7)//8, 'big'); return bytes([0x80 | len(b)]) + b
def tlv(t, c): return bytes([t]) + der_len(len(c)) + c
NTLM_OID = bytes.fromhex('2b06010401823702020a'); SPNEGO = bytes.fromhex('2b0601050502')
mech_types = tlv(0x30, tlv(0x06, NTLM_OID))
print('MECHTYPES', h(mech_types))
cmic = sig(md5(exported + C2S_SIGN), md5(exported + C2S_SEAL), 0, mech_types)
smic = sig(md5(exported + S2C_SIGN), md5(exported + S2C_SEAL), 0, mech_types)
print('CLIENT_MECHLISTMIC', h(cmic)); print('SERVER_MECHLISTMIC', h(smic))
init = tlv(0x60, tlv(0x06, SPNEGO) + tlv(0xa0, tlv(0x30, tlv(0xa0, mech_types) + tlv(0xa2, tlv(0x04, negotiate)))))
print('TOKEN1', h(init))
resp = tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(0x04, auth_full)) + tlv(0xa3, tlv(0x04, cmic))))
print('TOKEN3', h(resp))
final = tlv(0xa1, tlv(0x30, tlv(0xa0, tlv(0x0a, b'\0')) + tlv(0xa3, tlv(0x04, smic))))
print('TOKEN4', h(final))
# GSS sign sequence: client signs "hello" twice after the mechListMIC (RC4 restored, seq continues at 1)
c_sign, c_seal = md5(exported + C2S_SIGN), md5(exported + C2S_SEAL)
st = ARC4.new(c_seal)
s1 = hm(c_sign, struct.pack('<I', 1) + b'hello')[:8]; s1 = st.encrypt(s1)
s2 = hm(c_sign, struct.pack('<I', 2) + b'hello')[:8]; s2 = st.encrypt(s2)
print('SIGN_SEQ1', h(struct.pack('<I', 1) + s1 + struct.pack('<I', 1)))
print('SIGN_SEQ2', h(struct.pack('<I', 1) + s2 + struct.pack('<I', 2)))
tok2 = tlv(0xa1, tlv(0x30, tlv(0xa0, tlv(0x0a, b'\x01')) + tlv(0xa1, tlv(0x06, NTLM_OID)) + tlv(0xa2, tlv(0x04, challenge))))
print('TOKEN2', h(tok2))
# Unicode: Python str.upper() maps these characters 1:1, matching the Windows rule for them.
print('NTOWFv2_UNICODE', h(ntowfv2('pässwörd用户', 'Ünïcödé', '用户域')), u('Ünïcödé'.upper()).hex())
