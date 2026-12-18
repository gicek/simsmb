#!/usr/bin/env python3
"""Recording Direct TCP proxy for SMB2 ([MS-SMB2] 2.1).

    proxy.py LISTEN_PORT TARGET_PORT LOG_FILE

Listens on 127.0.0.1:LISTEN_PORT, forwards every connection to 127.0.0.1:TARGET_PORT unchanged and appends each
Direct TCP frame to LOG_FILE as one line:

    <connection> <C>|<S> <hex of the SMB2 message, without the 4-byte Direct TCP header>

C = client -> server, S = server -> client. The label of the current recording is read from LOG_FILE.label (written
by record.sh before it starts each client) and logged as `# label <name>` when a connection opens. Runs until killed.
Standard library only.

The proxy never changes a byte, with one exception: on a connection whose label contains "proxy cancels", one second
after the server's second interim STATUS_PENDING response the proxy itself sends the server an SMB2 CANCEL for that
async operation ([MS-SMB2] 2.2.30, 3.2.4.24), because neither smbclient nor simsmb ever sends CANCEL. It copies
MessageId, AsyncId and SessionId from the interim response, sets SMB2_FLAGS_ASYNC_COMMAND and leaves it unsigned (a
server does not verify the signature of a CANCEL). Such frames are logged with direction P instead of C.
"""

import asyncio
import hashlib
import hmac
import os
import struct
import sys

listen_port, target_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
connections = 0


def log(line):
    with open(log_path, "a") as f:
        f.write(line + "\n")


def md4(data):
    """MD4 (RFC 1320); hashlib usually lacks it."""
    def f(x, y, z): return (x & y) | (~x & z)
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    def h(x, y, z): return x ^ y ^ z
    def rotl(v, n): return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    for chunk in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[chunk:chunk + 64])
        a, b, c, d = state
        for i in range(16):
            k, s = i, [3, 7, 11, 19][i % 4]
            a, b, c, d = d, rotl((a + f(b, c, d) + x[k]) & 0xFFFFFFFF, s), b, c
        for i in range(16):
            k, s = (i % 4) * 4 + i // 4, [3, 5, 9, 13][i % 4]
            a, b, c, d = d, rotl((a + g(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s), b, c
        for i in range(16):
            k, s = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i], [3, 9, 11, 15][i % 4]
            a, b, c, d = d, rotl((a + h(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s), b, c
        state = [(v + w) & 0xFFFFFFFF for v, w in zip(state, [a, b, c, d])]
    return struct.pack("<4I", *state)


def rc4(key, data):
    box = list(range(256))
    j = 0
    for i in range(256):
        j = (j + box[i] + key[i % len(key)]) % 256
        box[i], box[j] = box[j], box[i]
    out, i, j = bytearray(), 0, 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + box[i]) % 256
        box[i], box[j] = box[j], box[i]
        out.append(byte ^ box[(box[i] + box[j]) % 256])
    return bytes(out)


def session_key(message, password):
    """NTLMv2 ExportedSessionKey from the AUTHENTICATE_MESSAGE inside a SESSION_SETUP request, or None."""
    at = message.find(b"NTLMSSP\x00\x03\x00\x00\x00")
    if at < 0:
        return None
    auth = message[at:]

    def field(offset):
        length, _, start = struct.unpack("<HHI", auth[offset:offset + 8])
        return auth[start:start + length]

    nt_response, domain, user = field(20), field(28), field(36)
    encrypted_key = field(52)
    flags = struct.unpack("<I", auth[60:64])[0]
    nt_hash = md4(password.encode("utf-16-le"))
    response_key = hmac.new(nt_hash, user.decode("utf-16-le").upper().encode("utf-16-le") + domain, "md5").digest()
    base_key = hmac.new(response_key, nt_response[:16], "md5").digest()
    if flags & 0x40000000 and encrypted_key:
        return rc4(base_key, encrypted_key)
    return base_key


def cancel_for(pending, key):
    """SMB2 CANCEL request (68 bytes) for the async operation of an interim response."""
    header = bytearray(64)
    header[0:4] = b"\xfeSMB"
    header[4:6] = (64).to_bytes(2, "little")  # StructureSize
    header[12:14] = (0x0C).to_bytes(2, "little")  # CANCEL
    header[16:20] = (0x0A).to_bytes(4, "little")  # SMB2_FLAGS_ASYNC_COMMAND | SMB2_FLAGS_SIGNED
    header[24:32] = pending[24:32]  # MessageId
    header[32:40] = pending[32:40]  # AsyncId
    header[40:48] = pending[40:48]  # SessionId
    message = bytearray(header + (4).to_bytes(2, "little") + bytes(2))
    message[48:64] = hmac.new(key, bytes(message), hashlib.sha256).digest()[:16]
    return bytes(message)


async def inject(conn, writer, message):
    await asyncio.sleep(1)
    log(f"{conn} P {message.hex()}")
    writer.write(len(message).to_bytes(4, "big") + message)
    await writer.drain()


async def pump(conn, direction, reader, writer, cancel_writer=None, keys=None):
    buf = b""
    pendings = 0
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
            buf += data
            while len(buf) >= 4:
                n = int.from_bytes(buf[1:4], "big")
                if len(buf) < 4 + n:
                    break
                message = buf[4:4 + n]
                log(f"{conn} {direction} {message.hex()}")
                buf = buf[4 + n:]
                if keys is not None and direction == "C" and message[12:14] == b"\x01\x00":
                    key = session_key(message, os.environ.get("SIMSMB_RECORD_PASSWORD", ""))
                    if key:
                        keys.append(key)
                pending = message[:4] == b"\xfeSMB" and message[8:12] == (0x103).to_bytes(4, "little")
                pendings += pending
                if cancel_writer is not None and pending and pendings == 2:
                    asyncio.ensure_future(inject(conn, cancel_writer, cancel_for(message, keys[-1])))
    except (ConnectionError, OSError):
        pass
    finally:
        if buf:
            log(f"# {conn} {direction} trailing partial frame: {buf.hex()}")
        try:
            writer.close()
        except OSError:
            pass


async def handle(client_reader, client_writer):
    global connections
    connections += 1
    conn = connections
    label = ""
    if os.path.exists(log_path + ".label"):
        label = open(log_path + ".label").read().strip()
    log(f"# {conn} label {label}")
    server_reader, server_writer = await asyncio.open_connection("127.0.0.1", target_port)
    cancel, keys = "proxy cancels" in label, []
    await asyncio.gather(
        pump(conn, "C", client_reader, server_writer, keys=keys),
        pump(conn, "S", server_reader, client_writer, server_writer if cancel else None, keys),
    )
    log(f"# {conn} closed")


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", listen_port)
    async with server:
        await server.serve_forever()


asyncio.run(main())
