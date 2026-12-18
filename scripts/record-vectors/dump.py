#!/usr/bin/env python3
"""List the SMB2 messages in a frames.log written by proxy.py.

    dump.py FRAMES_LOG [--hex]

One line per message: `<label> | <connection>.<frame>[.<n>] <C|S> <command> <status> mid=<MessageId> len=<bytes>`.
Compounded frames are split at NextCommand (the padding before the next message stays with the earlier one);
`.<n>` numbers the messages inside a compound. --hex appends the message bytes in hex. Standard library only.
"""

import sys

COMMANDS = ["NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT", "CREATE", "CLOSE", "FLUSH",
            "READ", "WRITE", "LOCK", "IOCTL", "CANCEL", "ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO",
            "SET_INFO", "OPLOCK_BREAK"]


def messages(frame):
    if frame[:4] != b"\xfeSMB":
        yield frame
        return
    while True:
        next_command = int.from_bytes(frame[20:24], "little")
        if next_command == 0 or next_command > len(frame):
            yield frame
            return
        yield frame[:next_command]
        frame = frame[next_command:]


def describe(m):
    if m[:4] == b"\xfdSMB":
        return f"TRANSFORM session={int.from_bytes(m[44:52], 'little'):#x} len={len(m)}"
    if m[:4] == b"\xffSMB":
        return f"SMB1 command={m[4]:#04x} len={len(m)}"
    if m[:4] != b"\xfeSMB" or len(m) < 64:
        return f"? len={len(m)}"
    command = int.from_bytes(m[12:14], "little")
    status = int.from_bytes(m[8:12], "little")
    flags = int.from_bytes(m[16:20], "little")
    mid = int.from_bytes(m[24:32], "little")
    name = COMMANDS[command] if command < len(COMMANDS) else f"{command:#x}"
    extra = []
    if flags & 2:
        extra.append(f"async={int.from_bytes(m[32:40], 'little'):#x}")
    if flags & 4:
        extra.append("related")
    if flags & 8:
        extra.append("signed")
    return f"{name} status={status:#010x} mid={mid} len={len(m)} {' '.join(extra)}".rstrip()


def main():
    path = sys.argv[1]
    show_hex = "--hex" in sys.argv[2:]
    labels, counts = {}, {}
    for line in open(path):
        line = line.rstrip("\n")
        if line.startswith("#"):
            parts = line.split(" ", 3)
            if len(parts) >= 3 and parts[2] == "label":
                labels[parts[1]] = parts[3] if len(parts) > 3 else ""
            continue
        conn, direction, data = line.split(" ")
        counts[conn] = counts.get(conn, 0) + 1
        frame = bytes.fromhex(data)
        parts = list(messages(frame))
        for i, m in enumerate(parts):
            ident = f"{conn}.{counts[conn]}" + (f".{i}" if len(parts) > 1 else "")
            text = f"{labels.get(conn, '')} | {ident} {direction} {describe(m)}"
            if show_hex:
                text += " " + m.hex().upper()
            print(text)


main()
