#!/usr/bin/env bash
# Check recorded frames (and any other files given) for this machine's user and host names, in ASCII and UTF-16LE,
# any letter case.
#
#   scripts/record-vectors/check-privacy.sh FILE...
#
# Hex text (frames.log, Rust sources with hex constants) is decoded before searching; other bytes are searched as is.
# Exits 1 and names the file and needle if anything is found.
set -euo pipefail
needles=("$(id -un)" "$(id -F 2>/dev/null || true)" "$(hostname -s)" "$(hostname)")
if command -v scutil >/dev/null; then
  needles+=("$(scutil --get ComputerName 2>/dev/null || true)" "$(scutil --get LocalHostName 2>/dev/null || true)")
fi
python3 -I - "$@" -- "${needles[@]}" <<'PY'
import re, sys
args = sys.argv[1:]
files, needles = args[:args.index("--")], [n for n in args[args.index("--") + 1:] if len(n) >= 3]
found = False
for path in files:
    raw = open(path, "rb").read()
    blobs = [raw.lower()]
    # Every run of hex digits of even length, decoded.
    for run in re.findall(rb"[0-9A-Fa-f]{8,}", raw.replace(b"\\\n", b"").replace(b"\\\r\n", b"")):
        blobs.append(bytes.fromhex(run[: len(run) // 2 * 2].decode()).lower())
    # Rust byte-array literals (0x12, 0x34, ...).
    literal = re.findall(rb"0x([0-9a-fA-F]{2}),", raw)
    if literal:
        blobs.append(bytes.fromhex(b"".join(literal).decode()).lower())
    for needle in needles:
        for form in (needle.lower().encode(), needle.lower().encode("utf-16-le")):
            if any(form in b for b in blobs):
                print(f"{path}: contains {needle!r} ({'UTF-16LE' if len(form) > len(needle) else 'ASCII'})")
                found = True
print(f"checked {len(files)} file(s) for {len(needles)} name(s): {'FOUND' if found else 'clean'}")
sys.exit(1 if found else 0)
PY
