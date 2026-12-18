#!/usr/bin/env bash
# Record the SMB2 test vectors used by the unit tests (src/smb2/tests/vectors.rs, src/rpc/tests.rs).
#
#   scripts/record-vectors/record.sh OUT_DIR
#
# Starts a throw-away user-mode Samba on 127.0.0.1:4460 and the recording proxy (proxy.py) on 127.0.0.1:4461, then
# drives Samba's smbclient and simsmb's own client (client/, a separate cargo project) through the proxy
# for every dialect. Every Direct TCP frame is written to OUT_DIR/frames.log (format in proxy.py), grouped by a
# label per client run; `dump.py OUT_DIR/frames.log` prints one line per SMB2 message to pick vectors from.
#
# Nothing here runs during `cargo test`: the vectors are copied into the test sources by hand, with a comment naming
# the label, connection and direction. Timestamps, GUIDs, challenges, signatures and file ids differ on every run,
# so a fresh recording never reproduces the committed bytes exactly; it reproduces their shape.
#
# Privacy: the recordings contain only made-up names. The client logs in as SIMSMBTEST\simsmbtest from workstation
# SIMSMBCLIENT to server SIMSMBSRV; Samba's `username map` maps simsmbtest to the local Unix account (Samba needs a
# real one), and that account's name never goes on the wire. The share lives in a temporary directory whose path is
# not sent either. At the end, check-privacy.sh checks the frames for this machine's user and host names.
#
# Requires Samba (smbd, smbclient, pdbedit; Homebrew: `brew install samba`), python3, cargo and (macOS) a C compiler.
# On macOS smbd runs with hostname-shim.c preloaded so that Samba sees the host name "localhost"; elsewhere run it in
# a container or namespace whose host name is not personal.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: record.sh OUT_DIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)
smbd=${SMBD:-$(command -v samba-dot-org-smbd || command -v /opt/homebrew/sbin/samba-dot-org-smbd || command -v smbd || command -v /usr/sbin/smbd)}
bin=$(dirname "$(command -v smbclient || echo /opt/homebrew/bin/smbclient)")
smbclient=${SMBCLIENT:-$bin/smbclient}
pdbedit=${PDBEDIT:-$bin/pdbedit}
port=4460
proxy_port=4461
password="simsmb-Vectors-1"

work=$(mktemp -d "${TMPDIR:-/tmp}/simsmb-vectors.XXXXXX")
pids=()
cleanup() {
  local status=$?
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  # smbd starts samba-dcerpcd and rpcd_* helpers on demand; they outlive smbd.
  pkill -f -- "--configfile=$work/" 2>/dev/null || true
  pkill -f -- "-s $work/smb.conf" 2>/dev/null || true
  if [[ ${KEEP_SAMBA_LOGS:-0} == 1 ]]; then echo "logs kept in $work" >&2; else rm -rf "$work"; fi
  exit "$status"
}
trap cleanup EXIT

d=$work
mkdir -p "$d"/{private,lock,state,cache,pid,log,ncalrpc,public/listing/sub1,public/listing/sub2}
echo "$(id -un) = simsmbtest" >"$d/usermap"
# 100 small files and two directories for a QUERY_DIRECTORY response that spans many entries.
for i in $(seq -w 1 100); do printf 'file %s\n' "$i" >"$d/public/listing/file$i.txt"; done
printf 'quarterly numbers\n' >"$d/public/report.txt"
head -c 70000 /dev/zero | tr '\0' 'x' >"$d/public/large.bin"
printf 'simsmb test vector data\n' >"$d/upload.txt"

cat >"$d/smb.conf" <<CONF
[global]
  netbios name = SIMSMBSRV
  workgroup = SIMSMBTEST
  server string = simsmb vectors
  dns hostname = simsmbsrv.simsmb.test
  realm = SIMSMB.TEST
  server role = standalone server
  smb ports = $port
  interfaces = 127.0.0.1
  bind interfaces only = yes
  private dir = $d/private
  lock directory = $d/lock
  state directory = $d/state
  cache directory = $d/cache
  pid directory = $d/pid
  ncalrpc dir = $d/ncalrpc
  log file = $d/log/smbd.log
  log level = 1
  passdb backend = tdbsam:$d/private/passdb.tdb
  username map = $d/usermap
  server signing = mandatory
  server min protocol = SMB2_02
  server max protocol = SMB3_11
  smb3 unix extensions = yes
  map to guest = never
  restrict anonymous = 2
  disable netbios = yes
  load printers = no
  printing = bsd
  printcap name = /dev/null
  disable spoolss = yes
  # See scripts/samba-test.sh.
  vfs mkdir use tmp name = no
[public]
  path = $d/public
  read only = no
  comment = simsmb public share
CONF

cat >"$d/client.conf" <<CONF
[global]
  netbios name = SIMSMBCLIENT
  workgroup = SIMSMBTEST
  realm = SIMSMB.TEST
  client use kerberos = disabled
CONF

printf '%s\n%s\n' "$password" "$password" | "$pdbedit" -s "$d/smb.conf" -a -u "$(id -un)" -t >/dev/null
# Samba takes its NTLM DNS names from the system host name; see hostname-shim.c.
shim=
if [[ $(uname) == Darwin ]]; then
  cc -dynamiclib -o "$d/hostname-shim.dylib" "$here/hostname-shim.c"
  shim=$d/hostname-shim.dylib
fi
DYLD_INSERT_LIBRARIES=$shim "$smbd" -s "$d/smb.conf" --foreground --debug-stdout >"$d/log/stdout" 2>&1 &
pids+=($!)
log=$out/frames.log
: >"$log"
SIMSMB_RECORD_PASSWORD=$password python3 -I "$here/proxy.py" "$proxy_port" "$port" "$log" &
pids+=($!)
for p in $port $proxy_port; do
  for _ in $(seq 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then break; fi
    sleep 0.1
  done
done

(cd "$here/client" && cargo build --quiet)
record_client=$here/client/target/debug/simsmb-record-client

label() { echo "$1" >"$log.label"; echo "== $1" >&2; }
smbc() { # dialect args...
  local dialect=$1
  shift
  "$smbclient" -s "$d/client.conf" -I 127.0.0.1 -p "$proxy_port" -U "SIMSMBTEST/simsmbtest%$password" \
    --option="client min protocol=$dialect" --option="client max protocol=$dialect" "$@"
}

cd "$d"
for dialect in SMB2_02 SMB2_10 SMB3_00 SMB3_02 SMB3_11; do
  label "smbclient $dialect shares"
  smbc "$dialect" -L //SIMSMBSRV || true
  label "smbclient $dialect files"
  smbc "$dialect" //SIMSMBSRV/public -c 'ls; allinfo report.txt; mkdir docs; cd docs; put upload.txt report.txt;
    get report.txt /dev/null; rename report.txt summary.txt; ls; del summary.txt; cd ..; rmdir docs; ls listing\*;
    get large.bin /dev/null; ls nosuchfile; get missing.txt /dev/null; echo 1 hello' || true
  label "simsmb $dialect"
  "$record_client" "$proxy_port" "${dialect//[^0-9]/}" "$password" || true
done

# smbcacls cannot be pointed at another port than 445/139, so security descriptors go through smbclient: `showacls`
# makes `ls` query each entry's security descriptor. smbclient 4.25's `chmod` and `getfacl` need SMB1 UNIX extensions
# and fail here, so no recording contains a SET_INFO with a security descriptor.
label "smbclient SMB3_11 security"
smbc SMB3_11 //SIMSMBSRV/public -c 'put upload.txt acl.txt; showacls; ls acl.txt; setmode acl.txt +r; utimes acl.txt
  2024:01:02-03:04:05 2024:01:02-03:04:05 -1 -1; posix; chmod 0640 acl.txt; getfacl acl.txt; stat acl.txt' || true

# CHANGE_NOTIFY: an interim STATUS_PENDING, a completed notification (another client creates a file), then a second
# watch that the proxy cancels (see proxy.py).
label "smbclient SMB2_10 notify, proxy cancels the second"
smbc SMB2_10 //SIMSMBSRV/public -c 'notify listing' &
notify=$!
sleep 1
label "smbclient SMB2_10 notify trigger"
smbc SMB2_10 //SIMSMBSRV/public -c 'put upload.txt listing\changed.txt' || true
sleep 4
kill "$notify" 2>/dev/null || true
wait "$notify" 2>/dev/null || true

label "smbclient NT1-SMB3_11 multi-protocol negotiate"
"$smbclient" -s "$d/client.conf" -I 127.0.0.1 -p "$proxy_port" -U "SIMSMBTEST/simsmbtest%$password" \
  --option="client min protocol=NT1" --option="client max protocol=SMB3_11" //SIMSMBSRV/public -c 'ls report.txt' || true

label "smbclient SMB3_11 encrypted"
smbc SMB3_11 --client-protection=encrypt //SIMSMBSRV/public -c 'ls report.txt' || true

label "smbclient SMB3_11 posix"
smbc SMB3_11 //SIMSMBSRV/public -c 'posix; ls report.txt' || true

label "simsmb 311 bad password"
"$record_client" "$proxy_port" 311 "$password" badpassword || true
label "simsmb 311 encrypted"
"$record_client" "$proxy_port" 311 "$password" encrypt || true

sleep 1
rm -f "$log.label"
echo "frames in $log" >&2
"$here/check-privacy.sh" "$log"
