#!/bin/bash
# Drive the real ujail over an OCI bundle and report whether a bind mount
# keeps the flags requested before the bind option. The container tries to
# write into a host directory that the mount options asked to be read-only.
#   mounts-case.sh <vuln|fixed> <flags_last|flags_first>
#
# flags_last:  options ["ro","nosuid","nodev","noexec","bind"]  (the bug)
# flags_first: options ["bind","ro","nosuid","nodev","noexec"]  (control)
OUT="${PROCD_TS_BUILD:-$HOME/aob/procd-ts/live}"
PREFIX="${PROCD_TS_LIVE:-$HOME/aob/netifd-live/prefix}"
BUILD="$1"
CASE="$2"
UJAIL="$OUT/ujail.$BUILD"
UBUS="$OUT/ubus"
UBUSD="$OUT/ubusd"
SOCK=/var/run/ubus/ubus.sock
WORK="${PROCD_TS_WORK:-/tmp/procd-ts-mounts.$BUILD.$CASE}"
HOSTDIR="$WORK/hostdata"
B="$WORK/bundle"

if [ ! -x "$UJAIL" ] || [ ! -x "$UBUS" ]; then
    echo "error=missing ujail or ubus in $OUT"
    exit 3
fi

case "$CASE" in
flags_last)  OPTS='["ro","nosuid","nodev","noexec","bind"]' ;;
flags_first) OPTS='["bind","ro","nosuid","nodev","noexec"]' ;;
*) echo "error=unknown case $CASE"; exit 2 ;;
esac

sudo rm -rf "$WORK"
mkdir -p "$B/rootfs/bin" "$B/rootfs/proc" "$B/rootfs/data" "$HOSTDIR"
cp /usr/bin/busybox "$B/rootfs/bin/"
echo host > "$HOSTDIR/f"
# ujail drops CAP_DAC_OVERRIDE, so make the bind source writable by the
# container uid as "other": then only the mount's ro/rw decides the write.
chmod 0777 "$HOSTDIR"

cat > "$B/config.json" <<JSON
{"ociVersion":"1.2.0","root":{"path":"rootfs","readonly":true},
 "process":{"user":{"uid":0,"gid":0},"cwd":"/","env":["PATH=/bin"],
  "args":["/bin/busybox","sh","-c",
          "/bin/busybox grep ' /data ' /proc/self/mountinfo; if /bin/busybox touch /data/written 2>/dev/null; then echo PROCDTS_WRITE=ok; else echo PROCDTS_WRITE=fail; fi"]},
 "mounts":[{"destination":"/proc","type":"proc","source":"proc"},
  {"destination":"/data","type":"bind","source":"$HOSTDIR","options":$OPTS}],
 "linux":{"namespaces":[{"type":"mount"},{"type":"pid"},{"type":"uts"},{"type":"ipc"}]}}
JSON

# the OCI path talks to ubus; start a private ubusd if none is listening
sudo mkdir -p "$(dirname "$SOCK")"
if ! sudo LD_LIBRARY_PATH="$PREFIX/lib" "$UBUS" -s "$SOCK" list >/dev/null 2>&1; then
    sudo sh -c "LD_LIBRARY_PATH=$PREFIX/lib setsid $UBUSD -s $SOCK </dev/null >/dev/null 2>&1 &"
    sleep 1
fi

NAME="procdts$$"
(sudo timeout 25 "$UJAIL" -n "$NAME" -J "$B" >"$WORK/ujail.log" 2>&1 &)
for i in $(seq 60); do
    sudo LD_LIBRARY_PATH="$PREFIX/lib" "$UBUS" -s "$SOCK" list 2>/dev/null \
        | grep -q "container.$NAME" && break
    sleep 0.1
done
sudo LD_LIBRARY_PATH="$PREFIX/lib" "$UBUS" -s "$SOCK" call "container.$NAME" start >/dev/null 2>&1
sleep 1.5

RAN=0; grep -q 'PROCDTS_WRITE=' "$WORK/ujail.log" && RAN=1
OPTSOUT=$(grep ' /data ' "$WORK/ujail.log" | awk '{print $6}' | head -1)
# authoritative: did the jailed process write where the options said read-only
WRITTEN=0
grep -q 'PROCDTS_WRITE=ok' "$WORK/ujail.log" && WRITTEN=1

echo "ran=$RAN"
echo "mount_opts=${OPTSOUT:-none}"
echo "host_write=$WRITTEN"

sudo LD_LIBRARY_PATH="$PREFIX/lib" "$UBUS" -s "$SOCK" call "container.$NAME" delete >/dev/null 2>&1 || true
sudo rm -rf "$WORK"
echo "done=1"
