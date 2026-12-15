#!/bin/bash
# Build the procd-ts live stack: ujail (vuln + fixed) and the seccomp probe
# harness (vuln + fixed), against a prebuilt libubox/ubus/json-c prefix.
#
#   build-live.sh <procd-src> [prefix] [out]
#
#   procd-src  a procd checkout whose HEAD holds every fix under test
#   prefix     libubox/ubus/json-c install prefix
#              (default $HOME/aob/netifd-live/prefix)
#   out        where the binaries go
#              (default $HOME/aob/procd-ts/live)
#
# "vuln" is the merge base of HEAD with master (PROCD_TS_BASE_REF to change
# it), "fixed" is HEAD. The probe links the matching jail/seccomp-oci.c, so it
# runs the real generator.
set -e

SRC="${1:?usage: build-live.sh <procd-src> [prefix] [out]}"
PREFIX="${2:-$HOME/aob/netifd-live/prefix}"
OUT="${3:-$HOME/aob/procd-ts/live}"

SRC="$(cd "$SRC" && pwd -P)"
mkdir -p "$OUT"
# vuln is the upstream base of the fix branch, fixed is its head
BASE="$(git -C "$SRC" merge-base HEAD "${PROCD_TS_BASE_REF:-master}")"
HEAD="$(git -C "$SRC" rev-parse HEAD)"

build_ujail() {
    local rev="$1" tag="$2" wt="$OUT/wt-$tag"
    rm -rf "$wt"
    git -C "$SRC" worktree remove --force "$wt" 2>/dev/null || true
    git -C "$SRC" worktree add --force --detach "$wt" "$rev" >/dev/null
    ( cd "$wt"
      cmake . -DCMAKE_PREFIX_PATH="$PREFIX" \
              -DCMAKE_C_FLAGS="-I$PREFIX/include" \
              -DCMAKE_EXE_LINKER_FLAGS="-L$PREFIX/lib -Wl,-rpath,$PREFIX/lib" \
              -DJAIL_SUPPORT=1 -DSECCOMP_SUPPORT=1 >/dev/null 2>&1
      make -j"$(nproc)" ujail >/dev/null 2>&1 )
    cp "$wt/ujail" "$OUT/ujail.$tag"
    # the seccomp probe needs the generated syscall-names.h from this tree
    cc -O1 -g -DSECCOMP_SUPPORT -fsanitize=address,undefined \
       -I"$wt/jail" -I"$wt" -I"$PREFIX/include" \
       "$(dirname "$(readlink -f "$0")")/seccomp_probe.c" \
       "$wt/jail/seccomp-oci.c" \
       -L"$PREFIX/lib" -Wl,-rpath,"$PREFIX/lib" \
       -lblobmsg_json -lubox -ljson-c -o "$OUT/seccomp_probe.$tag"
    git -C "$SRC" worktree remove --force "$wt" 2>/dev/null || true
}

build_ujail "$BASE" vuln
build_ujail "$HEAD" fixed

# the ubus runtime the OCI path needs
cp "$PREFIX/sbin/ubusd" "$OUT/ubusd"
cp "$PREFIX/bin/ubus" "$OUT/ubus"

echo "built in $OUT:"
ls -1 "$OUT" | grep -E 'ujail|seccomp_probe|ubus'
