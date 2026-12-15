#!/bin/bash
# Build the procd-ts live stack against a prebuilt libubox/ubus/json-c prefix:
# ujail (vuln + fixed), and the seccomp generator of both builds as static
# libraries for the agent RPC library. Run it before the suite: the Test
# Agent links those libraries.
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
# it), "fixed" is HEAD.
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
      make -j"$(nproc)" ujail >"$OUT/make-$tag.log" 2>&1 ) || { grep -E "error" -A3 "$OUT/make-$tag.log" >&2; exit 2; }
    cp "$wt/ujail" "$OUT/ujail.$tag"
    # The agent RPC library links both builds of the generator, so compile
    # jail/seccomp-oci.c (it needs the generated syscall-names.h of this
    # tree), rename its entry point and the debug variable it reads, and
    # hide every other symbol it defines.
    cc -O1 -g -fPIC -DSECCOMP_SUPPORT -I"$wt/jail" -I"$wt" \
       -I"$PREFIX/include" -c "$wt/jail/seccomp-oci.c" \
       -o "$OUT/seccomp-oci.$tag.o"
    objcopy --redefine-sym parseOCIlinuxseccomp=procd_ts_parse_seccomp_$tag \
            --redefine-sym debug=procd_ts_jail_debug \
            --keep-global-symbol=procd_ts_parse_seccomp_$tag \
            "$OUT/seccomp-oci.$tag.o"
    rm -f "$OUT/libprocd_seccomp_$tag.a"
    ar rcs "$OUT/libprocd_seccomp_$tag.a" "$OUT/seccomp-oci.$tag.o"
    rm -f "$OUT/seccomp-oci.$tag.o"
    git -C "$SRC" worktree remove --force "$wt" 2>/dev/null || true
}

build_ujail "$BASE" vuln
build_ujail "$HEAD" fixed

# the ubus runtime the OCI path needs
cp "$PREFIX/sbin/ubusd" "$OUT/ubusd"
cp "$PREFIX/bin/ubus" "$OUT/ubus"

# pkg-config module for the agent RPC library (agent/rpcs_procd)
mkdir -p "$OUT/pkgconfig"
cat > "$OUT/pkgconfig/procd_ts_seccomp.pc" <<EOF
Name: procd_ts_seccomp
Description: ujail seccomp generator, unpatched and patched, for procd-ts
Version: 1
Cflags: -I$PREFIX/include
Libs: -L$OUT -lprocd_seccomp_vuln -lprocd_seccomp_fixed -L$PREFIX/lib -Wl,-rpath,$PREFIX/lib -lblobmsg_json -lubox -ljson-c
EOF
# The Builder runs the agent build with an empty PKG_CONFIG_PATH, so give it
# a pkg-config that knows this directory (see PKG_CONFIG in conf/builder.conf)
cat > "$OUT/pkg-config-procd" <<EOF
#!/bin/sh
PKG_CONFIG_PATH="$OUT/pkgconfig\${PKG_CONFIG_PATH:+:\$PKG_CONFIG_PATH}"
export PKG_CONFIG_PATH
exec pkg-config "\$@"
EOF
chmod +x "$OUT/pkg-config-procd"
rm -f "$OUT"/seccomp_probe.*

echo "built in $OUT:"
ls -1 "$OUT" | grep -E 'ujail|seccomp|ubus|pkg'
