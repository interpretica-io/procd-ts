#!/bin/bash
# Run the seccomp probe harness for one build and scenario and echo its
# key=value output. A crash in the generator (assert abort, NULL deref) kills
# the harness before it prints done=1; the caller detects that from the exit.
#   seccomp-case.sh <vuln|fixed> <scenario>
OUT="${PROCD_TS_BUILD:-$HOME/aob/procd-ts/live}"
BUILD="$1"
SCENARIO="$2"
BIN="$OUT/seccomp_probe.$BUILD"

if [ ! -x "$BIN" ]; then
    echo "error=missing $BIN"
    exit 3
fi

# abort_on_error so the UBSan/ASan build turns a generator defect into a
# non-zero exit rather than a continue.
ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:print_summary=0 \
UBSAN_OPTIONS=halt_on_error=1 \
    "$BIN" "$SCENARIO" 2>/dev/null
echo "harness_exit=$?"
