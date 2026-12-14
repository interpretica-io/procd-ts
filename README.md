# procd-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
robustness and security suite for OpenWrt
[procd](https://git.openwrt.org/project/procd.git)'s process jail, `ujail`.

It regresses three defects in `ujail`, each against the unpatched build as a
known-bad control:

1. **Seccomp allowlist bypass.** A rule whose syscall names are all unknown on
   the running architecture (for example `socketcall` on x86_64 or `open` on
   aarch64), together with argument matches, makes `jail/seccomp-oci.c` emit the
   argument checks and the rule action with no syscall-number check. An
   `SCMP_ACT_ALLOW` rule of this shape lets the jailed process run syscalls the
   profile does not allow. The same kind of rule without arguments aborts the
   generator on a size assertion.
2. **Seccomp rule without an action** makes the generator pass `NULL` to
   `strcmp` and crash.
3. **Bind mount flags dropped.** `parseOCImountopts` sets the mount flags to
   `MS_BIND` when it reads the `bind` option, dropping any `ro`, `nosuid`,
   `nodev` or `noexec` listed before it.

## Groups

- **seccomp** compiles OCI seccomp profiles with `ujail`'s own generator,
  installs the filter with the real `seccomp()` syscall, and probes it.
  Scenarios: `bypass_args`, `assert_abort`, `no_action`, `default_only`, and
  the `known_name` control. Expected on the unpatched build: the first four
  fail, `known_name` passes. All pass on the patched build.
- **mounts** runs the real `ujail` over an OCI bundle through `ubus` and checks
  that a bind mount keeps the read-only, nosuid, nodev and noexec flags set
  before the `bind` option. The container tries to write into a host directory
  that the options asked to be read-only. Cases: `flags_last` (the bug) and the
  `flags_first` control.

Expected-fail iterations are recorded in `conf/trc.xml`, so the unpatched build
reports known issues, not regressions.

## Lab prerequisites

The suite drives real binaries on the (localhost) Test Agent. Build them once
with `harness/build-live.sh`:

```
harness/build-live.sh <procd-src> [prefix] [out]
```

- `<procd-src>` — a procd checkout on branch
  `fix/seccomp-rule-without-known-syscall`; `vuln` is the series base
  (`HEAD~3`), `fixed` is `HEAD`.
- `prefix` — a libubox/ubus/json-c install prefix (default
  `$HOME/aob/netifd-live/prefix`).
- `out` — where the binaries land (default `$HOME/aob/procd-ts/live`), exported
  to the suite as `PROCD_TS_BUILD`.

It produces `ujail.vuln`, `ujail.fixed`, `seccomp_probe.vuln`,
`seccomp_probe.fixed`, and copies `ubusd`/`ubus`. The seccomp group needs an
architecture the probe knows an arch-unknown syscall name for (x86_64 or
aarch64); elsewhere it skips. The mounts group needs password-less `sudo`.

## Run

```
./scripts/run.sh docker guess --cfg=localhost
```

or natively:

```
./scripts/run.sh guess --cfg=localhost
```

Environment overrides: `PROCD_TS_BUILD` (binaries), `PROCD_TS_LIVE` (the
libubox/ubus prefix), `PROCD_TS_HARNESS` (the harness directory).

The fix is on branch `fix/seccomp-rule-without-known-syscall` of a procd
checkout. It is not yet submitted upstream.
