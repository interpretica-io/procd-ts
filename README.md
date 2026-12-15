# procd-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
robustness and security suite for OpenWrt
[procd](https://git.openwrt.org/project/procd.git)'s process jail, `ujail`.

It regresses five defects in `ujail`, each against the unpatched build as a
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
4. **Recursive read-only bind is not recursive.** A mount with `rbind` and
   `ro` becomes read-only at the top only. A mount nested in the bind source
   stays writable inside the jail.
5. **Mount target created outside the jail.** `ujail` makes a mount target
   directory with `mkdir_p`, which follows symlinks. A symlink in the container
   root sends the `mkdir` to a host path, where `ujail` creates root owned
   directories.

## Groups

- **seccomp** calls the `procd_seccomp_probe` RPC of the suite's agent
  library (`agent/rpcs_procd`). In the RPC server of the Test Agent it
  compiles an OCI seccomp profile with `ujail`'s own generator, installs the
  filter with the real seccomp syscall, and probes it. The generator runs in
  a forked child, so a crash is a result of the call (`crashed`, `signo`).
  Scenarios: `bypass_args`, `assert_abort`, `no_action`, `default_only`, and
  the `known_name` control. Expected on the unpatched build: the first four
  fail, `known_name` passes. All pass on the patched build.
- **mounts** runs the real `ujail` over an OCI bundle through `ubus`.
  - `bind_flags` checks that a bind mount keeps the read-only, nosuid, nodev
    and noexec flags set before the `bind` option. The container tries to
    write into a host directory that the options asked to be read-only. Cases:
    `flags_last` (the bug) and the `flags_first` control.
  - `recursive_ro` binds a directory that holds a nested tmpfs with `rbind` and
    `ro`. The container tries to write into the nested mount.
  - `symlink_target` puts a symlink into the container root and mounts
    through it. With a link to a host directory (`host`) the test checks that
    nothing is created on the host. With a link that stays in the container
    root (`inside`) the test checks that the container sees the mount.

The tests are C orchestrators. Every action on the target goes through the
Test Agent: directories, symlinks and file checks are RPC calls, `config.json`
is written with `tapi_file`, `ubusd`, `ujail`, `ubus` and `mount` run as `tapi_job` jobs, and
the seccomp probe is an RPC function in the agent. There are no per-case shell scripts.

Expected-fail iterations are recorded in `conf/trc.xml`, so the unpatched build
reports known issues, not regressions.

## Lab prerequisites

The suite drives real binaries on the (localhost) Test Agent. Build them once
with `harness/build-live.sh`:

```
harness/build-live.sh <procd-src> [prefix] [out]
```

- `<procd-src>` — a procd checkout whose `HEAD` holds every fix under test;
  `vuln` is the merge base of `HEAD` with `master`, `fixed` is `HEAD`.
- `prefix` — a libubox/ubus/json-c install prefix (default
  `$HOME/aob/netifd-live/prefix`).
- `out` — where the binaries land (default `$HOME/aob/procd-ts/live`), exported
  to the suite as `PROCD_TS_BUILD`.

It produces `ujail.vuln`, `ujail.fixed`, copies `ubusd`/`ubus`, and builds
`jail/seccomp-oci.c` of both builds as `libprocd_seccomp_vuln.a` and
`libprocd_seccomp_fixed.a` with a `procd_ts_seccomp` pkg-config module. The
Test Agent links those libraries, so run the script before the suite. The seccomp group needs an
architecture the probe knows an arch-unknown syscall name for (x86_64 or
aarch64); elsewhere it skips. The mounts group needs the Test Agent to run as root
(`TE_IUT_TA_SUDO=true` in `conf/env.localhost`).

## Run

```
./scripts/run.sh docker guess --cfg=localhost
```

or natively:

```
./scripts/run.sh guess --cfg=localhost
```

To run the suite on an aarch64 Test Agent, use the `falcon` configuration:

```
./scripts/run.sh guess --cfg=falcon
```

The Builder builds the agent on that host over SSH and starts it there as
root. Run `harness/build-live.sh` on the host first. `conf/env.falcon` holds
the host name, the SSH user and the paths on the host; override them with
`PROCD_TS_REMOTE_HOST`, `PROCD_TS_REMOTE_USER`, `PROCD_TS_REMOTE_BUILD` and
`PROCD_TS_REMOTE_LIVE`. The same 26 iterations run on both architectures with
the same expected results.

The mounts group needs a statically linked `/usr/bin/busybox` on the agent
host: the container root has no libc. The group prologue skips the group
otherwise.

Environment overrides: `PROCD_TS_BUILD` (binaries), `PROCD_TS_LIVE` (the
libubox/ubus prefix).

## Fixes

The fixes are on branches of <https://github.com/interpretica-io/procd>:

- defects 1 and 2: `fix/seccomp-rule-handling`;
- defect 3: `fix/bind-mount-flags`;
- defects 4 and 5: `fix/mount-target-symlinks`.

The fix for defect 5 covers the mounts that `do_mount()` makes. It does not
change the mounts from a file descriptor, the ID mapped mounts and the `/dev`
mount.

The native run is the tested path. The Docker run was not tested after the
seccomp probe moved into the agent.
