/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief procd-ts agent RPC library: the seccomp probe
 *
 * The procd_seccomp_probe RPC (see tarpc_procd.x.m4). It runs in the RPC
 * server of the Test Agent. It builds one OCI seccomp profile for a named
 * scenario, compiles it with ujail's own parseOCIlinuxseccomp(), installs
 * the filter with the real seccomp syscall, and probes it. The library links
 * two copies of jail/seccomp-oci.c, the unpatched one and the patched one
 * (harness/build-live.sh renames their entry points), so the behaviour under
 * test is the real generator, not a model of it.
 *
 * The generator can abort or crash on the unpatched build. The RPC runs it
 * in a forked child, so a crash is a result of the call (crashed, signo) and
 * the RPC server stays alive.
 *
 * The arch-unknown syscall name is the crux of the bug: a rule that names
 * only syscalls the running architecture does not have. getppid is the
 * probe: the child calls it with the argument the rule checks (match) and
 * with an argument it does not (miss). A rule that is gated by syscall
 * number denies both; the leaking rule allows the match.
 */
#define TE_LGR_USER "RPC PROCD"

#include "te_config.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <libubox/blobmsg.h>

#include "te_defs.h"
#include "te_errno.h"
#include "rpc_server.h"
#include "agentlib.h"

/* jail/seccomp-oci.c of the two builds, renamed by harness/build-live.sh */
extern struct sock_fprog *procd_ts_parse_seccomp_vuln(
                                struct blob_attr *msg,
                                const char * const *extra_allow);
extern struct sock_fprog *procd_ts_parse_seccomp_fixed(
                                struct blob_attr *msg,
                                const char * const *extra_allow);

/* the debug level variable that jail/seccomp-oci.c reads */
int procd_ts_jail_debug;

typedef struct sock_fprog *(*parse_fn)(struct blob_attr *,
                                       const char * const *);

/* What the child reports to the RPC server through a pipe. */
typedef struct probe_report {
    int          parse_ok;
    unsigned int filter_len;
    int          probed;
    long         match;
    long         miss;
} probe_report;

#if defined(__x86_64__)
# define ARCH_NAME      "x86_64"
# define UNKNOWN_NAME   "socketcall"   /* no socketcall on x86_64 */
# define ARG_INDEX      0
# define ARG_MASKED     0
# define ARG_OP         "SCMP_CMP_EQ"
# define ARG_VAL        1
# define ARG_VAL2       0
# define PROBE_MATCH_A0 1              /* args[0] == 1 matches the rule */
# define PROBE_MATCH_A1 0
# define PROBE_MISS_A0  2
# define PROBE_MISS_A1  0
# define SUPPORTED      1
#elif defined(__aarch64__)
# define ARCH_NAME      "aarch64"
# define UNKNOWN_NAME   "open"         /* no open on aarch64, only openat */
# define ARG_INDEX      1
# define ARG_MASKED     1
# define ARG_OP         "SCMP_CMP_MASKED_EQ"
# define ARG_VAL        3              /* mask */
# define ARG_VAL2       0              /* value: args[1] & 3 == 0 */
# define PROBE_MATCH_A0 0
# define PROBE_MATCH_A1 0              /* args[1] == 0, 0 & 3 == 0 */
# define PROBE_MISS_A0  0
# define PROBE_MISS_A1  1              /* args[1] == 1, 1 & 3 != 0 */
# define SUPPORTED      1
#else
# define ARCH_NAME      "other"
# define SUPPORTED      0
#endif

#define GATED_NAME "dup3" /* a syscall present on x86_64 and aarch64 */

#if SUPPORTED
static void
add_names(struct blob_buf *b, const char *const *names)
{
    void *a = blobmsg_open_array(b, "names");
    for (; *names != NULL; names++)
        blobmsg_add_string(b, NULL, *names);
    blobmsg_close_array(b, a);
}

static void
add_arg(struct blob_buf *b)
{
    void *a = blobmsg_open_array(b, "args");
    void *t = blobmsg_open_table(b, NULL);
    blobmsg_add_u32(b, "index", ARG_INDEX);
    blobmsg_add_u64(b, "value", ARG_VAL);
    if (ARG_MASKED)
        blobmsg_add_u64(b, "valueTwo", ARG_VAL2);
    blobmsg_add_string(b, "op", ARG_OP);
    blobmsg_close_table(b, t);
    blobmsg_close_array(b, a);
}

/* A rule whose action, name set and args are chosen per scenario. */
static void
add_rule(struct blob_buf *b, const char *const *names, const char *action,
         int with_args)
{
    void *t = blobmsg_open_table(b, NULL);
    add_names(b, names);
    if (action != NULL)
        blobmsg_add_string(b, "action", action);
    if (with_args)
        add_arg(b);
    blobmsg_close_table(b, t);
}

static void
build_profile(struct blob_buf *b, const char *scenario)
{
    static const char *base[] = { "write", "exit_group", "exit", NULL };
    static const char *unknown[] = { UNKNOWN_NAME, NULL };
    static const char *gated[] = { GATED_NAME, NULL };
    static const char *getppid_only[] = { "getppid", NULL };
    void *s;

    blob_buf_init(b, 0);

    if (!strcmp(scenario, "default_only")) {
        blobmsg_add_string(b, "defaultAction", "SCMP_ACT_ALLOW");
        return;
    }

    blobmsg_add_string(b, "defaultAction", "SCMP_ACT_ERRNO");
    blobmsg_add_u32(b, "defaultErrnoRet", 1); /* EPERM */
    s = blobmsg_open_array(b, "syscalls");
    add_rule(b, base, "SCMP_ACT_ALLOW", 0);

    if (!strcmp(scenario, "bypass_args"))
        add_rule(b, unknown, "SCMP_ACT_ALLOW", 1);
    else if (!strcmp(scenario, "known_name"))
        add_rule(b, gated, "SCMP_ACT_ALLOW", 1);
    else if (!strcmp(scenario, "assert_abort"))
        add_rule(b, unknown, "SCMP_ACT_ERRNO", 0);
    else if (!strcmp(scenario, "no_action"))
        add_rule(b, getppid_only, NULL, 0);

    blobmsg_close_array(b, s);
}

static long
probe(long a0, long a1)
{
    long r = syscall(SYS_getppid, a0, a1, 0, 0, 0, 0);
    return r < 0 ? -errno : r;
}

/* Runs in the forked child: compile, install in a grandchild, probe. */
static void
probe_child(parse_fn parse, const char *scenario, int report_fd)
{
    struct blob_buf    b = {};
    struct sock_fprog *prog;
    probe_report       rep = { 0 };
    long               res[2];
    int                p[2];
    int                st;
    pid_t              pid;

    /* a crash here is expected: do not dump the core of the RPC server */
    setrlimit(RLIMIT_CORE, &(struct rlimit){ 0, 0 });
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

    build_profile(&b, scenario);
    prog = parse(b.head, NULL); /* may abort or crash on the unpatched build */
    if (prog != NULL)
    {
        rep.parse_ok = 1;
        rep.filter_len = prog->len;

        if (pipe(p) != 0)
            _exit(2);
        pid = fork();
        if (pid == 0)
        {
            close(p[0]);
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
                prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog) != 0)
                _exit(3);
            res[0] = probe(PROBE_MATCH_A0, PROBE_MATCH_A1);
            res[1] = probe(PROBE_MISS_A0, PROBE_MISS_A1);
            syscall(SYS_write, p[1], res, sizeof(res));
            syscall(SYS_exit_group, 0);
        }
        close(p[1]);
        if (read(p[0], res, sizeof(res)) == (ssize_t)sizeof(res))
        {
            rep.probed = 1;
            rep.match = res[0];
            rep.miss = res[1];
        }
        waitpid(pid, &st, 0);
    }

    if (write(report_fd, &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
        _exit(4);
    _exit(0);
}
#endif /* SUPPORTED */

static te_errno
procd_seccomp_probe(const char *build, const char *scenario,
                    tarpc_procd_seccomp_probe_out *out)
{
    out->arch = strdup(ARCH_NAME);
    if (out->arch == NULL)
        return TE_RC(TE_RPC, TE_ENOMEM);

#if SUPPORTED
    {
        probe_report rep = { 0 };
        parse_fn     parse;
        ssize_t      got;
        int          p[2];
        int          st = 0;
        pid_t        pid;

        if (strcmp(build, "vuln") == 0)
            parse = procd_ts_parse_seccomp_vuln;
        else if (strcmp(build, "fixed") == 0)
            parse = procd_ts_parse_seccomp_fixed;
        else
            return TE_RC(TE_RPC, TE_EINVAL);

        if (pipe(p) != 0)
            return TE_OS_RC(TE_RPC, errno);
        pid = fork();
        if (pid < 0)
        {
            close(p[0]);
            close(p[1]);
            return TE_OS_RC(TE_RPC, errno);
        }
        if (pid == 0)
        {
            close(p[0]);
            probe_child(parse, scenario, p[1]);
            _exit(5);
        }
        close(p[1]);
        do {
            got = read(p[0], &rep, sizeof(rep));
        } while (got < 0 && errno == EINTR);
        close(p[0]);
        /* the RPC server reaps its children itself: ask it for the status */
        if (ta_waitpid(pid, &st, 0) < 0)
            st = 0;

        if (got != (ssize_t)sizeof(rep))
        {
            /* the generator killed the child before it could report */
            out->crashed = true;
            out->signo = WIFSIGNALED(st) ? WTERMSIG(st) : 0;
            return 0;
        }
        out->parse_ok = (rep.parse_ok != 0);
        out->filter_len = rep.filter_len;
        out->probed = (rep.probed != 0);
        out->match_allowed = (rep.probed && rep.match > 0);
        out->miss_denied = (rep.probed && rep.miss < 0);
    }
#else
    UNUSED(build);
    UNUSED(scenario);
    out->unsupported = true;
#endif
    return 0;
}

TARPC_FUNC_STATIC(procd_seccomp_probe, {},
{
    MAKE_CALL(out->retval = func(in->build, in->scenario, out));
    out->common.errno_changed = false;
})
