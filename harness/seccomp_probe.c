/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * procd-ts seccomp probe harness.
 *
 * Build one OCI seccomp profile for a named scenario, compile it with
 * ujail's own parseOCIlinuxseccomp(), install it with the real seccomp()
 * syscall in a child, and probe it. Print the result as key=value lines.
 * The caller links this against one copy of jail/seccomp-oci.c (the vuln
 * build or the fixed build), so the behaviour under test is the real
 * generator, not a model of it.
 *
 * The arch-unknown syscall name is the crux of the bug: a rule that names
 * only syscalls the running architecture does not have. We pick it at
 * compile time. getppid is the probe: we call it with the argument the
 * rule checks (match) and with an argument it does not (nomatch). A rule
 * that is gated by syscall number denies both; the leaking rule allows the
 * match.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <libubox/blobmsg.h>
#include "seccomp-oci.h"

int debug;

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

int
main(int argc, char **argv)
{
    const char     *scenario = argc > 1 ? argv[1] : "bypass_args";
    struct blob_buf b = {};
    struct sock_fprog *prog;
    int             p[2], st;
    long            res[3];
    pid_t           pid;

    setbuf(stdout, NULL); /* keep output if the generator crashes */
    printf("scenario=%s\narch=%s\n", scenario, ARCH_NAME);

    build_profile(&b, scenario);
    prog = parseOCIlinuxseccomp(b.head, NULL); /* may abort/segv on vuln */
    if (prog == NULL) {
        printf("parse=fail\ndone=1\n");
        return 0;
    }
    printf("parse=ok\nfilter_len=%u\n", prog->len);
    fflush(stdout);

    if (pipe(p) != 0)
        return 2;
    pid = fork();
    if (pid == 0) {
        close(p[0]);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, prog) != 0)
            _exit(3);
        res[0] = probe(PROBE_MATCH_A0, PROBE_MATCH_A1);
        res[1] = probe(PROBE_MISS_A0, PROBE_MISS_A1);
        res[2] = 0;
        syscall(SYS_write, p[1], res, sizeof(res));
        syscall(SYS_exit_group, 0);
    }
    close(p[1]);
    if (read(p[0], res, sizeof(res)) != (ssize_t)sizeof(res))
        res[0] = res[1] = -9999;
    waitpid(pid, &st, 0);

    printf("leaked_allowed=%d\n", res[0] > 0 ? 1 : 0);
    printf("control_denied=%d\n", res[1] < 0 ? 1 : 0);
    printf("default_allows=%d\n", res[0] > 0 ? 1 : 0);
    printf("done=1\n");
    return 0;
}
#else /* !SUPPORTED */
int
main(int argc, char **argv)
{
    printf("scenario=%s\narch=%s\nunsupported=1\ndone=1\n",
           argc > 1 ? argv[1] : "", ARCH_NAME);
    return 0;
}
#endif
