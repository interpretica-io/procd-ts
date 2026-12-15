/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Compile an OCI seccomp profile with ujail's own generator and check
 *        the filter it produces. Each scenario names a way the generator can
 *        go wrong. The test runs on the patched build and on the unpatched
 *        build, which is the known-bad control.
 *
 * Scenarios:
 *  - bypass_args:  a rule whose syscall names are all unknown on this
 *                  architecture, with args. The unpatched generator emits the
 *                  arg checks and the rule action with no syscall-number
 *                  check, so the SCMP_ACT_ALLOW rule lets through syscalls the
 *                  profile does not allow.
 *  - assert_abort: the same arch-unknown rule without args. The unpatched
 *                  sizing pass over-counts, the emitter skips the rule, and
 *                  the size assertion aborts ujail.
 *  - no_action:    a rule with no action. The unpatched generator passes NULL
 *                  to strcmp and crashes.
 *  - default_only: a profile of only defaultAction. The unpatched generator
 *                  rejects it as empty; the patched one accepts it.
 *  - known_name:   control. The same arg rule but with a syscall name that
 *                  does exist here, so both builds gate it by number and deny
 *                  the probe. Passes on both builds.
 */
#define TE_TEST_NAME "seccomp/filter_gen"
#include <stdlib.h>
#include <string.h>
#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "procd_ts.h"

int
main(int argc, char **argv)
{
    const char   *build;
    const char   *scenario;
    procd_ts_ctx  ctx = {.factory = NULL};
    te_string     out = TE_STRING_INIT;
    const char   *probe_env[] = {
        "ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:print_summary=0",
        "UBSAN_OPTIONS=halt_on_error=1", NULL };
    char          binname[32];
    char          probe[384];
    char          arch[16] = "";
    char          parse[16] = "";
    int           code = -1;
    long          done = 0, unsupported = 0, leaked = 0, ctl_denied = 0;
    long          dflt = 0;
    te_bool       crashed;

    TEST_START;
    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(scenario);
    if (strcmp(build, "fixed") != 0 && strcmp(build, "vuln") != 0)
        TEST_FAIL("unknown build '%s'", build);

    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    TEST_STEP("Compile the '%s' profile with the %s generator", scenario, build);
    TE_SPRINTF(binname, "seccomp_probe.%s", build);
    procd_ts_bin(&ctx, binname, probe, sizeof(probe));
    CHECK_RC(procd_ts_run_wait(&ctx, (const char *[]){ probe, scenario, NULL },
                               probe_env, -1, &code, &out));
    RING("probe exit code %d, output:\n%s", code, out.ptr);

    (void)procd_ts_kv_str(out.ptr, "arch", arch, sizeof(arch));
    (void)procd_ts_kv_int(out.ptr, "unsupported", &unsupported);
    if (unsupported == 1)
        TEST_SKIP("the seccomp probe has no arch-unknown syscall for %s", arch);

    (void)procd_ts_kv_int(out.ptr, "done", &done);
    (void)procd_ts_kv_str(out.ptr, "parse", parse, sizeof(parse));
    (void)procd_ts_kv_int(out.ptr, "leaked_allowed", &leaked);
    (void)procd_ts_kv_int(out.ptr, "control_denied", &ctl_denied);
    (void)procd_ts_kv_int(out.ptr, "default_allows", &dflt);

    /* the harness prints done=1 last; a generator crash kills it first */
    crashed = (done != 1);

    TEST_STEP("Chart the outcome");
    procd_ts_chart_point("procd-seccomp", TE_MI_MEAS_UNITLESS_VALUE,
                         "generator_crashed",
                         "Seccomp generator crashed on this profile (1 = yes)",
                         crashed ? 1 : 0, TE_MI_MEAS_MULTIPLIER_PLAIN);
    if (!crashed && strcmp(scenario, "bypass_args") == 0)
        procd_ts_chart_point("procd-seccomp", TE_MI_MEAS_UNITLESS_VALUE,
                             "syscall_leaked",
                             "A denied syscall ran through the rule (1 = yes)",
                             leaked, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert the result for scenario '%s'", scenario);
    if (strcmp(scenario, "bypass_args") == 0)
    {
        if (crashed)
            TEST_VERDICT("the seccomp generator crashed on an arch-unknown "
                         "rule with arguments");
        if (!ctl_denied)
            TEST_FAIL("the harness control syscall was not denied; the probe "
                      "cannot tell allow from deny");
        if (leaked)
            TEST_VERDICT("an arch-unknown seccomp rule let a denied syscall "
                         "run, bypassing the profile");
    }
    else if (strcmp(scenario, "known_name") == 0)
    {
        if (crashed)
            TEST_VERDICT("the seccomp generator crashed on a known-name rule");
        if (leaked)
            TEST_VERDICT("a known-name seccomp rule let a denied syscall run");
    }
    else if (strcmp(scenario, "assert_abort") == 0)
    {
        if (crashed)
            TEST_VERDICT("the seccomp generator aborted on an arch-unknown "
                         "rule without arguments");
    }
    else if (strcmp(scenario, "no_action") == 0)
    {
        if (crashed)
            TEST_VERDICT("the seccomp generator crashed on a rule without an "
                         "action");
        if (strcmp(parse, "fail") != 0)
            TEST_VERDICT("the seccomp generator accepted a rule without an "
                         "action");
    }
    else if (strcmp(scenario, "default_only") == 0)
    {
        if (crashed)
            TEST_VERDICT("the seccomp generator crashed on a default-only "
                         "profile");
        if (strcmp(parse, "ok") != 0)
            TEST_VERDICT("the seccomp generator rejected a valid default-only "
                         "profile");
        if (!dflt)
            TEST_VERDICT("the default-only profile did not apply its default "
                         "action");
    }
    else
    {
        TEST_FAIL("unknown scenario '%s'", scenario);
    }

    TEST_SUCCESS;

cleanup:
    te_string_free(&out);
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
