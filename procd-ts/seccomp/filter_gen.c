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
    const char           *build;
    const char           *scenario;
    procd_ts_ctx          ctx = {.factory = NULL};
    procd_ts_seccomp_res  res;
    te_bool               crashed;
    te_bool               leaked;

    TEST_START;
    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(scenario);
    if (strcmp(build, "fixed") != 0 && strcmp(build, "vuln") != 0)
        TEST_FAIL("unknown build '%s'", build);

    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    TEST_STEP("Compile the '%s' profile with the %s generator on the agent",
              scenario, build);
    CHECK_RC(rpc_procd_seccomp_probe(ctx.rpcs, build, scenario, &res));
    if (res.unsupported)
        TEST_SKIP("the seccomp probe has no arch-unknown syscall for %s",
                  res.arch);

    crashed = res.crashed;
    leaked = res.match_allowed;
    if (crashed)
        RING("the generator process died with signal %d", res.signo);
    else if (res.parse_ok && !res.probed)
        TEST_FAIL("the filter was compiled but could not be installed");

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
        if (!res.miss_denied)
            TEST_FAIL("the control syscall was not denied; the probe "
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
        if (res.parse_ok)
            TEST_VERDICT("the seccomp generator accepted a rule without an "
                         "action");
    }
    else if (strcmp(scenario, "default_only") == 0)
    {
        if (crashed)
            TEST_VERDICT("the seccomp generator crashed on a default-only "
                         "profile");
        if (!res.parse_ok)
            TEST_VERDICT("the seccomp generator rejected a valid default-only "
                         "profile");
        if (!res.match_allowed)
            TEST_VERDICT("the default-only profile did not apply its default "
                         "action");
    }
    else
    {
        TEST_FAIL("unknown scenario '%s'", scenario);
    }

    TEST_SUCCESS;

cleanup:
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
