/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Run the real ujail over an OCI bundle and check that a bind mount
 *        keeps the flags requested before the bind option. The container
 *        tries to write into a host directory that the options asked to be
 *        read-only. Runs on the patched build and on the unpatched build,
 *        the known-bad control.
 *
 * Cases:
 *  - flags_last:  options ["ro","nosuid","nodev","noexec","bind"]. The
 *                 unpatched parser sets the flags to MS_BIND when it reads
 *                 bind, dropping the read-only, nosuid, nodev and noexec set
 *                 before it. The mount becomes writable.
 *  - flags_first: options ["bind","ro","nosuid","nodev","noexec"]. The
 *                 control: the flags come after bind, so both builds keep
 *                 them.
 */
#define TE_TEST_NAME "mounts/bind_flags"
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
    const char   *mcase;
    procd_ts_ctx  ctx = {.factory = NULL};
    te_string     out = TE_STRING_INIT;
    char          opts[64] = "";
    int           code = -1;
    long          ran = 0, host_write = 0;

    TEST_START;
    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(mcase);
    if (strcmp(build, "fixed") != 0 && strcmp(build, "vuln") != 0)
        TEST_FAIL("unknown build '%s'", build);

    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    TEST_STEP("Run ujail (%s) over a bundle with a %s bind mount", build, mcase);
    CHECK_RC(procd_ts_run_case(&ctx, "mounts-case.sh", build, mcase,
                               &code, &out));
    RING("harness output:\n%s", out.ptr);

    if (!procd_ts_kv_int(out.ptr, "ran", &ran) || ran != 1)
        TEST_FAIL("the container did not run; ujail could not bring up the "
                  "bundle (see the harness output)");
    (void)procd_ts_kv_int(out.ptr, "host_write", &host_write);
    (void)procd_ts_kv_str(out.ptr, "mount_opts", opts, sizeof(opts));

    TEST_STEP("Chart the outcome");
    procd_ts_chart_point("procd-mounts", TE_MI_MEAS_UNITLESS_VALUE,
                         "host_write",
                         "Container wrote into a read-only host bind (1 = yes)",
                         host_write, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert the result");
    RING("mount options reported by the container: %s", opts);
    if (host_write == 1)
        TEST_VERDICT("the bind option dropped the requested read-only flag; "
                     "the container wrote into the host directory");
    if (strstr(opts, "ro") == NULL)
        TEST_VERDICT("the bind mount is not read-only");

    TEST_SUCCESS;

cleanup:
    te_string_free(&out);
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
