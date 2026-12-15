/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Run the real ujail over an OCI bundle whose container root holds a
 *        symlink to a host directory. A bind mount destination goes through
 *        that symlink. ujail must create the mount target inside the jail,
 *        not at the host target of the symlink. Runs on the patched build
 *        and on the unpatched build, the known-bad control.
 *
 * The unpatched build makes the target with mkdir_p, which follows the
 * symlink and creates root owned directories on the host. The patched build
 * creates the target below the jail root with RESOLVE_IN_ROOT.
 */
#define TE_TEST_NAME "mounts/symlink_target"
#include <stdlib.h>
#include <string.h>
#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "tapi_rpc_unistd.h"
#include "procd_ts.h"

int
main(int argc, char **argv)
{
    const char      *build;
    const char      *link;
    bool             inside;
    bool             seen;
    procd_ts_ctx     ctx = {.factory = NULL};
    procd_ts_bundle  bundle = {.work = ""};
    te_string        log = TE_STRING_INIT;
    te_string        mount = TE_STRING_INIT;
    char             mark[512];
    char             path[640];
    int              escaped;

    TEST_START;
    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);
    if (strcmp(build, "fixed") != 0 && strcmp(build, "vuln") != 0)
        TEST_FAIL("unknown build '%s'", build);
    TEST_GET_STRING_PARAM(link);
    if (strcmp(link, "host") != 0 && strcmp(link, "inside") != 0)
        TEST_FAIL("unknown link '%s'", link);
    inside = (strcmp(link, "inside") == 0);

    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    TEST_STEP("Build the OCI bundle: rootfs/opt is a symlink (%s)", link);
    CHECK_RC(procd_ts_bundle_create(&ctx, "sym", &bundle));
    TE_SPRINTF(mark, "%s/hostmark", bundle.work);
    rpc_mkdirp(ctx.rpcs, mark, 0755);
    TE_SPRINTF(path, "%s/opt", bundle.rootfs);
    if (inside)
    {
        char real[640];

        /* an absolute link: it names a directory of the container root */
        TE_SPRINTF(real, "%s/real", bundle.rootfs);
        rpc_mkdirp(ctx.rpcs, real, 0755);
        rpc_symlink(ctx.rpcs, "/real", path);
    }
    else
    {
        rpc_symlink(ctx.rpcs, mark, path);
    }
    TE_SPRINTF(path, "%s/src/seen", bundle.work);
    rpc_mkdirp(ctx.rpcs, path, 0755);
    TE_SPRINTF(path, "%s/src", bundle.work);
    te_string_append(&mount,
                     "{\"destination\":\"/opt/app/data\",\"type\":\"bind\","
                     "\"source\":\"%s\",\"options\":[\"bind\"]}", path);
    CHECK_RC(procd_ts_bundle_config(&ctx, &bundle,
                                    "[ -d /opt/app/data/seen ] && "
                                    "echo PROCDTS_RAN=seen || "
                                    "echo PROCDTS_RAN=missing",
                                    mount.ptr));

    TEST_STEP("Run ujail (%s) over the bundle", build);
    CHECK_RC(procd_ts_container_run(&ctx, build, &bundle, "PROCDTS_RAN=",
                                    4000, &log));

    TEST_STEP("Check the host target of the symlink on the agent");
    TE_SPRINTF(path, "%s/app", mark);
    RPC_AWAIT_ERROR(ctx.rpcs);
    escaped = (rpc_access(ctx.rpcs, path, RPC_F_OK) == 0);

    seen = (log.ptr != NULL && strstr(log.ptr, "PROCDTS_RAN=seen") != NULL);
    RING("the container %s the mount through the symlink",
         seen ? "saw" : "did not see");

    TEST_STEP("Chart the outcome");
    procd_ts_chart_point("procd-mounts", TE_MI_MEAS_UNITLESS_VALUE,
                         "host_escape",
                         "ujail created a mount target outside the jail "
                         "(1 = yes)",
                         escaped, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert the result");
    if (escaped)
        TEST_VERDICT("ujail followed a symlink in the container root and "
                     "created the mount target on the host");
    if (inside && !seen)
        TEST_VERDICT("a mount through a symlink that stays in the container "
                     "root did not appear in the container");

    TEST_SUCCESS;

cleanup:
    procd_ts_bundle_destroy(&ctx, &bundle);
    te_string_free(&mount);
    te_string_free(&log);
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
