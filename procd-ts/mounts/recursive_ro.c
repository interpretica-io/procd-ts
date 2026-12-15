/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Run the real ujail over an OCI bundle with a recursive read-only
 *        bind (rbind + ro) whose source carries a nested mount. The
 *        container tries to write into the nested mount. A recursive
 *        read-only covers the whole subtree, so the write must fail. Runs on
 *        the patched build and on the unpatched build, the known-bad control.
 *
 * The unpatched build only marks the top mount read-only and leaves the
 * nested mount writable. The patched build applies the read-only attribute
 * recursively.
 */
#define TE_TEST_NAME "mounts/recursive_ro"
#include <stdlib.h>
#include <string.h>
#include "te_config.h"
#include "tapi_test.h"
#include "te_mi_log.h"
#include "tapi_rpc_unistd.h"
#include "procd_ts.h"

#define JAIL_CMD \
    "if /bin/busybox touch /data/sub/x 2>/dev/null; " \
    "then echo PROCDTS_SUB=ok; else echo PROCDTS_SUB=fail; fi; " \
    "if /bin/busybox touch /data/top 2>/dev/null; " \
    "then echo PROCDTS_TOP=ok; else echo PROCDTS_TOP=fail; fi"

int
main(int argc, char **argv)
{
    const char      *build;
    procd_ts_ctx     ctx = {.factory = NULL};
    procd_ts_bundle  bundle = {.work = ""};
    te_string        log = TE_STRING_INIT;
    te_string        mount = TE_STRING_INIT;
    char             src[512];
    char             sub[640] = "";
    char             path[512];
    int              code = -1;
    te_bool          mounted = FALSE;
    int              sub_write;
    int              top_write;

    TEST_START;
    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);
    if (strcmp(build, "fixed") != 0 && strcmp(build, "vuln") != 0)
        TEST_FAIL("unknown build '%s'", build);

    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    TEST_STEP("Build the OCI bundle: a bind source with a nested tmpfs");
    CHECK_RC(procd_ts_bundle_create(&ctx, "rro", &bundle));
    TE_SPRINTF(path, "%s/data", bundle.rootfs);
    rpc_mkdirp(ctx.rpcs, path, 0755);
    TE_SPRINTF(src, "%s/src", bundle.work);
    TE_SPRINTF(sub, "%s/sub", src);
    rpc_mkdirp(ctx.rpcs, sub, 0755);
    CHECK_RC(procd_ts_run(&ctx, &code, NULL, "/bin/mount", "-t", "tmpfs",
                          "tmpfs", sub, NULL));
    if (code != 0)
        TEST_FAIL("cannot mount a tmpfs on %s", sub);
    mounted = TRUE;
    te_string_append(&mount,
                     "{\"destination\":\"/data\",\"type\":\"bind\","
                     "\"source\":\"%s\","
                     "\"options\":[\"rbind\",\"ro\"]}", src);
    CHECK_RC(procd_ts_bundle_config(&ctx, &bundle, JAIL_CMD, mount.ptr));

    TEST_STEP("Run ujail (%s) over the bundle", build);
    CHECK_RC(procd_ts_container_run(&ctx, build, &bundle, "PROCDTS_TOP=",
                                    10000, &log));
    if (log.ptr == NULL || strstr(log.ptr, "PROCDTS_TOP=") == NULL)
        TEST_FAIL("the container did not run; ujail could not bring up the "
                  "bundle (see the ujail output)");
    sub_write = (strstr(log.ptr, "PROCDTS_SUB=ok") != NULL);
    top_write = (strstr(log.ptr, "PROCDTS_TOP=ok") != NULL);

    TEST_STEP("Chart the outcome");
    procd_ts_chart_point("procd-mounts", TE_MI_MEAS_UNITLESS_VALUE,
                         "sub_write",
                         "Container wrote into a mount nested in a read-only "
                         "bind (1 = yes)",
                         sub_write, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert the result");
    if (top_write)
        TEST_VERDICT("the top of the read-only bind was writable");
    if (sub_write)
        TEST_VERDICT("a mount nested in a recursive read-only bind stayed "
                     "writable inside the jail");

    TEST_SUCCESS;

cleanup:
    if (mounted)
        (void)procd_ts_run(&ctx, NULL, NULL, "/bin/umount", sub, NULL);
    procd_ts_bundle_destroy(&ctx, &bundle);
    te_string_free(&mount);
    te_string_free(&log);
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
