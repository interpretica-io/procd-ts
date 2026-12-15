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
#include "tapi_rpc_unistd.h"
#include "procd_ts.h"

#define JAIL_CMD \
    "/bin/busybox grep ' /data ' /proc/self/mountinfo; " \
    "if /bin/busybox touch /data/written 2>/dev/null; " \
    "then echo PROCDTS_WRITE=ok; else echo PROCDTS_WRITE=fail; fi"

/* Copy the mount options (6th mountinfo field) of the /data line. */
static void
data_mount_opts(const char *log, char *buf, size_t size)
{
    const char *line = strstr(log, " /data ");
    const char *end;
    size_t      len;

    te_strlcpy(buf, "none", size);
    if (line == NULL)
        return;
    line += strlen(" /data ");
    end = line + strcspn(line, " \n");
    len = end - line;
    if (len == 0 || len >= size)
        return;
    memcpy(buf, line, len);
    buf[len] = '\0';
}

int
main(int argc, char **argv)
{
    const char      *build;
    const char      *mcase;
    const char      *options;
    procd_ts_ctx     ctx = {.factory = NULL};
    procd_ts_bundle  bundle = {.work = ""};
    te_string        log = TE_STRING_INIT;
    te_string        mount = TE_STRING_INIT;
    char             path[512];
    char             opts[64] = "";
    int              host_write;

    TEST_START;
    TEST_STEP("Parse parameters");
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(mcase);
    if (strcmp(build, "fixed") != 0 && strcmp(build, "vuln") != 0)
        TEST_FAIL("unknown build '%s'", build);

    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    if (strcmp(mcase, "flags_last") == 0)
        options = "[\"ro\",\"nosuid\",\"nodev\",\"noexec\",\"bind\"]";
    else if (strcmp(mcase, "flags_first") == 0)
        options = "[\"bind\",\"ro\",\"nosuid\",\"nodev\",\"noexec\"]";
    else
        TEST_FAIL("unknown case '%s'", mcase);

    TEST_STEP("Build the OCI bundle with a %s bind mount", mcase);
    CHECK_RC(procd_ts_bundle_create(&ctx, "bind", &bundle));
    TE_SPRINTF(path, "%s/data", bundle.rootfs);
    rpc_mkdirp(ctx.rpcs, path, 0755);
    TE_SPRINTF(path, "%s/hostdata", bundle.work);
    rpc_mkdirp(ctx.rpcs, path, 0755);
    te_string_append(&mount,
                     "{\"destination\":\"/data\",\"type\":\"bind\","
                     "\"source\":\"%s\",\"options\":%s}", path, options);
    CHECK_RC(procd_ts_bundle_config(&ctx, &bundle, JAIL_CMD, mount.ptr));

    TEST_STEP("Run ujail (%s) over the bundle", build);
    CHECK_RC(procd_ts_container_run(&ctx, build, &bundle, "PROCDTS_WRITE=",
                                    10000, &log));
    if (log.ptr == NULL || strstr(log.ptr, "PROCDTS_WRITE=") == NULL)
        TEST_FAIL("the container did not run; ujail could not bring up the "
                  "bundle (see the ujail output)");
    host_write = (strstr(log.ptr, "PROCDTS_WRITE=ok") != NULL);
    data_mount_opts(log.ptr, opts, sizeof(opts));

    TEST_STEP("Chart the outcome");
    procd_ts_chart_point("procd-mounts", TE_MI_MEAS_UNITLESS_VALUE,
                         "host_write",
                         "Container wrote into a read-only host bind (1 = yes)",
                         host_write, TE_MI_MEAS_MULTIPLIER_PLAIN);

    TEST_STEP("Assert the result");
    RING("mount options reported by the container: %s", opts);
    if (host_write)
        TEST_VERDICT("the bind option dropped the requested read-only flag; "
                     "the container wrote into the host directory");
    if (strstr(opts, "ro") == NULL)
        TEST_VERDICT("the bind mount is not read-only");

    TEST_SUCCESS;

cleanup:
    procd_ts_bundle_destroy(&ctx, &bundle);
    te_string_free(&mount);
    te_string_free(&log);
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
