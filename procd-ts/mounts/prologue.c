/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Mounts group prologue: check on the agent that the builds are in place.
 */
#define TE_TEST_NAME "mounts/prologue"
#include <stdlib.h>
#include "te_config.h"
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "procd_ts.h"

int
main(int argc, char **argv)
{
    const char   *names[] = { "ujail.vuln", "ujail.fixed", "ubusd", "ubus" };
    procd_ts_ctx  ctx = {.factory = NULL};
    char          path[384];
    size_t        i;
    int           code = -1;

    TEST_START;
    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    TEST_STEP("Check the binaries on the agent");
    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        procd_ts_bin(&ctx, names[i], path, sizeof(path));
        RPC_AWAIT_ERROR(ctx.rpcs);
        if (rpc_access(ctx.rpcs, path, RPC_X_OK) != 0)
            TEST_SKIP("%s is missing: build it with harness/build-live.sh",
                      path);
    }

    TEST_STEP("Check that the agent runs as root");
    if (rpc_geteuid(ctx.rpcs) != 0)
        TEST_SKIP("the Test Agent does not run as root (TE_IUT_TA_SUDO)");

    TEST_STEP("Check that busybox is static: the container root has no libc");
    CHECK_RC(procd_ts_run(&ctx, &code, NULL, "/usr/bin/ldd",
                          PROCD_TS_BUSYBOX, NULL));
    if (code == 0)
        TEST_SKIP("%s is dynamically linked: install a static busybox",
                  PROCD_TS_BUSYBOX);

    TEST_SUCCESS;

cleanup:
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
