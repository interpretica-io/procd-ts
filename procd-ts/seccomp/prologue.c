/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Seccomp group prologue: check that the agent carries the seccomp
 *        probe RPC and that it works on a plain profile.
 */
#define TE_TEST_NAME "seccomp/prologue"
#include <stdlib.h>
#include "te_config.h"
#include "tapi_test.h"
#include "procd_ts.h"

int
main(int argc, char **argv)
{
    procd_ts_ctx          ctx = {.factory = NULL};
    procd_ts_seccomp_res  res;

    TEST_START;
    TEST_STEP("Initialise the agent context");
    CHECK_RC(procd_ts_ctx_init(&ctx));

    TEST_STEP("Probe a known-name profile with the patched generator");
    CHECK_RC(rpc_procd_seccomp_probe(ctx.rpcs, "fixed", "known_name", &res));
    if (res.unsupported)
        TEST_SKIP("the seccomp probe does not support %s", res.arch);
    if (res.crashed || !res.parse_ok || !res.probed)
        TEST_FAIL("the seccomp probe does not work on the agent");

    TEST_SUCCESS;

cleanup:
    procd_ts_ctx_fini(&ctx);
    TEST_END;
}
