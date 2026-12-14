/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Mounts group prologue: check the ujail builds and the ubus runtime,
 *        and password-less sudo for the mount namespace.
 */
#define TE_TEST_NAME "mounts/prologue"
#include <stdlib.h>
#include <unistd.h>
#include "te_config.h"
#include "tapi_test.h"
#include "procd_ts.h"

int
main(int argc, char **argv)
{
    const char *build = getenv("PROCD_TS_BUILD");
    const char *names[] = { "ujail.vuln", "ujail.fixed", "ubusd", "ubus" };
    char        base[256];
    char        path[384];
    size_t      i;

    TEST_START;
    TEST_STEP("Check the ujail builds and the ubus runtime");
    if (build != NULL && build[0] != '\0')
        TE_SPRINTF(base, "%s", build);
    else
        TE_SPRINTF(base, "%s/aob/procd-ts/live", getenv("HOME") ?: "/root");
    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        TE_SPRINTF(path, "%s/%s", base, names[i]);
        if (access(path, X_OK) != 0)
            TEST_SKIP("%s is missing: build it with harness/build-live.sh", path);
    }

    TEST_STEP("Check password-less sudo for the mount namespace");
    if (system("sudo -n true >/dev/null 2>&1") != 0)
        TEST_SKIP("password-less sudo is not available");

    TEST_SUCCESS;

cleanup:
    TEST_END;
}
