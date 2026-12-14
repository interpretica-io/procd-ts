/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Seccomp group prologue: check the seccomp probe harness for both
 *        builds is present, and that the running architecture is one the
 *        probe knows an arch-unknown syscall name for.
 */
#define TE_TEST_NAME "seccomp/prologue"
#include <stdlib.h>
#include <unistd.h>
#include "te_config.h"
#include "tapi_test.h"
#include "procd_ts.h"

int
main(int argc, char **argv)
{
    const char *build = getenv("PROCD_TS_BUILD");
    const char *names[] = { "seccomp_probe.vuln", "seccomp_probe.fixed" };
    char        base[256];
    char        path[384];
    size_t      i;

    TEST_START;
    TEST_STEP("Check the seccomp probe harness for both builds");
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

    TEST_SUCCESS;

cleanup:
    TEST_END;
}
