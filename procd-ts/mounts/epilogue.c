/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Mounts group epilogue.
 */
#define TE_TEST_NAME "mounts/epilogue"
#include "te_config.h"
#include "tapi_test.h"

int
main(int argc, char **argv)
{
    TEST_START;
    TEST_STEP("Finish the mounts group");
    TEST_SUCCESS;

cleanup:
    TEST_END;
}
