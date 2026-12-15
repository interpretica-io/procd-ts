/* Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief RPC of the procd-ts agent library
 *
 * Add this file to the rpcxdr definitions of the engine platform and of the
 * agent platform (see conf/builder.conf).
 */

/* procd_seccomp_probe(): compile one OCI seccomp profile with ujail's
 * generator on the agent, install the filter and probe it. */
struct tarpc_procd_seccomp_probe_in {
    struct tarpc_in_arg common;

    string          build<>;     /* "vuln" or "fixed" generator */
    string          scenario<>;  /* profile to build */
};

struct tarpc_procd_seccomp_probe_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_bool      unsupported;   /* no arch-unknown name for this arch */
    tarpc_bool      crashed;       /* the generator killed its process */
    tarpc_int       signo;         /* the signal, when crashed */
    tarpc_bool      parse_ok;      /* the generator returned a filter */
    tarpc_uint      filter_len;    /* filter length in instructions */
    tarpc_bool      probed;        /* the filter was installed and probed */
    tarpc_bool      match_allowed; /* probe with the matching argument ran */
    tarpc_bool      miss_denied;   /* probe with another argument was denied */
    string          arch<>;
};

program procd
{
    version ver0
    {
        RPC_DEF(procd_seccomp_probe)
    } = 1;
} = 52;
