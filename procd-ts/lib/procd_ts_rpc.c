/** @file
 * @brief procd-ts: client side of the suite's agent RPC
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "PROCD TS RPC"

#include "te_config.h"
#include <string.h>
#include "te_defs.h"
#include "te_errno.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_rpc_internal.h"
#include "tarpc.h"
#include "procd_ts.h"

te_errno
rpc_procd_seccomp_probe(rcf_rpc_server *rpcs, const char *build,
                        const char *scenario, procd_ts_seccomp_res *res)
{
    tarpc_procd_seccomp_probe_in  in;
    tarpc_procd_seccomp_probe_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    memset(res, 0, sizeof(*res));

    in.build = (char *)build;
    in.scenario = (char *)scenario;

    rcf_rpc_call(rpcs, "procd_seccomp_probe", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(procd_seccomp_probe, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, procd_seccomp_probe, "%s, %s",
                 "%r arch=%s unsupported=%d crashed=%d signo=%d parse_ok=%d "
                 "filter_len=%u probed=%d match_allowed=%d miss_denied=%d",
                 build, scenario, out.retval, out.arch != NULL ? out.arch : "",
                 out.unsupported, out.crashed, out.signo, out.parse_ok,
                 out.filter_len, out.probed, out.match_allowed,
                 out.miss_denied);

    res->unsupported = out.unsupported;
    res->crashed = out.crashed;
    res->signo = out.signo;
    res->parse_ok = out.parse_ok;
    res->filter_len = out.filter_len;
    res->probed = out.probed;
    res->match_allowed = out.match_allowed;
    res->miss_denied = out.miss_denied;
    te_strlcpy(res->arch, out.arch != NULL ? out.arch : "",
               sizeof(res->arch));

    RETVAL_TE_ERRNO(procd_seccomp_probe, out.retval);
}
