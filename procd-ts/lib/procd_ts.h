/** @file
 * @brief procd-ts shared helpers
 *
 * Helpers shared by every procd-ts group. A test is a pure TE orchestrator:
 * the Tester runs it on the agent, and it drives a harness script through
 * tapi_job (the agent acts, the test only drives). The script runs a
 * sanitiser-instrumented OpenWrt ujail or its seccomp and mount parsers and
 * prints key=value results. The test parses them, asserts on them, and turns
 * the numbers into native TE MI line-graphs.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#ifndef __PROCD_TS_H__
#define __PROCD_TS_H__
#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "te_mi_log.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#ifdef __cplusplus
extern "C" {
#endif
/** Per-test context: the agent, its RPC server and job factory. */
typedef struct procd_ts_ctx {
    char                 ta[RCF_MAX_NAME];  /**< resolved Test Agent name       */
    rcf_rpc_server      *rpcs;              /**< RPC server on the agent        */
    tapi_job_factory_t  *factory;           /**< job factory over @c rpcs       */
    char                 build[256];        /**< dir with the fuzzer binaries   */
} procd_ts_ctx;
/** Resolve the localhost Test Agent, create an RPC server and a job factory. */
extern te_errno procd_ts_ctx_init(procd_ts_ctx *ctx);
/** Release the RPC server and job factory. */
extern void procd_ts_ctx_fini(procd_ts_ctx *ctx);
/** Absolute path of binary @p name in the build dir, into @p buf. */
extern void procd_ts_bin(const procd_ts_ctx *ctx, const char *name,
                          char *buf, size_t size);
/** Build an environment vector that makes ASan abort (non-zero exit) on the
 *  first report, into env[0..1]. */
extern void procd_ts_env(const procd_ts_ctx *ctx, char *buf, size_t size,
                          const char *env[2]);
/**
 * Run a program on the agent to completion.
 *
 * @param ctx         context
 * @param argv        NULL-terminated argv (argv[0] is the program path)
 * @param env         NULL-terminated environment, or NULL
 * @param timeout_ms  wait timeout (< 0 => a generous default)
 * @param exit_code   filled with the exit code (-1 if signalled/unknown)
 * @param output      combined stdout+stderr, appended (caller inits/frees)
 */
extern te_errno procd_ts_run_wait(procd_ts_ctx *ctx, const char *const argv[],
                                   const char *const env[], int timeout_ms,
                                   int *exit_code, te_string *output);
/**
 * Emit a single-point MI line-graph for one value, using the measurement's
 * sequence number as the X axis (TE_MI_GRAPH_AUTO_SEQNO).
 */
extern void procd_ts_chart_point(const char *tool, te_mi_meas_type type,
                                  const char *name, const char *title,
                                  double value,
                                  te_mi_meas_multiplier multiplier);
/**
 * Run harness script @p script (a file in the harness directory, taken from
 * PROCD_TS_HARNESS, default $HOME/aob/procd-ts/harness) with up to two
 * arguments (NULL to omit) and collect its key=value output.
 */
extern te_errno procd_ts_run_case(procd_ts_ctx *ctx, const char *script,
                                   const char *arg1, const char *arg2,
                                   int *exit_code, te_string *output);

/** Get the integer value of the line "key=value" in @p out. */
extern te_bool procd_ts_kv_int(const char *out, const char *key, long *val);

/** Get the string value of the line "key=value" in @p out. */
extern te_bool procd_ts_kv_str(const char *out, const char *key,
                                char *buf, size_t size);

#ifdef __cplusplus
}
#endif
#endif /* __PROCD_TS_H__ */
