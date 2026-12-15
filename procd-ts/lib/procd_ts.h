/** @file
 * @brief procd-ts shared helpers
 *
 * Helpers shared by every procd-ts group. A test is a pure TE orchestrator:
 * every action on the target goes through the Test Agent. Directories,
 * symlinks and file checks are RPC calls, the OCI config is written with
 * tapi_file, and ubusd, ujail, ubus and the seccomp probe run as tapi_job
 * jobs.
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
    char                 build[256];        /**< dir with the ujail builds      */
    char                 ld_env[320];       /**< LD_LIBRARY_PATH for ubus tools */
    tapi_job_t          *ubusd;             /**< ubusd started by the test      */
} procd_ts_ctx;

/** ubus socket that ujail connects to (the compiled-in default). */
#define PROCD_TS_UBUS_SOCK "/var/run/ubus/ubus.sock"

/** busybox for the container root; it must be statically linked. */
#define PROCD_TS_BUSYBOX "/usr/bin/busybox"

/** An OCI bundle on the agent. */
typedef struct procd_ts_bundle {
    char work[256];    /**< scratch directory of the test       */
    char dir[320];     /**< bundle directory (holds config.json) */
    char rootfs[384];  /**< container root                       */
} procd_ts_bundle;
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
 * Run a program on the agent to completion with the ubus library path in
 * its environment. The arguments after @p output are the argv strings,
 * ended by NULL.
 */
extern te_errno procd_ts_run(procd_ts_ctx *ctx, int *exit_code,
                             te_string *output, ...);

/** Make sure ubusd answers on PROCD_TS_UBUS_SOCK; start it as a job if not. */
extern te_errno procd_ts_ubus_ensure(procd_ts_ctx *ctx);

/** Create an OCI bundle skeleton (rootfs with busybox) on the agent. */
extern te_errno procd_ts_bundle_create(procd_ts_ctx *ctx, const char *tag,
                                       procd_ts_bundle *b);

/**
 * Write config.json of the bundle.
 *
 * @param shell_cmd   command line for busybox sh -c (no double quotes)
 * @param mount_json  one JSON mount object, added after the proc mount
 */
extern te_errno procd_ts_bundle_config(procd_ts_ctx *ctx,
                                       const procd_ts_bundle *b,
                                       const char *shell_cmd,
                                       const char *mount_json);

/** Remove the bundle scratch directory. */
extern void procd_ts_bundle_destroy(procd_ts_ctx *ctx,
                                    const procd_ts_bundle *b);

/**
 * Run ujail.<build> over the bundle: start the ujail job, wait until it
 * registers the container on ubus, call "start", and collect the jail
 * output into @p log until @p marker shows up or @p wait_ms passes.
 */
extern te_errno procd_ts_container_run(procd_ts_ctx *ctx, const char *build,
                                       const procd_ts_bundle *b,
                                       const char *marker, int wait_ms,
                                       te_string *log);

/** Result of the procd_seccomp_probe RPC. */
typedef struct procd_ts_seccomp_res {
    te_bool      unsupported;   /**< no arch-unknown syscall for the arch   */
    te_bool      crashed;       /**< the generator killed its process       */
    int          signo;         /**< the signal, when crashed               */
    te_bool      parse_ok;      /**< the generator returned a filter        */
    unsigned int filter_len;    /**< filter length in instructions          */
    te_bool      probed;        /**< the filter was installed and probed    */
    te_bool      match_allowed; /**< probe with the matching argument ran   */
    te_bool      miss_denied;   /**< probe with another argument was denied */
    char         arch[16];      /**< architecture of the agent              */
} procd_ts_seccomp_res;

/**
 * Compile the OCI seccomp profile of @p scenario with ujail's generator of
 * @p build ("vuln" or "fixed") on the agent, install the filter and probe it.
 */
extern te_errno rpc_procd_seccomp_probe(rcf_rpc_server *rpcs,
                                        const char *build,
                                        const char *scenario,
                                        procd_ts_seccomp_res *res);

/** Get the integer value of the line "key=value" in @p out. */
extern te_bool procd_ts_kv_int(const char *out, const char *key, long *val);

/** Get the string value of the line "key=value" in @p out. */
extern te_bool procd_ts_kv_str(const char *out, const char *key,
                                char *buf, size_t size);

#ifdef __cplusplus
}
#endif
#endif /* __PROCD_TS_H__ */
