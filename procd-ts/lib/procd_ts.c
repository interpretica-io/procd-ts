/** @file
 * @brief procd-ts shared helpers
 *
 * A test is a pure TE orchestrator: the Tester runs it on the agent, and it
 * drives the harness scripts through tapi_job (the agent acts, the test only
 * drives). The scripts run a sanitiser-instrumented ujail and its seccomp and
 * mount parsers and print key=value results, which the test parses, asserts
 * on, and turns into native TE MI line-graphs.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "procd_ts.h"
#include "te_str.h"
#include "te_string.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_job.h"
#include "tapi_job_factory_rpc.h"

/* ujail + ubus bring-up and a seccomp campaign can take a while. */
#define PROCD_TS_DEFAULT_TIMEOUT_MS 120000

static const char *
build_dir(void)
{
    const char *b = getenv("PROCD_TS_BUILD");
    static char def[256];
    if (b != NULL && b[0] != '\0')
        return b;
    TE_SPRINTF(def, "%s/aob", getenv("HOME") ?: "/root");
    return def;
}

te_errno
procd_ts_ctx_init(procd_ts_ctx *ctx)
{
    char     list[256] = "";
    size_t   len = sizeof(list);
    te_errno rc;
    memset(ctx, 0, sizeof(*ctx));
    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
    {
        ERROR("rcf_get_ta_list() failed: %r", rc);
        return rc;
    }
    if (list[0] == '\0')
    {
        ERROR("no Test Agent is configured (conf/rcf.conf)");
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    te_strlcpy(ctx->ta, list, sizeof(ctx->ta));
    rc = rcf_rpc_server_get(ctx->ta, "procd_rpcs", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->rpcs);
    if (rc != 0)
    {
        ERROR("rcf_rpc_server_get(%s) failed: %r", ctx->ta, rc);
        return rc;
    }
    rc = tapi_job_factory_rpc_create(ctx->rpcs, &ctx->factory);
    if (rc != 0)
    {
        ERROR("tapi_job_factory_rpc_create() failed: %r", rc);
        return rc;
    }
    te_strlcpy(ctx->build, build_dir(), sizeof(ctx->build));
    RING("procd-ts: agent=%s build=%s", ctx->ta, ctx->build);
    return 0;
}

void
procd_ts_ctx_fini(procd_ts_ctx *ctx)
{
    if (ctx->factory != NULL)
    {
        tapi_job_factory_destroy(ctx->factory);
        ctx->factory = NULL;
    }
}

void
procd_ts_bin(const procd_ts_ctx *ctx, const char *name, char *buf, size_t size)
{
    te_snprintf(buf, size, "%s/%s", ctx->build, name);
}

void
procd_ts_env(const procd_ts_ctx *ctx, char *buf, size_t size,
              const char *env[2])
{
    (void)ctx;
    te_snprintf(buf, size,
                "ASAN_OPTIONS=abort_on_error=1:allocator_may_return_null=1");
    env[0] = buf;
    env[1] = NULL;
}

/* Drain a readable filter into @p output after the job has terminated. */
static void
drain_filter(tapi_job_channel_t *filter, te_string *output)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    /*
     * Drain every queued message. Do not stop on buf.eos: TE may deliver the
     * end-of-stream marker before all buffered lines are received. The caller
     * uses this only after the job has exited, so an empty receive
     * (TE_ETIMEDOUT) reliably means the channel is drained.
     */
    while (true)
    {
        te_errno rc = tapi_job_receive(TAPI_JOB_CHANNEL_SET(filter), 1000,
                                       &buf);
        if (rc != 0)
            break;
        if (buf.data.len > 0)
            te_string_append(output, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
}

te_errno
procd_ts_run_wait(procd_ts_ctx *ctx, const char *const argv[],
                   const char *const env[], int timeout_ms, int *exit_code,
                   te_string *output)
{
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *out_chan = NULL;
    tapi_job_channel_t *err_chan = NULL;
    tapi_job_channel_t *filter = NULL;
    tapi_job_status_t   status;
    te_errno            rc;

    if (timeout_ms < 0)
        timeout_ms = PROCD_TS_DEFAULT_TIMEOUT_MS;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program    = argv[0],
            .argv       = (const char **)argv,
            .env        = (const char **)env,
            .job_loc    = &job,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true, .readable = true,
                 .log_level = TE_LL_RING, .re = ".*", .extract = 0,
                 .filter_var = &filter}),
        });
    if (rc != 0)
    {
        ERROR("tapi_job_simple_create(%s) failed: %r", argv[0], rc);
        return rc;
    }

    rc = tapi_job_start(job);
    if (rc != 0)
    {
        ERROR("tapi_job_start(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(job, -1);
        return rc;
    }

    rc = tapi_job_wait(job, timeout_ms, &status);
    if (rc != 0)
    {
        ERROR("tapi_job_wait(%s) failed: %r", argv[0], rc);
        tapi_job_destroy(job, -1);
        return rc;
    }

    if (output != NULL)
        drain_filter(filter, output);

    if (exit_code != NULL)
        *exit_code = (status.type == TAPI_JOB_STATUS_EXITED) ? status.value : -1;

    tapi_job_destroy(job, -1);
    return 0;
}

void
procd_ts_chart_point(const char *tool, te_mi_meas_type type, const char *name,
                      const char *title, double value,
                      te_mi_meas_multiplier multiplier)
{
    te_mi_logger *logger = NULL;
    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;
    te_mi_logger_add_meas(logger, NULL, type, name, TE_MI_MEAS_AGGR_SINGLE,
                          value, multiplier);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, type, name);
    te_mi_logger_destroy(logger);
}

/*
 * Forward the suite's configuration to the job's environment, so the script
 * sees it whatever the agent inherited. Each present variable becomes one
 * "KEY=VALUE" entry; the vector and its strings are static (one job runs at a
 * time in a test).
 */
static const char **
build_env(void)
{
    static const char *const keys[] = {
        "PROCD_TS_BUILD", "PROCD_TS_LIVE", "PROCD_TS_HARNESS",
        "PROCD_TS_WORK", "HOME", "PATH",
    };
    static char        store[6][512];
    static const char *env[TE_ARRAY_LEN(keys) + 1];
    size_t             i, n = 0;

    for (i = 0; i < TE_ARRAY_LEN(keys); i++)
    {
        const char *v = getenv(keys[i]);
        if (v == NULL || v[0] == '\0')
            continue;
        te_snprintf(store[n], sizeof(store[n]), "%s=%s", keys[i], v);
        env[n] = store[n];
        n++;
    }
    env[n] = NULL;
    return env;
}

te_errno
procd_ts_run_case(procd_ts_ctx *ctx, const char *script, const char *arg1,
                   const char *arg2, int *exit_code, te_string *output)
{
    const char *h = getenv("PROCD_TS_HARNESS");
    char        path[512];
    const char *argv[5];
    size_t      n = 0;

    if (h != NULL && h[0] != '\0')
        te_snprintf(path, sizeof(path), "%s/%s", h, script);
    else
        te_snprintf(path, sizeof(path), "%s/aob/procd-ts/harness/%s",
                    getenv("HOME") ?: "/root", script);

    argv[n++] = "/bin/bash";
    argv[n++] = path;
    if (arg1 != NULL)
        argv[n++] = arg1;
    if (arg2 != NULL)
        argv[n++] = arg2;
    argv[n] = NULL;

    RING("procd-ts: %s %s %s", path, arg1 ?: "", arg2 ?: "");
    return procd_ts_run_wait(ctx, argv, build_env(), -1, exit_code, output);
}

static const char *
kv_find(const char *out, const char *key)
{
    size_t      klen = strlen(key);
    const char *p = out;

    while (p != NULL && *p != '\0')
    {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=')
            return p + klen + 1;
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    return NULL;
}

te_bool
procd_ts_kv_int(const char *out, const char *key, long *val)
{
    const char *v = kv_find(out, key);
    char       *end;
    long        x;

    if (v == NULL)
        return FALSE;
    x = strtol(v, &end, 10);
    if (end == v || (*end != '\n' && *end != '\0'))
        return FALSE;
    *val = x;
    return TRUE;
}

te_bool
procd_ts_kv_str(const char *out, const char *key, char *buf, size_t size)
{
    const char *v = kv_find(out, key);
    size_t      len;

    if (v == NULL || size == 0)
        return FALSE;
    len = strcspn(v, "\n");
    if (len >= size)
        len = size - 1;
    memcpy(buf, v, len);
    buf[len] = '\0';
    return TRUE;
}
