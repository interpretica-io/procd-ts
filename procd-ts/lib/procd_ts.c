/** @file
 * @brief procd-ts shared helpers (engine-side exec for the localhost suite)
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
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>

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

te_errno
procd_ts_run_wait(procd_ts_ctx *ctx, const char *const argv[],
                   const char *const env[], int timeout_ms, int *exit_code,
                   te_string *output)
{
    int   pipefd[2];
    pid_t pid;
    (void)ctx;          /* localhost suite: engine host == agent host     */
    (void)timeout_ms;   /* harnesses are finite (corpus replay)           */
    if (pipe(pipefd) != 0)
    {
        ERROR("pipe() failed: %s", strerror(errno));
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    pid = fork();
    if (pid < 0)
    {
        ERROR("fork() failed: %s", strerror(errno));
        close(pipefd[0]);
        close(pipefd[1]);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    if (pid == 0)
    {
        size_t i;
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        if (env != NULL)
        {
            for (i = 0; env[i] != NULL; i++)
                putenv(strdup(env[i]));
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(pipefd[1]);
    {
        char    rbuf[4096];
        ssize_t n;
        while ((n = read(pipefd[0], rbuf, sizeof(rbuf))) > 0)
        {
            if (output != NULL)
                te_string_append(output, "%.*s", (int)n, rbuf);
        }
    }
    close(pipefd[0]);
    {
        int   status = 0;
        pid_t w = waitpid(pid, &status, 0);
        if (w < 0)
        {
            ERROR("waitpid() failed: %s", strerror(errno));
            return TE_RC(TE_TAPI, TE_EFAIL);
        }
        if (exit_code != NULL)
            *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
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
    return procd_ts_run_wait(ctx, argv, NULL, -1, exit_code, output);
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
