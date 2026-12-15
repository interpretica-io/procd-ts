/** @file
 * @brief procd-ts shared helpers
 *
 * A test is a pure TE orchestrator: the Tester runs it on the engine, and
 * every action on the target goes through the Test Agent. Directories,
 * symlinks and file checks are RPC calls, the OCI config is written with
 * tapi_file, and ubusd, ujail, ubus and the seccomp probe run as tapi_job
 * jobs. The test reads the job output, asserts on it, and turns the numbers
 * into native TE MI line-graphs.
 *
 * Copyright (C) 2025-2026 Interpretica Unipessoal Lda
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#include "te_config.h"
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "procd_ts.h"
#include "te_str.h"
#include "te_string.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_job.h"
#include "tapi_job_factory_rpc.h"
#include "tapi_file.h"
#include "tapi_rpc_unistd.h"

/* ujail + ubus bring-up and a seccomp campaign can take a while. */
#define PROCD_TS_DEFAULT_TIMEOUT_MS 120000
#define PROCD_TS_MAX_ARGS 15
#define PROCD_TS_POLL_MS 200
#define PROCD_TS_UBUS_DIR "/var/run/ubus"
#define PROCD_TS_BUSYBOX "/usr/bin/busybox"

static const char *
conf_dir(const char *var, const char *dflt)
{
    const char *b = getenv(var);
    static char def[256];
    if (b != NULL && b[0] != '\0')
        return b;
    TE_SPRINTF(def, "%s/%s", getenv("HOME") ?: "/root", dflt);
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
    te_strlcpy(ctx->build, conf_dir("PROCD_TS_BUILD", "aob/procd-ts/live"),
               sizeof(ctx->build));
    te_snprintf(ctx->ld_env, sizeof(ctx->ld_env), "LD_LIBRARY_PATH=%s/lib",
                conf_dir("PROCD_TS_LIVE", "aob/netifd-live/prefix"));
    RING("procd-ts: agent=%s build=%s", ctx->ta, ctx->build);
    return 0;
}

void
procd_ts_ctx_fini(procd_ts_ctx *ctx)
{
    if (ctx->ubusd != NULL)
    {
        tapi_job_destroy(ctx->ubusd, 2000);
        ctx->ubusd = NULL;
    }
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

te_errno
procd_ts_run(procd_ts_ctx *ctx, int *exit_code, te_string *output, ...)
{
    const char *argv[PROCD_TS_MAX_ARGS + 1];
    const char *env[2] = { ctx->ld_env, NULL };
    size_t      n = 0;
    va_list     ap;

    va_start(ap, output);
    while (n < PROCD_TS_MAX_ARGS)
    {
        const char *arg = va_arg(ap, const char *);

        if (arg == NULL)
            break;
        argv[n++] = arg;
    }
    va_end(ap);
    argv[n] = NULL;

    return procd_ts_run_wait(ctx, argv, env, -1, exit_code, output);
}

te_errno
procd_ts_ubus_ensure(procd_ts_ctx *ctx)
{
    const char *env[2] = { ctx->ld_env, NULL };
    char        ubusd[384];
    char        ubus[384];
    int         code = -1;
    int         i;
    te_errno    rc;

    procd_ts_bin(ctx, "ubus", ubus, sizeof(ubus));
    procd_ts_bin(ctx, "ubusd", ubusd, sizeof(ubusd));

    rc = procd_ts_run(ctx, &code, NULL, ubus, "-s", PROCD_TS_UBUS_SOCK,
                      "list", NULL);
    if (rc != 0)
        return rc;
    if (code == 0)
        return 0;

    rpc_mkdirp(ctx->rpcs, PROCD_TS_UBUS_DIR, 0755);

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program = ubusd,
            .argv    = (const char *[]){ ubusd, "-s", PROCD_TS_UBUS_SOCK,
                                         NULL },
            .env     = env,
            .job_loc = &ctx->ubusd,
        });
    if (rc != 0)
    {
        ERROR("cannot create the ubusd job: %r", rc);
        return rc;
    }
    rc = tapi_job_start(ctx->ubusd);
    if (rc != 0)
    {
        ERROR("cannot start ubusd: %r", rc);
        return rc;
    }

    for (i = 0; i < 50; i++)
    {
        usleep(100000);
        rc = procd_ts_run(ctx, &code, NULL, ubus, "-s", PROCD_TS_UBUS_SOCK,
                          "list", NULL);
        if (rc != 0)
            return rc;
        if (code == 0)
            return 0;
    }

    ERROR("ubusd does not answer on %s", PROCD_TS_UBUS_SOCK);
    return TE_RC(TE_TAPI, TE_ETIMEDOUT);
}

te_errno
procd_ts_bundle_create(procd_ts_ctx *ctx, const char *tag,
                       procd_ts_bundle *b)
{
    char     path[512];
    int      code = -1;
    te_errno rc;

    te_snprintf(b->work, sizeof(b->work), "/tmp/procd-ts.%s.%d", tag,
                (int)getpid());
    te_snprintf(b->dir, sizeof(b->dir), "%s/bundle", b->work);
    te_snprintf(b->rootfs, sizeof(b->rootfs), "%s/rootfs", b->dir);

    te_snprintf(path, sizeof(path), "%s/bin", b->rootfs);
    rpc_mkdirp(ctx->rpcs, path, 0755);
    te_snprintf(path, sizeof(path), "%s/proc", b->rootfs);
    rpc_mkdirp(ctx->rpcs, path, 0755);

    te_snprintf(path, sizeof(path), "%s/bin/busybox", b->rootfs);
    rc = procd_ts_run(ctx, &code, NULL, "/bin/cp", PROCD_TS_BUSYBOX, path,
                      NULL);
    if (rc != 0)
        return rc;
    if (code != 0)
    {
        ERROR("cannot copy %s into the bundle", PROCD_TS_BUSYBOX);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    return 0;
}

te_errno
procd_ts_bundle_config(procd_ts_ctx *ctx, const procd_ts_bundle *b,
                       const char *shell_cmd, const char *mount_json)
{
    char path[512];

    te_snprintf(path, sizeof(path), "%s/config.json", b->dir);
    return tapi_file_create_ta(ctx->ta, path,
        "{\"ociVersion\":\"1.2.0\","
        "\"root\":{\"path\":\"rootfs\",\"readonly\":true},"
        "\"process\":{\"user\":{\"uid\":0,\"gid\":0},\"cwd\":\"/\","
        "\"env\":[\"PATH=/bin\"],"
        "\"args\":[\"/bin/busybox\",\"sh\",\"-c\",\"%s\"]},"
        "\"mounts\":[{\"destination\":\"/proc\",\"type\":\"proc\","
        "\"source\":\"proc\"},%s],"
        "\"linux\":{\"namespaces\":[{\"type\":\"mount\"},{\"type\":\"pid\"},"
        "{\"type\":\"uts\"},{\"type\":\"ipc\"}]}}\n",
        shell_cmd, mount_json);
}

void
procd_ts_bundle_destroy(procd_ts_ctx *ctx, const procd_ts_bundle *b)
{
    if (ctx->factory == NULL || b->work[0] == '\0')
        return;
    (void)procd_ts_run(ctx, NULL, NULL, "/bin/rm", "-rf", b->work, NULL);
}

te_errno
procd_ts_container_run(procd_ts_ctx *ctx, const char *build,
                       const procd_ts_bundle *b, const char *marker,
                       int wait_ms, te_string *log)
{
    static unsigned int  seq;
    const char          *env[2] = { ctx->ld_env, NULL };
    tapi_job_t          *job = NULL;
    tapi_job_channel_t  *out_chan = NULL;
    tapi_job_channel_t  *err_chan = NULL;
    tapi_job_channel_t  *filter = NULL;
    tapi_job_buffer_t    buf = TAPI_JOB_BUFFER_INIT;
    te_string            list = TE_STRING_INIT;
    char                 ujail[384];
    char                 ubus[384];
    char                 binname[32];
    char                 name[48];
    char                 object[64];
    int                  code = -1;
    int                  waited;
    int                  i;
    te_bool              registered = FALSE;
    te_errno             rc;

    te_snprintf(binname, sizeof(binname), "ujail.%s", build);
    procd_ts_bin(ctx, binname, ujail, sizeof(ujail));
    procd_ts_bin(ctx, "ubus", ubus, sizeof(ubus));
    te_snprintf(name, sizeof(name), "pts%d_%u", (int)getpid(), seq++);
    te_snprintf(object, sizeof(object), "container.%s", name);

    rc = procd_ts_ubus_ensure(ctx);
    if (rc != 0)
        return rc;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program = ujail,
            .argv    = (const char *[]){ ujail, "-n", name, "-J", b->dir,
                                         NULL },
            .env     = env,
            .job_loc = &job,
            .stdout_loc = &out_chan,
            .stderr_loc = &err_chan,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true, .readable = true,
                 .log_level = TE_LL_RING, .re = ".*", .extract = 0,
                 .filter_var = &filter}),
        });
    if (rc != 0)
    {
        ERROR("cannot create the ujail job: %r", rc);
        return rc;
    }
    rc = tapi_job_start(job);
    if (rc != 0)
    {
        ERROR("cannot start %s: %r", ujail, rc);
        tapi_job_destroy(job, -1);
        return rc;
    }

    /* ujail registers container.<name> on ubus and waits for "start" */
    for (i = 0; i < 50 && !registered; i++)
    {
        usleep(100000);
        te_string_reset(&list);
        rc = procd_ts_run(ctx, &code, &list, ubus, "-s", PROCD_TS_UBUS_SOCK,
                          "list", object, NULL);
        if (rc != 0)
            break;
        registered = (list.ptr != NULL && strstr(list.ptr, object) != NULL);
    }
    te_string_free(&list);
    if (rc == 0 && !registered)
    {
        ERROR("%s did not register %s on ubus", ujail, object);
        rc = TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    if (rc != 0)
    {
        tapi_job_destroy(job, -1);
        return rc;
    }

    rc = procd_ts_run(ctx, &code, NULL, ubus, "-s", PROCD_TS_UBUS_SOCK,
                      "call", object, "start", NULL);
    if (rc != 0)
    {
        tapi_job_destroy(job, -1);
        return rc;
    }

    /* collect the jail output until the marker shows up or time runs out */
    for (waited = 0; waited < wait_ms; waited += PROCD_TS_POLL_MS)
    {
        rc = tapi_job_receive(TAPI_JOB_CHANNEL_SET(filter), PROCD_TS_POLL_MS,
                              &buf);
        if (rc == 0 && buf.data.len > 0)
            te_string_append(log, "%s\n", buf.data.ptr);
        else if (rc == 0)
            usleep(PROCD_TS_POLL_MS * 1000);
        te_string_reset(&buf.data);
        if (marker != NULL && log->ptr != NULL &&
            strstr(log->ptr, marker) != NULL)
            break;
    }
    /* take what is still queued behind the marker */
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(filter), PROCD_TS_POLL_MS,
                            &buf) == 0 && buf.data.len > 0)
    {
        te_string_append(log, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);

    /* ujail may exit before it answers the delete call: bound the wait */
    (void)procd_ts_run(ctx, &code, NULL, ubus, "-s", PROCD_TS_UBUS_SOCK,
                       "-t", "2", "call", object, "delete", NULL);
    tapi_job_destroy(job, 2000);
    return 0;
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
