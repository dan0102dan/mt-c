/* Count application allocation requests from accept through one complete
 * static-file response. A separate client checks the returned bytes. */
#include "magitrickle/httpd.h"
#include "magitrickle/loop.h"
#include "magitrickle/staticfiles.h"

#include "bench_allocations.h"
#include <inttypes.h>
#include <stdio.h>
#include <unistd.h>

static mt_loop_t *loop;
static bool delivered;

static const char *skin(void *arg)
{
    (void)arg;
    return ".";
}

static void finish(void *arg, bool sent)
{
    (void)arg;
    delivered = sent;
    mt_loop_stop(loop);
}

static void download(mt_http_req_t *req, mt_http_res_t *res, void *ctx)
{
    mt_http_res_on_sent(res, finish, NULL);
    mt_static_handler(req, res, ctx);
}

int main(int argc, char **argv)
{
    if (argc != 2) { return 2; }
    mt_httpd_t *server = NULL;
    mt_static_ctx_t ctx = {.skins_dir = argv[1], .skin_name = skin};
    if (mt_loop_create(&loop) != MT_OK || mt_httpd_create(loop, &server) != MT_OK ||
        mt_httpd_listen_tcp(server, "127.0.0.1", 0) != MT_OK) {
        return 1;
    }
    mt_httpd_set_not_found(server, download, &ctx);
    alarm(15);
    printf("%u\n", (unsigned)mt_httpd_tcp_port(server));
    fflush(stdout);
    allocation_calls = requested_bytes = 0;
    mt_err_t status = mt_loop_run(loop);
    printf("calls=%" PRIu64 " requested_bytes=%" PRIu64 "\n", allocation_calls, requested_bytes);
    mt_httpd_destroy(server);
    mt_loop_destroy(loop);
    return status == MT_OK && delivered ? 0 : 1;
}
