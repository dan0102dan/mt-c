/* Real production observer/proxy, with no routing/firewall writes. Used by
 * the kernel regression and paired benchmark inside a disposable namespace.
 * Optional fake DoH process has a real UDP listener and synthetic DNS replies;
 * it verifies process mapping, not TLS or a public provider's performance. */
#include "magitrickle/dns_observer.h"
#include "magitrickle/dnsproxy.h"
#include "magitrickle/log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <unistd.h>

struct fixture {
    mt_loop_t *loop;
    mt_dns_observer_t *observer;
    mt_dnsproxy_t *proxy;
    uint64_t responses;
    int stub_fd;
    bool failed;
};

static uint16_t parse_port(const char *text)
{
    char *end = NULL;
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    return !errno && end != text && !*end && value > 0 && value <= UINT16_MAX
           ? (uint16_t)value : 0;
}

static void response(const mt_dns_msg_t *msg, const char *client,
                     const char *network, void *ud)
{
    (void)msg; (void)client; (void)network;
    struct fixture *f = ud;
    f->responses++;
}

static void print_stats(struct fixture *f)
{
    mt_dns_observer_stats_t s;
    mt_dns_observer_stats(f->observer, &s);
    struct rusage usage = {0};
    (void)getrusage(RUSAGE_SELF, &usage);
    double cpu = (double)usage.ru_utime.tv_sec + (double)usage.ru_stime.tv_sec +
                 ((double)usage.ru_utime.tv_usec + (double)usage.ru_stime.tv_usec) / 1e6;
    printf("{\"active\":%s,\"paused\":%s,\"allocated_bytes\":%zu,"
           "\"requested_socket_bytes\":%u,\"actual_socket_bytes\":%u,"
           "\"packets\":%" PRIu64 ",\"replies\":%" PRIu64 ",\"logs\":%" PRIu64
           ",\"skipped\":%" PRIu64 ",\"kernel_drops\":%" PRIu64
           ",\"pauses\":%" PRIu64 ",\"forwarded\":%" PRIu64
           ",\"cpu_seconds\":%.9f,\"maxrss_kib\":%ld}\n",
           s.active ? "true" : "false", s.paused ? "true" : "false",
           s.allocated_bytes, s.requested_socket_bytes, s.actual_socket_bytes,
           s.packets, s.replies, s.logs, s.skipped, s.kernel_drops,
           s.pauses, f->responses, cpu, usage.ru_maxrss);
    fflush(stdout);
}

static void control(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)events;
    struct fixture *f = ud;
    char command[128];
    ssize_t n = read(fd, command, sizeof(command) - 1);
    if (n <= 0) { mt_loop_stop(loop); return; }
    command[n] = 0;
    command[strcspn(command, "\r\n")] = 0;
    if (!strcmp(command, "stats")) { print_stats(f); return; }
    mt_err_t err = MT_OK;
    if (!strcmp(command, "enable")) {
        if (!f->observer) { err = mt_dns_observer_create(loop, &f->observer); }
    } else if (!strcmp(command, "disable")) {
        mt_dns_observer_destroy(f->observer); f->observer = NULL;
    } else if (!strcmp(command, "quit")) { mt_loop_stop(loop); }
    else { err = MT_ERR_INVAL; }
    printf("%s %s\n", command, mt_err_str(err)); fflush(stdout);
    if (err != MT_OK) { f->failed = true; mt_loop_stop(loop); }
}

static void on_signal(mt_loop_t *loop, int signo, void *ud)
{
    (void)signo; (void)ud;
    mt_loop_stop(loop);
}

static void stub_request(mt_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop; (void)events; (void)ud;
    uint8_t wire[2048];
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t n = recvfrom(fd, wire, sizeof(wire), 0, (struct sockaddr *)&peer, &peer_len);
    if (n < MT_DNS_HEADER_LEN || (wire[2] & 0x80u)) { return; }
    wire[2] |= 0x80u; wire[3] = 0x80u;
    /* The fixtures send one question and no extra records. */
    memset(wire + 6, 0, 6);
    (void)sendto(fd, wire, (size_t)n, 0, (const struct sockaddr *)&peer, peer_len);
}

int main(int argc, char **argv)
{
    bool observe = false, quiet = false, stub = false;
    uint16_t listen_port = 0, upstream_port = 0;
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    stub = !strcmp(base, "https-dns-proxy") || !strcmp(base, "https_dns_proxy");
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--observe")) { observe = true; }
        else if (!strcmp(argv[i], "--quiet")) { quiet = true; }
        else if (!strcmp(argv[i], "--forward") && i + 2 < argc) {
            listen_port = parse_port(argv[++i]); upstream_port = parse_port(argv[++i]);
            if (!listen_port || !upstream_port) { return 2; }
        } else if (stub && !strcmp(argv[i], "-p") && i + 1 < argc) {
            listen_port = parse_port(argv[++i]);
        } else if (stub && (!strcmp(argv[i], "-a") || !strcmp(argv[i], "-r")) && i + 1 < argc) {
            i++; /* Discovery reads these synthetic process arguments. */
        } else { fprintf(stderr, "unknown argument: %s\n", argv[i]); return 2; }
    }
    if (stub && !listen_port) { return 2; }
    mt_log_set_level(MT_LOG_DEBUG); /* Identical proxy logging in both variants. */
    int log_fd = quiet ? open("/dev/null", O_WRONLY | O_CLOEXEC) : STDERR_FILENO;
    if (log_fd < 0) { return 2; }
    mt_log_set_fd(log_fd);
    struct fixture f = {.stub_fd = -1};
    mt_err_t err = mt_loop_create(&f.loop);
    if (err == MT_OK && stub) {
        f.stub_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(listen_port),
                                   .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
        if (f.stub_fd < 0 || bind(f.stub_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            err = MT_ERR_SYS;
        } else { err = mt_loop_add_fd(f.loop, f.stub_fd, EPOLLIN, stub_request, &f); }
    } else if (err == MT_OK && listen_port) {
        mt_dnsproxy_config_t cfg = {.listen_addr = "127.0.0.1", .listen_port = listen_port,
            .upstream_addr = "127.0.0.1", .upstream_port = upstream_port, .timeout_ms = 1000,
            .max_concurrent = 100, .max_idle_conns = 10,
            .disable_fake_ptr = true, .disable_drop_aaaa = true};
        err = mt_dnsproxy_create(&cfg, f.loop, response, &f, &f.proxy);
        if (err == MT_OK) { err = mt_dnsproxy_start(f.proxy); }
    }
    if (err == MT_OK && observe) { err = mt_dns_observer_create(f.loop, &f.observer); }
    if (err == MT_OK && observe && !f.observer) { err = MT_ERR_STATE; }
    sigset_t signals;
    sigemptyset(&signals); sigaddset(&signals, SIGTERM); sigaddset(&signals, SIGINT);
    if (err == MT_OK) { err = mt_loop_add_signals(f.loop, &signals, on_signal, &f); }
    if (err == MT_OK) { err = mt_loop_add_fd(f.loop, STDIN_FILENO, EPOLLIN, control, &f); }
    if (err == MT_OK) {
        puts("ready"); fflush(stdout);
        err = mt_loop_run(f.loop);
    }
    if (err != MT_OK) { fprintf(stderr, "fixture failed: %s\n", mt_err_str(err)); }
    mt_dns_observer_destroy(f.observer);
    mt_dnsproxy_destroy(f.proxy);
    if (f.stub_fd >= 0) { close(f.stub_fd); }
    mt_loop_destroy(f.loop);
    if (quiet) { close(log_fd); }
    return err == MT_OK && !f.failed ? 0 : 1;
}
