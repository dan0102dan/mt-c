#include "greatest.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "magitrickle/hosts_api.h"
#include "magitrickle/hosts_app.h"
#include "magitrickle/hosts_json.h"
#include "magitrickle/dnsproxy.h"
#include "magitrickle/settings.h"
#include "magitrickle/system.h"
#include "magitrickle/yamlio.h"

typedef struct harness {
    mt_config_t cfg;
    mt_app_t *app;
    mt_loop_t *loop;
    mt_httpd_t *http;
    mt_sub_fetcher_t *fetcher;
    mt_subs_ctx_t ctx;
    mt_system_ctx_t system;
    mt_settings_t *settings;
    mt_dnsproxy_t *dns;
    atomic_uint dns_observations;
    atomic_uint source_requests;
    pthread_t thread;
    uint16_t port;
    _Atomic(const char *) source;
    char path[96];
} harness_t;

static const char *group_body =
        "{\"groups\":[{\"id\":\"aabbccdd\",\"name\":\"Telegram\",\"enable\":true,\"rules\":[{\"id\":\"00000001\",\"type\":\"do"
        "main\",\"rule\":\"MY.TELEGRAM.ORG.\",\"address\":\"149.154.167.220\",\"enable\":true},{\"id\":\"00000002\",\"typ"
        "e\":\"domain\",\"rule\":\"MY.TELEGRAM.ORG.\",\"address\":\"2001:0DB8::1\",\"enable\":true}]}]}";

static void *run_loop(void *ud) { mt_loop_run(((harness_t *)ud)->loop); return NULL; }
static void observe_dns(const mt_dns_msg_t *message, const char *client, const char *network, void *ud) {
    (void)message; (void)client; (void)network;
    atomic_fetch_add(&((harness_t *)ud)->dns_observations, 1u);
}
static void source_handler(mt_http_req_t *req, mt_http_res_t *res, void *ud) {
    (void)req; harness_t *h = ud;
    atomic_fetch_add(&h->source_requests, 1u);
    const char *source = atomic_load(&h->source);
    mt_http_res_write(res, 200, "text/plain", (const uint8_t *)source, strlen(source));
}
static harness_t *start(bool disk_failure, bool nfqueue) {
    harness_t *h = calloc(1, sizeof(*h));
    if (!h || mt_config_init_defaults(&h->cfg) != MT_OK) { return NULL; }
    if (nfqueue) { h->cfg.app.dns_proxy.mode = MT_DNS_MODE_NFQUEUE; }
    mt_app_deps_t deps = {.cfg = &h->cfg}; h->app = mt_app_create(&deps);
    if (!h->app || mt_loop_create(&h->loop) != MT_OK || mt_httpd_create(h->loop, &h->http) != MT_OK ||
        mt_sub_fetcher_create(h->loop, &h->fetcher) != MT_OK ||
        mt_httpd_listen_tcp(h->http, "127.0.0.1", 0) != MT_OK) { return NULL; }
    h->port = mt_httpd_tcp_port(h->http);
    snprintf(h->path, sizeof(h->path), "/tmp/mt-hosts-%ld-XXXXXX", (long)getpid());
    int fd = mkstemp(h->path); if (fd < 0) { return NULL; } close(fd);
    h->ctx = (mt_subs_ctx_t){.app = h->app, .fetcher = h->fetcher, .config_path = disk_failure ? "/dev/null/hosts" : h->path, .config_version = "0.8"};
    mt_hosts_register_routes(h->http, &h->ctx);
    h->settings = mt_settings_create(&h->cfg);
    if (!h->settings) { return NULL; }
    mt_settings_attach_loop(h->settings, h->loop);
    h->system = (mt_system_ctx_t){.app = h->app, .settings = h->settings,
        .config_path = h->ctx.config_path, .config_version = "0.8"};
    mt_system_register_routes(h->http, &h->system);
    atomic_init(&h->source, "192.0.2.1 example.test\n192.0.2.2 example.test\n2001:db8::1 example.test\n");
    atomic_init(&h->source_requests, 0u);
    mt_httpd_route(h->http, "GET", "/source", source_handler, h);
    atomic_init(&h->dns_observations, 0u);
    if (!nfqueue) {
        mt_dnsproxy_config_t dns = {.listen_addr = "127.0.0.1", .listen_port = 0,
            .upstream_addr = "127.0.0.1", .upstream_port = 9, .timeout_ms = 200,
            .max_concurrent = 8, .max_idle_conns = 1, .disable_fake_ptr = true};
        if (mt_dnsproxy_create(&dns, h->loop, observe_dns, h, &h->dns) != MT_OK) { return NULL; }
        mt_dnsproxy_set_local_resolver(h->dns, mt_app_hosts_answer, h->app);
        if (mt_dnsproxy_start(h->dns) != MT_OK) { return NULL; }
    }
    if (pthread_create(&h->thread, NULL, run_loop, h) != 0) { return NULL; }
    return h;
}
static void stop(harness_t *h) {
    mt_loop_stop(h->loop); pthread_join(h->thread, NULL);
    mt_sub_fetcher_destroy(h->fetcher); mt_httpd_destroy(h->http); mt_settings_destroy(h->settings);
    mt_dnsproxy_destroy(h->dns);
    mt_app_destroy(h->app); mt_loop_destroy(h->loop); mt_config_clear(&h->cfg);
    unlink(h->path); free(h);
}
static int request(harness_t *h, const char *method, const char *path, const char *body, cJSON **out) {
    if (out) { *out = NULL; }
    int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0) { return -1; }
    struct timeval timeout = {5, 0}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(h->port)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    size_t body_size = body ? strlen(body) : 0;
    size_t capacity = body_size + strlen(method) + strlen(path) + 256;
    char *sent = malloc(capacity);
    if (!sent) { close(fd); return -1; }
    int n = snprintf(sent, capacity, "%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s", method, path, body_size, body ? body : "");
    if (n < 0 || (size_t)n >= capacity) { free(sent); close(fd); return -1; }
    size_t written = 0;
    while (written < (size_t)n) {
        ssize_t chunk = send(fd, sent + written, (size_t)n - written, MSG_NOSIGNAL);
        if (chunk <= 0) { free(sent); close(fd); return -1; }
        written += (size_t)chunk;
    }
    free(sent);
    char received[65536]; size_t have = 0;
    for (;;) {
        ssize_t got = recv(fd, received + have, sizeof(received) - have - 1, 0);
        if (got <= 0) { break; } have += (size_t)got;
        if (have == sizeof(received) - 1) { break; }
    }
    close(fd); received[have] = '\0'; int status = 0; sscanf(received, "HTTP/1.1 %d", &status);
    const char *content = strstr(received, "\r\n\r\n");
    if (out && content) { *out = cJSON_Parse(content + 4); }
    return status;
}
static const cJSON *field(const cJSON *j, const char *key) { return cJSON_GetObjectItemCaseSensitive(j, key); }

static bool receive_exact(int fd, uint8_t *out, size_t size) {
    while (size) {
        ssize_t got = recv(fd, out, size, 0);
        if (got <= 0) { return false; }
        out += (size_t)got; size -= (size_t)got;
    }
    return true;
}
static mt_dns_msg_t *dns_request(harness_t *h, const char *domain, uint16_t type, bool tcp) {
    mt_dns_question_t question = {.qtype = type, .qclass = 1};
    for (const char *label = domain; *label;) {
        const char *end = strchr(label, '.'); size_t length = end ? (size_t)(end - label) : strlen(label);
        if (!length || length > 63 || question.name_len + length + 2 > sizeof(question.name)) { return NULL; }
        question.name[question.name_len++] = (uint8_t)length;
        memcpy(question.name + question.name_len, label, length); question.name_len += length;
        if (!end) { break; } label = end + 1;
    }
    question.name[question.name_len++] = 0;
    mt_dns_msg_t query = {.id = 0x2345, .flags = 0x0100, .questions = &question, .n_questions = 1};
    uint8_t *wire = NULL; size_t length = 0;
    if (mt_dns_msg_pack(&query, &wire, &length) != MT_OK) { return NULL; }
    int fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0) { free(wire); return NULL; }
    struct timeval timeout = {3, 0}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(mt_dnsproxy_listen_port(h->dns))};
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    bool ok = connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0;
    if (ok && tcp) {
        uint8_t prefix[2] = {(uint8_t)(length >> 8), (uint8_t)length};
        ok = send(fd, prefix, sizeof(prefix), MSG_NOSIGNAL) == (ssize_t)sizeof(prefix);
    }
    if (ok) { ok = send(fd, wire, length, MSG_NOSIGNAL) == (ssize_t)length; }
    free(wire); uint8_t response[4096]; size_t size = 0;
    if (ok && tcp) {
        uint8_t prefix[2]; ok = receive_exact(fd, prefix, sizeof(prefix));
        if (ok) {
            size = ((size_t)prefix[0] << 8) | prefix[1];
            ok = size <= sizeof(response) && receive_exact(fd, response, size);
        }
    } else if (ok) {
        ssize_t got = recv(fd, response, sizeof(response), 0); ok = got > 0;
        if (ok) { size = (size_t)got; }
    }
    close(fd); mt_dns_msg_t *reply = NULL;
    if (ok) { (void)mt_dns_msg_parse(response, size, &reply); }
    return reply;
}

TEST put_hosts_returns_canonical_data_and_persists_without_routing_changes(void) {
    harness_t *h = start(false, false); ASSERT(h); cJSON *out = NULL;
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", group_body, &out));
    const cJSON *g = cJSON_GetArrayItem(field(out, "groups"), 0);
    ASSERT(!field(g, "ipv4")); ASSERT(!field(g, "ipv6"));
    ASSERT_STR_EQ("2001:db8::1", field(cJSON_GetArrayItem(field(g, "rules"), 1), "address")->valuestring);
    ASSERT_STR_EQ("my.telegram.org", field(cJSON_GetArrayItem(field(g, "rules"), 0), "rule")->valuestring);
    cJSON_Delete(out); out = NULL;
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/groups", NULL, &out)); ASSERT_EQ(1, cJSON_GetArraySize(field(out, "groups")));
    cJSON_Delete(out);
    mt_config_t disk = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&disk));
    ASSERT_EQ(MT_OK, mt_config_load_file(&disk, h->path)); ASSERT_EQ(1u, disk.hosts.n_groups);
    ASSERT_EQ(0u, disk.n_groups); ASSERT_EQ(0u, disk.n_subscriptions);
    mt_config_clear(&disk); stop(h); PASS();
}

TEST http_edits_immediately_answer_real_loopback_udp_and_tcp_dns(void) {
    harness_t *h = start(false, false); ASSERT(h);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", group_body, NULL));
    mt_dns_msg_t *reply = dns_request(h, "my.telegram.org", MT_DNS_TYPE_A, false); ASSERT(reply);
    ASSERT_EQ(0x2345, reply->id); ASSERT_EQ(1u, reply->n_answers);
    const uint8_t ipv4[] = {149, 154, 167, 220};
    ASSERT_EQ(0, memcmp(reply->answers[0].rdata, ipv4, sizeof(ipv4))); mt_dns_msg_free(reply);
    /* Explicit AAAA survives the default upstream AAAA stripping policy. */
    reply = dns_request(h, "my.telegram.org", MT_DNS_TYPE_AAAA, true); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(16u, reply->answers[0].rdata_len);
    ASSERT_EQ(1u, reply->answers[0].rdata[15]); mt_dns_msg_free(reply);
    cJSON *updated = cJSON_Parse(group_body); ASSERT(updated);
    cJSON *g = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(updated, "groups"), 0);
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(field(g, "rules"), 1), "enable", cJSON_CreateFalse()));
    char *body = cJSON_PrintUnformatted(updated); ASSERT(body);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", body, NULL));
    free(body); cJSON_Delete(updated);
    reply = dns_request(h, "my.telegram.org", MT_DNS_TYPE_AAAA, false); ASSERT(reply);
    ASSERT_EQ(0u, reply->n_answers); ASSERT_EQ(0u, reply->flags & 15u); mt_dns_msg_free(reply);
    ASSERT_EQ(3u, atomic_load(&h->dns_observations));
    stop(h); PASS();
}

TEST typed_patterns_roundtrip_and_replace_real_dns_atomically(void) {
    const char *initial =
        "{\"groups\":[{\"id\":\"aabbccdd\",\"name\":\"Patterns\",\"enable\":true,\"priority\":300,\"rules\":[{\"id\":\"00000"
        "001\",\"type\":\"namespace\",\"rule\":\" Example.TEST. \",\"address\":\"192.0.2.7\",\"enable\":true},{\"id\":\"000"
        "00002\",\"type\":\"namespace\",\"rule\":\" Example.TEST. \",\"address\":\"2001:db8::7\",\"enable\":true},{\"id\":"
        "\"00000003\",\"type\":\"wildcard\",\"rule\":\" *.WILD.test \",\"address\":\"192.0.2.7\",\"enable\":true},{\"id\":\""
        "00000004\",\"type\":\"wildcard\",\"rule\":\" *.WILD.test \",\"address\":\"2001:db8::7\",\"enable\":true},{\"id\":"
        "\"00000005\",\"type\":\"regex\",\"rule\":\"(?-i)^UP\\\\D\\\\.regex\\\\.test$\",\"address\":\"192.0.2.7\",\"enable\":tr"
        "ue},{\"id\":\"00000006\",\"type\":\"regex\",\"rule\":\"(?-i)^UP\\\\D\\\\.regex\\\\.test$\",\"address\":\"2001:db8::7\""
        ",\"enable\":true}]},{\"id\":\"11223344\",\"name\":\"Fallback\",\"enable\":true,\"priority\":100,\"rules\":[{\"id\""
        ":\"00000007\",\"type\":\"namespace\",\"rule\":\"test\",\"address\":\"192.0.2.5\",\"enable\":true},{\"id\":\"0000000"
        "8\",\"type\":\"namespace\",\"rule\":\"test\",\"address\":\"2001:db8::5\",\"enable\":true}]}]}";
    harness_t *h = start(false, false); ASSERT(h); cJSON *saved = NULL;
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", initial, &saved));
    cJSON *group = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(saved, "groups"), 0);
    cJSON *rows = cJSON_GetObjectItemCaseSensitive(group, "rules");
    ASSERT_STR_EQ("namespace", field(cJSON_GetArrayItem(rows, 0), "type")->valuestring);
    ASSERT_STR_EQ("example.test", field(cJSON_GetArrayItem(rows, 0), "rule")->valuestring);
    ASSERT_STR_EQ("wildcard", field(cJSON_GetArrayItem(rows, 2), "type")->valuestring);
    ASSERT_STR_EQ("*.wild.test", field(cJSON_GetArrayItem(rows, 2), "rule")->valuestring);
    ASSERT_STR_EQ("regex", field(cJSON_GetArrayItem(rows, 4), "type")->valuestring);
    ASSERT_STR_EQ("(?-i)^UP\\D\\.regex\\.test$", field(cJSON_GetArrayItem(rows, 4), "rule")->valuestring);
    cJSON *get = NULL;
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/groups", NULL, &get));
    ASSERT(cJSON_Compare(saved, get, true)); cJSON_Delete(get);
    const struct { const char *name; uint16_t type; bool tcp; unsigned byte; } queries[] = {
        {"_service.EXAMPLE.test", MT_DNS_TYPE_A, false, 7},
        {"A.B.wild.test", MT_DNS_TYPE_AAAA, true, 7},
        {"UPA.regex.test", MT_DNS_TYPE_A, true, 7},
        {"upA.regex.test", MT_DNS_TYPE_A, false, 5}, /* (?-i) honored */
    };
    for (size_t i = 0; i < sizeof(queries) / sizeof(queries[0]); i++) {
        mt_dns_msg_t *reply = dns_request(h, queries[i].name, queries[i].type, queries[i].tcp); ASSERT(reply);
        ASSERT_EQ(1u, reply->n_answers);
        ASSERT_EQ(queries[i].byte, reply->answers[0].rdata[reply->answers[0].rdata_len - 1]);
        mt_dns_msg_free(reply);
    }
    /* A rejected regex (even when disabled) must change neither the active
     * compiled snapshot nor the persisted, previously working config. */
    cJSON *bad = cJSON_Duplicate(saved, true); ASSERT(bad);
    cJSON *bad_group = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(bad, "groups"), 0);
    cJSON *bad_rule = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(bad_group, "rules"), 4);
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(bad_rule, "rule", cJSON_CreateString("[")));
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(bad_rule, "enable", cJSON_CreateFalse()));
    char *body = cJSON_PrintUnformatted(bad); ASSERT(body);
    ASSERT_EQ(400, request(h, "PUT", "/api/v1/hosts/groups", body, NULL));
    free(body); cJSON_Delete(bad);
    mt_dns_msg_t *reply = dns_request(h, "UPA.regex.test", MT_DNS_TYPE_AAAA, true); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(7u, reply->answers[0].rdata[15]); mt_dns_msg_free(reply);
    mt_config_t disk = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&disk));
    ASSERT_EQ(MT_OK, mt_config_load_file(&disk, h->path));
    ASSERT_STR_EQ("regex", disk.hosts.groups[0]->rules[4]->type);
    ASSERT_STR_EQ("(?-i)^UP\\D\\.regex\\.test$", disk.hosts.groups[0]->rules[4]->rule);
    mt_config_clear(&disk);
    /* Change both the matching scope and its addresses. The old name must
     * immediately use the lower-priority group instead of stale matches. */
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(rows, 0), "rule", cJSON_CreateString("other.test")));
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(rows, 1), "rule", cJSON_CreateString("other.test")));
    for (int i = 0; i < 6; i++) {
        cJSON *row = cJSON_GetArrayItem(rows, i);
        if (i % 2) { ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(row, "enable", cJSON_CreateFalse())); }
        else { ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(row, "address", cJSON_CreateString("192.0.2.9"))); }
    }
    body = cJSON_PrintUnformatted(saved); ASSERT(body);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", body, NULL)); free(body);
    reply = dns_request(h, "api.example.test", MT_DNS_TYPE_A, false); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(5u, reply->answers[0].rdata[3]); mt_dns_msg_free(reply);
    reply = dns_request(h, "api.other.test", MT_DNS_TYPE_A, true); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(9u, reply->answers[0].rdata[3]); mt_dns_msg_free(reply);
    reply = dns_request(h, "a.wild.test", MT_DNS_TYPE_AAAA, false); ASSERT(reply);
    ASSERT_EQ(0u, reply->n_answers); ASSERT_EQ(0u, reply->flags & 15u); mt_dns_msg_free(reply);
    cJSON_Delete(saved); stop(h); PASS();
}

TEST invalid_replace_and_collection_id_collisions_leave_previous_config(void) {
    harness_t *h = start(false, false); ASSERT(h);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", group_body, NULL));
    const char *bad = "{\"groups\":[{\"id\":\"11111111\",\"name\":\"Bad\",\"enable\":true,"
        "\"rules\":[{\"rule\":\"example.test\",\"address\":\"garbage\"}]}]}";
    ASSERT_EQ(400, request(h, "PUT", "/api/v1/hosts/groups", bad, NULL));
    /* Groups and subscriptions have independent editor namespaces. */
    const char *independent = "{\"subscriptions\":[{\"id\":\"aabbccdd\",\"name\":\"Same ID\",\"url\":\"https://example.test/hosts\",\"rules\":[]}]}";
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions", independent, NULL));
    const char *collision = "{\"subscriptions\":[{\"id\":\"11223344\",\"name\":\"Duplicate row ID\",\"url\":\"https://example.test/hosts\",\"rules\":["
        "{\"id\":\"11223344\",\"rule\":\"example.test\",\"address\":\"192.0.2.1\"}]}]}";
    ASSERT_EQ(409, request(h, "PUT", "/api/v1/hosts/subscriptions", collision, NULL));
    const char *nul = "{\"groups\":[{\"id\":\"11111111\",\"name\":\"Bad\\u0000hidden\",\"rules\":[]}]}";
    ASSERT_EQ(400, request(h, "PUT", "/api/v1/hosts/groups", nul, NULL));
    cJSON *out = NULL; ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/groups", NULL, &out));
    ASSERT_STR_EQ("Telegram", field(cJSON_GetArrayItem(field(out, "groups"), 0), "name")->valuestring);
    cJSON_Delete(out); stop(h); PASS();
}

TEST individual_row_addresses_survive_api_disk_and_udp_tcp_dns(void) {
    const char *body = "{\"groups\":[{\"id\":\"aabbccdd\",\"name\":\"Discord\",\"enable\":true,\"rules\":["
        "{\"id\":\"00000001\",\"rule\":\"discord.com\",\"address\":\"162.159.138.232\",\"enable\":true},"
        "{\"id\":\"00000002\",\"rule\":\"discord.com\",\"address\":\"162.159.137.232\",\"enable\":true},"
        "{\"id\":\"00000003\",\"rule\":\"discord.com\",\"address\":\"162.159.128.233\",\"enable\":true},"
        "{\"id\":\"00000004\",\"rule\":\"discord.com\",\"address\":\"162.159.135.232\",\"enable\":true}]}]}";
    harness_t *h = start(false, false); ASSERT(h); cJSON *saved = NULL;
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", body, &saved));
    cJSON *group = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(saved, "groups"), 0);
    cJSON *rows = cJSON_GetObjectItemCaseSensitive(group, "rules");
    ASSERT_EQ(4, cJSON_GetArraySize(rows)); ASSERT(!field(group, "ipv4")); ASSERT(!field(group, "ipv6"));
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        mt_dns_msg_t *reply = dns_request(h, "discord.com", MT_DNS_TYPE_A, tcp != 0); ASSERT(reply);
        ASSERT_EQ(4u, reply->n_answers); mt_dns_msg_free(reply);
    }
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(rows, 1), "enable", cJSON_CreateFalse()));
    char *changed = cJSON_PrintUnformatted(saved); ASSERT(changed);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", changed, NULL)); free(changed);
    mt_dns_msg_t *reply = dns_request(h, "discord.com", MT_DNS_TYPE_A, false); ASSERT(reply);
    ASSERT_EQ(3u, reply->n_answers); ASSERT_EQ(138u, reply->answers[0].rdata[2]);
    ASSERT_EQ(128u, reply->answers[1].rdata[2]); ASSERT_EQ(135u, reply->answers[2].rdata[2]); mt_dns_msg_free(reply);
    /* A duplicate pair, even disabled, must not replace the valid live list. */
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(rows, 1), "address", cJSON_CreateString("162.159.138.232")));
    changed = cJSON_PrintUnformatted(saved); ASSERT(changed);
    ASSERT_EQ(409, request(h, "PUT", "/api/v1/hosts/groups", changed, NULL)); free(changed);
    reply = dns_request(h, "discord.com", MT_DNS_TYPE_A, true); ASSERT(reply);
    ASSERT_EQ(3u, reply->n_answers); mt_dns_msg_free(reply);
    mt_config_t disk = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&disk));
    ASSERT_EQ(MT_OK, mt_config_load_file(&disk, h->path)); ASSERT_EQ(4u, disk.hosts.groups[0]->n_rules);
    ASSERT(!disk.hosts.groups[0]->rules[1]->enable);
    ASSERT_STR_EQ("162.159.137.232", disk.hosts.groups[0]->rules[1]->address);
    mt_config_clear(&disk); cJSON_Delete(saved); stop(h); PASS();
}

TEST missing_rule_address_cannot_replace_saved_hosts(void) {
    const char *body = "{\"groups\":[{\"id\":\"aabbccdd\",\"name\":\"Legacy\",\"enable\":true,"
        "\"ipv4\":\"192.0.2.1\",\"ipv6\":\"2001:0DB8::1\",\"rules\":["
        "{\"id\":\"00000001\",\"name\":\"old label\",\"rule\":\"example.test\",\"enable\":true}]}]}";
    harness_t *h = start(false, false); ASSERT(h); cJSON *saved = NULL;
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", group_body, &saved));
    ASSERT_EQ(400, request(h, "PUT", "/api/v1/hosts/groups", body, NULL));
    cJSON *current = NULL;
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/groups", NULL, &current));
    ASSERT(cJSON_Compare(saved, current, true)); cJSON_Delete(current);
    mt_dns_msg_t *reply = dns_request(h, "my.telegram.org", MT_DNS_TYPE_AAAA, true); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(1u, reply->answers[0].rdata[15]); mt_dns_msg_free(reply);
    cJSON_Delete(saved); stop(h); PASS();
}

TEST specific_rules_override_general_rules_through_api_and_udp_tcp(void) {
    const char *body = "{\"groups\":["
        "{\"id\":\"11111111\",\"name\":\"General\",\"enable\":true,\"priority\":300,\"rules\":["
        "{\"id\":\"00000001\",\"type\":\"namespace\",\"rule\":\"bla2.com\",\"address\":\"192.0.2.10\",\"enable\":true},"
        "{\"id\":\"00000002\",\"type\":\"namespace\",\"rule\":\"bla2.com\",\"address\":\"2001:db8::a\",\"enable\":true}]},"
        "{\"id\":\"22222222\",\"name\":\"Specific\",\"enable\":true,\"priority\":300,\"rules\":["
        "{\"id\":\"00000003\",\"type\":\"namespace\",\"rule\":\"bla3.bla2.com\",\"address\":\"192.0.2.20\",\"enable\":true},"
        "{\"id\":\"00000004\",\"type\":\"namespace\",\"rule\":\"bla3.bla2.com\",\"address\":\"2001:db8::14\",\"enable\":true}]},"
        "{\"id\":\"33333333\",\"name\":\"Exact\",\"enable\":true,\"priority\":300,\"rules\":["
        "{\"id\":\"00000005\",\"type\":\"domain\",\"rule\":\"bla4.bla3.bla2.com\",\"address\":\"192.0.2.30\",\"enable\":true},"
        "{\"id\":\"00000006\",\"type\":\"domain\",\"rule\":\"bla4.bla3.bla2.com\",\"address\":\"192.0.2.31\",\"enable\":true}]}]}";
    harness_t *h = start(false, false); ASSERT(h); cJSON *saved = NULL;
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", body, &saved));
    const struct { const char *name; uint16_t type; size_t count; uint8_t last; } queries[] = {
        {"bla2.com", MT_DNS_TYPE_A, 1, 10},
        {"bla3.bla2.com", MT_DNS_TYPE_A, 1, 20},
        {"bla4.bla3.bla2.com", MT_DNS_TYPE_A, 2, 30},
        {"bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, 0, 0},
        {"child.bla4.bla3.bla2.com", MT_DNS_TYPE_A, 1, 20},
        {"child.bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, 1, 20},
        {"a.b.c.bla2.com", MT_DNS_TYPE_A, 1, 10},
        {"a.b.c.bla2.com", MT_DNS_TYPE_AAAA, 1, 10},
    };
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        for (size_t i = 0; i < sizeof(queries) / sizeof(queries[0]); i++) {
            mt_dns_msg_t *reply = dns_request(h, queries[i].name, queries[i].type, tcp != 0); ASSERT(reply);
            ASSERT_EQ(0u, reply->flags & 15u); ASSERT_EQ(queries[i].count, reply->n_answers);
            for (size_t j = 0; j < reply->n_answers; j++) {
                ASSERT_EQ((unsigned)queries[i].last + (unsigned)j,
                    reply->answers[j].rdata[reply->answers[j].rdata_len - 1]);
            }
            mt_dns_msg_free(reply);
        }
    }
    /* Disabling the exact rows publishes a new selection immediately. */
    cJSON *groups = cJSON_GetObjectItemCaseSensitive(saved, "groups");
    cJSON *rows = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(groups, 2), "rules");
    for (int i = 0; i < 2; i++) {
        ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(rows, i), "enable", cJSON_CreateFalse()));
    }
    char *changed = cJSON_PrintUnformatted(saved); ASSERT(changed);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", changed, NULL)); free(changed);
    mt_dns_msg_t *reply = dns_request(h, "bla4.bla3.bla2.com", MT_DNS_TYPE_AAAA, true); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(20u, reply->answers[0].rdata[15]); mt_dns_msg_free(reply);
    /* An explicitly higher group priority still overrides specificity. */
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(groups, 0), "priority", cJSON_CreateNumber(400)));
    changed = cJSON_PrintUnformatted(saved); ASSERT(changed);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", changed, NULL)); free(changed);
    reply = dns_request(h, "bla4.bla3.bla2.com", MT_DNS_TYPE_A, false); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(10u, reply->answers[0].rdata[3]); mt_dns_msg_free(reply);
    cJSON_Delete(saved); stop(h); PASS();
}

TEST hosts_collection_uses_existing_large_rule_request_budget(void) {
    harness_t *h = start(false, false); ASSERT(h);
    size_t length = MT_HTTPD_MAX_BODY_BYTES + 64;
    char *body = malloc(length + 1); ASSERT(body);
    memset(body, ' ', length); memcpy(body, "{\"groups\":[]}", 13); body[length] = 0;
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", body, NULL));
    free(body); stop(h); PASS();
}

TEST persistence_failure_reports_applied_and_complete_collection(void) {
    harness_t *h = start(true, false); ASSERT(h); cJSON *out = NULL;
    ASSERT_EQ(500, request(h, "PUT", "/api/v1/hosts/groups", group_body, &out));
    ASSERT_STR_EQ("PERSISTENCE_FAILED", field(out, "code")->valuestring); ASSERT(cJSON_IsTrue(field(out, "applied")));
    ASSERT_EQ(1, cJSON_GetArraySize(field(out, "groups"))); cJSON_Delete(out);
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/groups", NULL, &out)); ASSERT_EQ(1, cJSON_GetArraySize(field(out, "groups")));
    cJSON_Delete(out); stop(h); PASS();
}

TEST config_import_preserves_omitted_hosts_and_clears_explicit_empty_hosts(void) {
    harness_t *h = start(false, false); ASSERT(h); cJSON *snapshot = NULL;
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", group_body, NULL));
    ASSERT_EQ(200, request(h, "GET", "/api/v1/system/config/snapshot", NULL, &snapshot));
    cJSON *config = cJSON_GetObjectItemCaseSensitive(snapshot, "config");
    ASSERT(cJSON_IsObject(field(config, "hosts")));
    cJSON_DeleteItemFromObjectCaseSensitive(config, "hosts");
    char *body = cJSON_PrintUnformatted(snapshot); ASSERT(body);
    ASSERT_EQ(200, request(h, "POST", "/api/v1/system/config/apply", body, NULL));
    free(body); cJSON_Delete(snapshot); snapshot = NULL;
    cJSON *out = NULL;
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/groups", NULL, &out));
    ASSERT_EQ(1, cJSON_GetArraySize(field(out, "groups"))); cJSON_Delete(out);
    ASSERT_EQ(200, request(h, "GET", "/api/v1/system/config/snapshot", NULL, &snapshot));
    config = cJSON_GetObjectItemCaseSensitive(snapshot, "config");
    cJSON *empty = cJSON_CreateObject(); ASSERT(empty);
    ASSERT(cJSON_AddArrayToObject(empty, "groups")); ASSERT(cJSON_AddArrayToObject(empty, "subscriptions"));
    ASSERT(cJSON_ReplaceItemInObjectCaseSensitive(config, "hosts", empty));
    body = cJSON_PrintUnformatted(snapshot); ASSERT(body);
    ASSERT_EQ(200, request(h, "POST", "/api/v1/system/config/apply", body, NULL));
    free(body); cJSON_Delete(snapshot);
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/groups", NULL, &out));
    ASSERT_EQ(0, cJSON_GetArraySize(field(out, "groups"))); cJSON_Delete(out);
    stop(h); PASS();
}

TEST sync_persistence_failure_returns_the_complete_subscription_collection(void) {
    harness_t *h = start(true, false); ASSERT(h); char body[512];
    snprintf(body, sizeof(body), "{\"subscriptions\":[{\"id\":\"11223344\",\"name\":\"Feed\","
        "\"url\":\"http://127.0.0.1:%u/source\",\"rules\":[]}]}", h->port);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions?save=false", body, NULL));
    cJSON *out = NULL;
    ASSERT_EQ(500, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", NULL, &out));
    ASSERT_STR_EQ("PERSISTENCE_FAILED", field(out, "code")->valuestring);
    ASSERT(cJSON_IsTrue(field(out, "applied")));
    ASSERT_EQ(1, cJSON_GetArraySize(field(out, "subscriptions")));
    const cJSON *sub = cJSON_GetArrayItem(field(out, "subscriptions"), 0);
    ASSERT_EQ(3, cJSON_GetArraySize(field(sub, "rules")));
    cJSON_Delete(out); stop(h); PASS();
}

TEST nfqueue_conflict_is_explicit_in_both_directions(void) {
    harness_t *h = start(false, true); ASSERT(h);
    ASSERT_EQ(409, request(h, "PUT", "/api/v1/hosts/groups", group_body, NULL)); stop(h);
    h = start(false, false); ASSERT(h);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/groups", group_body, NULL));
    cJSON *settings = NULL;
    ASSERT_EQ(200, request(h, "GET", "/api/v1/system/settings", NULL, &settings));
    cJSON *payload = cJSON_CreateObject();
    cJSON_AddItemToObject(payload, "revision", cJSON_Duplicate(field(settings, "revision"), true));
    cJSON *candidate = cJSON_Duplicate(field(settings, "settings"), true); ASSERT(candidate);
    cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetObjectItemCaseSensitive(candidate, "dnsProxy"), "mode", cJSON_CreateString("nfqueue"));
    cJSON_AddItemToObject(payload, "settings", candidate);
    char *body = cJSON_PrintUnformatted(payload); ASSERT(body); cJSON *out = NULL;
    ASSERT_EQ(409, request(h, "POST", "/api/v1/system/settings/preview", body, &out));
    ASSERT_STR_EQ("HOSTS_REQUIRE_PROXY", field(out, "code")->valuestring);
    free(body); cJSON_Delete(payload); cJSON_Delete(settings); cJSON_Delete(out); stop(h); PASS();
}

TEST async_preview_and_sync_preserve_ids_and_disabled_pairs_on_failure(void) {
    harness_t *h = start(false, false); ASSERT(h);
    char path[256]; snprintf(path, sizeof(path), "/api/v1/hosts/subscriptions/rules?url=http://127.0.0.1:%u/source", h->port);
    cJSON *preview = NULL; ASSERT_EQ(200, request(h, "GET", path, NULL, &preview));
    ASSERT_EQ(3, cJSON_GetArraySize(field(preview, "rules")));
    cJSON *payload = cJSON_CreateObject(), *subs = cJSON_AddArrayToObject(payload, "subscriptions"), *sub = cJSON_CreateObject();
    cJSON_AddItemToArray(subs, sub); cJSON_AddStringToObject(sub, "id", "11223344"); cJSON_AddStringToObject(sub, "name", "Feed");
    char url[128]; snprintf(url, sizeof(url), "http://127.0.0.1:%u/source", h->port);
    cJSON_AddStringToObject(sub, "url", url); cJSON_AddBoolToObject(sub, "enable", true);
    cJSON *rows = cJSON_Duplicate(field(preview, "rules"), true); ASSERT(rows);
    cJSON *first = cJSON_GetArrayItem(rows, 0); char id[MT_ID_STR_LEN]; snprintf(id, sizeof(id), "%s", field(first, "id")->valuestring);
    cJSON_ReplaceItemInObjectCaseSensitive(first, "enable", cJSON_CreateFalse()); cJSON_AddItemToObject(sub, "rules", rows);
    char *body = cJSON_PrintUnformatted(payload); ASSERT(body);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions", body, NULL));
    cJSON *out = NULL; ASSERT_EQ(200, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", NULL, &out));
    const cJSON *first_after = cJSON_GetArrayItem(field(out, "rules"), 0);
    ASSERT_STR_EQ(id, field(first_after, "id")->valuestring); ASSERT(cJSON_IsFalse(field(first_after, "enable")));
    cJSON_Delete(out); out = NULL;
    ASSERT_EQ(409, request(h, "PUT", "/api/v1/hosts/subscriptions", body, &out));
    ASSERT_STR_EQ("SUBSCRIPTION_CHANGED", field(out, "code")->valuestring);
    cJSON_Delete(out); out = NULL;
    /* Malformed new content must never replace a working downloaded set. */
    atomic_store(&h->source, "this is not a hosts file\n");
    ASSERT_EQ(400, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", NULL, NULL));
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/subscriptions", NULL, &out));
    const cJSON *saved = cJSON_GetArrayItem(field(out, "subscriptions"), 0);
    ASSERT_EQ(3, cJSON_GetArraySize(field(saved, "rules")));
    ASSERT_STR_EQ(id, field(cJSON_GetArrayItem(field(saved, "rules"), 0), "id")->valuestring);
    free(body); cJSON_Delete(payload); cJSON_Delete(preview); cJSON_Delete(out); stop(h); PASS();
}

TEST subscription_download_interface_previews_and_roundtrips_with_system_default(void) {
    harness_t *h = start(false, false); ASSERT(h);
    char path[256], body[512]; cJSON *out = NULL;
    snprintf(path, sizeof(path), "/api/v1/hosts/subscriptions/rules?url=http://127.0.0.1:%u/source&fetchInterface=lo", h->port);
    ASSERT_EQ(200, request(h, "GET", path, NULL, &out));
    ASSERT_EQ(3, cJSON_GetArraySize(field(out, "rules"))); cJSON_Delete(out);
    ASSERT_EQ(1u, atomic_load(&h->source_requests));
    const struct { const char *query; int status; } invalid[] = {
        {"fetchInterface=mt-missing0", 502}, {"fetchInterface=blackhole", 400},
        {"fetchInterface=host!lo", 400}, {"fetchInterface=lo%20eth0", 400},
        {"fetchInterface=%00lo", 400}, {"fetchInterface%00=lo", 400},
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        snprintf(path, sizeof(path), "/api/v1/hosts/subscriptions/rules?url=http://127.0.0.1:%u/source&%s", h->port, invalid[i].query);
        ASSERT_EQ(invalid[i].status, request(h, "GET", path, NULL, NULL));
    }
    ASSERT_EQ(1u, atomic_load(&h->source_requests)); /* No fallback after a failed device selection. */
    snprintf(body, sizeof(body), "{\"subscriptions\":[{\"id\":\"11223344\",\"name\":\"Feed\","
        "\"url\":\"http://127.0.0.1:%u/source\",\"fetchInterface\":\"lo\",\"rules\":[]}]}", h->port);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions", body, &out));
    ASSERT_STR_EQ("lo", field(cJSON_GetArrayItem(field(out, "subscriptions"), 0), "fetchInterface")->valuestring);
    cJSON_Delete(out); out = NULL;
    ASSERT_EQ(200, request(h, "GET", "/api/v1/system/config/snapshot", NULL, &out));
    const cJSON *hosts = field(field(out, "config"), "hosts");
    const cJSON *sub = cJSON_GetArrayItem(field(hosts, "subscriptions"), 0);
    ASSERT_STR_EQ("lo", field(sub, "fetch_interface")->valuestring); ASSERT(!field(sub, "fetchInterface"));
    char *snapshot = cJSON_PrintUnformatted(out); ASSERT(snapshot);
    ASSERT_EQ(200, request(h, "POST", "/api/v1/system/config/apply", snapshot, NULL));
    free(snapshot); cJSON_Delete(out);
    ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/subscriptions", NULL, &out));
    ASSERT_STR_EQ("lo", field(cJSON_GetArrayItem(field(out, "subscriptions"), 0), "fetchInterface")->valuestring);
    cJSON_Delete(out);
    mt_config_t disk = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&disk));
    ASSERT_EQ(MT_OK, mt_config_load_file(&disk, h->path)); ASSERT_STR_EQ("lo", disk.hosts.subscriptions[0]->fetch_iface);
    mt_config_clear(&disk);
    /* Hosts PUT replaces the complete collection; absent/null/empty all mean
     * System, while a manual-sync omission has the distinct saved-value rule. */
    const char *defaults[] = {"", ",\"fetchInterface\":null", ",\"fetchInterface\":\"\""};
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
        ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions", body, NULL));
        char cleared[512]; snprintf(cleared, sizeof(cleared), "{\"subscriptions\":[{\"id\":\"11223344\",\"name\":\"Feed\","
            "\"url\":\"http://127.0.0.1:%u/source\",\"rules\":[]%s}]}", h->port, defaults[i]);
        ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions", cleared, &out));
        ASSERT(!field(cJSON_GetArrayItem(field(out, "subscriptions"), 0), "fetchInterface")); cJSON_Delete(out);
        ASSERT_EQ(MT_OK, mt_config_init_defaults(&disk));
        ASSERT_EQ(MT_OK, mt_config_load_file(&disk, h->path)); ASSERT(disk.hosts.subscriptions[0]->fetch_iface == NULL);
        mt_config_clear(&disk);
    }
    stop(h); PASS();
}

TEST manual_download_override_is_temporary_and_failures_keep_cached_hosts(void) {
    harness_t *h = start(false, false); ASSERT(h); char body[512]; cJSON *out = NULL;
    snprintf(body, sizeof(body), "{\"subscriptions\":[{\"id\":\"11223344\",\"name\":\"Feed\",\"enable\":true,"
        "\"url\":\"http://127.0.0.1:%u/source\",\"fetchInterface\":\"mt-missing0\",\"lastUpdate\":50,"
        "\"rules\":[{\"id\":\"00000001\",\"rule\":\"old.test\",\"address\":\"192.0.2.9\",\"enable\":true}]}]}", h->port);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions", body, &out));
    cJSON *cached = cJSON_Duplicate(cJSON_GetArrayItem(field(out, "subscriptions"), 0), true); ASSERT(cached); cJSON_Delete(out);
    const char *saved[] = {NULL, "{}", "{\"fetchInterface\":null}"};
    for (size_t i = 0; i < sizeof(saved) / sizeof(saved[0]); i++) {
        ASSERT_EQ(502, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", saved[i], NULL));
        ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/subscriptions", NULL, &out));
        ASSERT(cJSON_Compare(cached, cJSON_GetArrayItem(field(out, "subscriptions"), 0), true)); cJSON_Delete(out);
    }
    ASSERT_EQ(0u, atomic_load(&h->source_requests));
    mt_dns_msg_t *reply = dns_request(h, "old.test", MT_DNS_TYPE_A, false); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(9u, reply->answers[0].rdata[3]); mt_dns_msg_free(reply); cJSON_Delete(cached);
    const char *overrides[] = {"lo", ""};
    for (size_t i = 0; i < sizeof(overrides) / sizeof(overrides[0]); i++) {
        snprintf(body, sizeof(body), "{\"fetchInterface\":\"%s\"}", overrides[i]);
        ASSERT_EQ(200, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", body, &out));
        ASSERT_EQ(3, cJSON_GetArraySize(field(out, "rules")));
        ASSERT_STR_EQ("mt-missing0", field(out, "fetchInterface")->valuestring);
        cached = out; out = NULL;
        ASSERT_EQ(502, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", NULL, NULL));
        ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/subscriptions", NULL, &out));
        ASSERT(cJSON_Compare(cached, cJSON_GetArrayItem(field(out, "subscriptions"), 0), true));
        cJSON_Delete(cached); cJSON_Delete(out);
        mt_config_t disk = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&disk));
        ASSERT_EQ(MT_OK, mt_config_load_file(&disk, h->path));
        ASSERT_STR_EQ("mt-missing0", disk.hosts.subscriptions[0]->fetch_iface); ASSERT_EQ(3u, disk.hosts.subscriptions[0]->n_rules);
        mt_config_clear(&disk);
    }
    ASSERT_EQ(2u, atomic_load(&h->source_requests));
    reply = dns_request(h, "example.test", MT_DNS_TYPE_AAAA, true); ASSERT(reply);
    ASSERT_EQ(1u, reply->n_answers); ASSERT_EQ(1u, reply->answers[0].rdata[15]); mt_dns_msg_free(reply);
    stop(h); PASS();
}

TEST invalid_download_interfaces_cannot_mutate_fetch_or_replace_cached_hosts(void) {
    harness_t *h = start(false, false); ASSERT(h); char body[512]; cJSON *cached = NULL;
    snprintf(body, sizeof(body), "{\"subscriptions\":[{\"id\":\"11223344\",\"name\":\"Feed\","
        "\"url\":\"http://127.0.0.1:%u/source\",\"fetchInterface\":\"lo\",\"rules\":[]}]}", h->port);
    ASSERT_EQ(200, request(h, "PUT", "/api/v1/hosts/subscriptions", body, &cached));
    const char *invalid[] = {"123", "true", "{}", "[]", "\"blackhole\"", "\"host!lo\"",
        "\"lo eth0\"", "\"abcdefghijklmnop\"", "\"..\"", "\"\\u0000lo\"", "\"lo\\u0000bad\""};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        snprintf(body, sizeof(body), "{\"fetchInterface\":%s}", invalid[i]);
        ASSERT_EQ(400, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", body, NULL));
        snprintf(body, sizeof(body), "{\"subscriptions\":[{\"id\":\"11223344\",\"name\":\"Changed\","
            "\"url\":\"http://127.0.0.1:%u/source\",\"fetchInterface\":%s,\"rules\":[]}]}", h->port, invalid[i]);
        ASSERT_EQ(400, request(h, "PUT", "/api/v1/hosts/subscriptions", body, NULL));
    }
    const char *invalid_bodies[] = {"[]", "null", "{", "{\"url\":\"https://other.test/hosts\"}",
        "{\"fetchInterface\":\"lo\",\"rules\":[]}", "{\"fetchInterface\":\"lo\",\"fetchInterface\":\"\"}"};
    for (size_t i = 0; i < sizeof(invalid_bodies) / sizeof(invalid_bodies[0]); i++) {
        ASSERT_EQ(400, request(h, "POST", "/api/v1/hosts/subscriptions/11223344/sync", invalid_bodies[i], NULL));
    }
    ASSERT_EQ(0u, atomic_load(&h->source_requests));
    cJSON *out = NULL; ASSERT_EQ(200, request(h, "GET", "/api/v1/hosts/subscriptions", NULL, &out));
    ASSERT(cJSON_Compare(cached, out, true)); cJSON_Delete(cached); cJSON_Delete(out);
    mt_config_t disk = {0}; ASSERT_EQ(MT_OK, mt_config_init_defaults(&disk));
    ASSERT_EQ(MT_OK, mt_config_load_file(&disk, h->path)); ASSERT_STR_EQ("lo", disk.hosts.subscriptions[0]->fetch_iface);
    mt_config_clear(&disk); stop(h); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv) {
    mt_sub_fetch_global_init(); GREATEST_MAIN_BEGIN();
    RUN_TEST(put_hosts_returns_canonical_data_and_persists_without_routing_changes);
    RUN_TEST(http_edits_immediately_answer_real_loopback_udp_and_tcp_dns);
    RUN_TEST(typed_patterns_roundtrip_and_replace_real_dns_atomically);
    RUN_TEST(invalid_replace_and_collection_id_collisions_leave_previous_config);
    RUN_TEST(individual_row_addresses_survive_api_disk_and_udp_tcp_dns);
    RUN_TEST(missing_rule_address_cannot_replace_saved_hosts);
    RUN_TEST(specific_rules_override_general_rules_through_api_and_udp_tcp);
    RUN_TEST(hosts_collection_uses_existing_large_rule_request_budget);
    RUN_TEST(persistence_failure_reports_applied_and_complete_collection);
    RUN_TEST(config_import_preserves_omitted_hosts_and_clears_explicit_empty_hosts);
    RUN_TEST(sync_persistence_failure_returns_the_complete_subscription_collection);
    RUN_TEST(nfqueue_conflict_is_explicit_in_both_directions);
    RUN_TEST(async_preview_and_sync_preserve_ids_and_disabled_pairs_on_failure);
    RUN_TEST(subscription_download_interface_previews_and_roundtrips_with_system_default);
    RUN_TEST(manual_download_override_is_temporary_and_failures_keep_cached_hosts);
    RUN_TEST(invalid_download_interfaces_cannot_mutate_fetch_or_replace_cached_hosts);
    mt_sub_fetch_global_cleanup(); GREATEST_MAIN_END();
}
