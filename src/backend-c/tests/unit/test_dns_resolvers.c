#define _GNU_SOURCE
#include "greatest.h"
#include "magitrickle/dns_resolvers.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char fixture_root[128];

static bool fixture_start(void)
{
    (void)snprintf(fixture_root, sizeof(fixture_root), "/tmp/mt-dns-resolvers-XXXXXX");
    return mkdtemp(fixture_root) != NULL;
}

static void remove_tree(const char *path)
{
    DIR *dir = opendir(path);
    if (!dir) { (void)unlink(path); return; }
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) { continue; }
        char child[512];
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) { continue; }
        struct stat st;
        if (!lstat(child, &st) && S_ISDIR(st.st_mode)) { remove_tree(child); }
        else { (void)unlink(child); }
    }
    closedir(dir);
    (void)rmdir(path);
}

static bool write_bytes(const char *path, const void *data, size_t length)
{
    FILE *file = fopen(path, "wb");
    if (!file) { return false; }
    bool ok = fwrite(data, 1, length, file) == length;
    if (fclose(file)) { ok = false; }
    return ok;
}

static bool write_stat(unsigned pid, unsigned long long start)
{
    char path[256], data[512];
    (void)snprintf(path, sizeof(path), "%s/%u/stat", fixture_root, pid);
    int n = snprintf(data, sizeof(data), "%u (name with ) spaces) S", pid);
    if (n < 0) { return false; }
    size_t used = (size_t)n;
    for (unsigned field = 4; field < 22; ++field) {
        memcpy(data + used, " 0", 2); used += 2;
    }
    n = snprintf(data + used, sizeof(data) - used, " %llu 0 0\n", start);
    return n >= 0 && (size_t)n < sizeof(data) - used && write_bytes(path, data, used + (size_t)n);
}

static bool write_cmdline(unsigned pid, const char *const *args, size_t count)
{
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/%u/cmdline", fixture_root, pid);
    FILE *file = fopen(path, "wb");
    if (!file) { return false; }
    bool ok = true;
    for (size_t i = 0; i < count; ++i) {
        size_t length = strlen(args[i]) + 1;
        if (fwrite(args[i], 1, length, file) != length) { ok = false; break; }
    }
    if (fclose(file)) { ok = false; }
    return ok;
}

static bool make_process(unsigned pid, unsigned long long start,
                         const char *const *args, size_t count)
{
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/%u", fixture_root, pid);
    return mkdir(path, 0700) == 0 && write_stat(pid, start) && write_cmdline(pid, args, count);
}

static const mt_dns_resolver_t *lookup(mt_dns_resolvers_t *map, const char *ip, uint16_t port)
{
    uint8_t address[16];
    if (inet_pton(AF_INET, ip, address) == 1) { return mt_dns_resolvers_lookup(map, address, 4, port); }
    if (inet_pton(AF_INET6, ip, address) == 1) { return mt_dns_resolvers_lookup(map, address, 16, port); }
    return NULL;
}

static bool make_stubby(unsigned pid, const char *config, bool relative)
{
    char path[256], argument[256];
    (void)snprintf(path, sizeof(path), "%s/stubby-%u.yml", fixture_root, pid);
    if (!write_bytes(path, config, strlen(config))) { return false; }
    if (relative) { (void)snprintf(argument, sizeof(argument), "stubby-%u.yml", pid); }
    else { (void)snprintf(argument, sizeof(argument), "%s", path); }
    const char *args[] = {"/usr/sbin/stubby", "-C", argument};
    if (!make_process(pid, 1000 + pid, args, 3)) { return false; }
    if (relative) {
        (void)snprintf(path, sizeof(path), "%s/%u/cwd", fixture_root, pid);
        if (symlink(fixture_root, path)) { return false; }
    }
    return true;
}

static const char single_tls[] =
    "dns_transport_list: [GETDNS_TRANSPORT_TLS]\n"
    "listen_addresses: [127.0.0.1@40500, '0::1@40501']\n"
    "upstream_recursive_servers:\n"
    " - address_data: 1.1.1.1\n"
    "   tls_auth_name: cloudflare-dns.com\n"
    "   tls_port: 853\n";

TEST doh_discovers_exact_process_and_sanitizes_identity(void)
{
    ASSERT(fixture_start());
    const char *args[] = {"/usr/sbin/https_dns_proxy", "-a", "127.0.0.1", "-p", "40510",
        "-r", "https://user:secret@dns.google/dns-query?token=hidden#private", "-u", "nobody"};
    const char *ipv6[] = {"/opt/sbin/https-dns-proxy", "-a::1", "-p5054",
        "-rhttps://[2001:db8::53]:8443/dns-query?token=hidden"};
    const char *unrelated[] = {"https_dns_proxy_backup", "-a127.0.0.1", "-p5055", "-rhttps://dns.example/dns-query"};
    ASSERT(make_process(100, 1234, args, sizeof(args) / sizeof(args[0])));
    ASSERT(make_process(101, 1235, ipv6, sizeof(ipv6) / sizeof(ipv6[0])));
    ASSERT(make_process(102, 1236, unrelated, sizeof(unrelated) / sizeof(unrelated[0])));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root));
    ASSERT_EQ(2u, map.count);
    const mt_dns_resolver_t *entry = lookup(&map, "127.0.0.1", 40510);
    ASSERT(entry); ASSERT_EQ(MT_DNS_RESOLVER_DOH, entry->kind);
    ASSERT_STR_EQ("https://dns.google/dns-query", entry->label);
    ASSERT(mt_dns_resolvers_validate_entry(&map, entry, fixture_root));
    entry = lookup(&map, "::1", 5054);
    ASSERT(entry); ASSERT_STR_EQ("https://[2001:db8::53]:8443/dns-query", entry->label);
    ASSERT(!lookup(&map, "127.0.0.1", 5055));
    remove_tree(fixture_root); PASS();
}

TEST doh_rejects_guessed_listeners_and_malformed_arguments(void)
{
    ASSERT(fixture_start());
    const char *wildcard[] = {"https_dns_proxy", "-a0.0.0.0", "-p5053", "-rhttps://dns.example/dns-query"};
    const char *ipv6wild[] = {"https_dns_proxy", "-a::", "-p5054", "-rhttps://dns.example/dns-query"};
    const char *remote[] = {"https_dns_proxy", "-a192.168.1.1", "-p5055", "-rhttps://dns.example/dns-query"};
    const char *defaults[] = {"https_dns_proxy", "-rhttps://dns.example/dns-query"};
    const char *duplicate[] = {"https_dns_proxy", "-a127.0.0.1", "-p5056", "-p5057", "-rhttps://dns.example/dns-query"};
    const char *badport[] = {"https_dns_proxy", "-a127.0.0.1", "-p65536", "-rhttps://dns.example/dns-query"};
    const char *missing[] = {"https_dns_proxy", "-a127.0.0.1", "-p"};
    ASSERT(make_process(100, 1, wildcard, 4)); ASSERT(make_process(101, 2, ipv6wild, 4));
    ASSERT(make_process(102, 3, remote, 4)); ASSERT(make_process(103, 4, defaults, 2));
    ASSERT(make_process(104, 5, duplicate, 5)); ASSERT(make_process(105, 6, badport, 4));
    ASSERT(make_process(106, 7, missing, 3));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(0u, map.count);
    remove_tree(fixture_root); PASS();
}

TEST doh_openwrt_default_address_without_a_is_discovered(void)
{
    ASSERT(fixture_start());
    /* OpenWrt omits -a when the inherited listen_addr is 127.0.0.1. */
    const char *args[] = {"/usr/sbin/https-dns-proxy", "-r",
        "https://dns.google/dns-query", "-p", "5053", "-u", "nobody"};
    ASSERT(make_process(100, 1234, args, sizeof(args) / sizeof(args[0])));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(1u, map.count);
    const mt_dns_resolver_t *entry = lookup(&map, "127.0.0.1", 5053);
    ASSERT(entry); ASSERT_EQ(MT_DNS_RESOLVER_DOH, entry->kind);
    ASSERT_STR_EQ("https://dns.google/dns-query", entry->label);
    ASSERT(mt_dns_resolvers_validate_entry(&map, entry, fixture_root));
    ASSERT(!lookup(&map, "::1", 5053));
    remove_tree(fixture_root); PASS();
}

TEST invalid_urls_keep_numeric_endpoint_without_provider_guess(void)
{
    ASSERT(fixture_start());
    const char *urls[] = {"http://dns.example/dns-query", "https://dns.example/line\nbreak",
        "https:///dns-query", "https://dns.example:99999/dns-query", "https://[invalid]/dns-query",
        "https://dns.example\\@other.example/dns-query"};
    for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); ++i) {
        char port[16]; (void)snprintf(port, sizeof(port), "%u", 5100u + (unsigned)i);
        const char *args[] = {"https_dns_proxy", "-a127.0.0.1", "-p", port, "-r", urls[i]};
        ASSERT(make_process(100u + (unsigned)i, 1000u + i, args, 6));
    }
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root));
    ASSERT_EQ(sizeof(urls) / sizeof(urls[0]), map.count);
    for (size_t i = 0; i < map.count; ++i) {
        ASSERT_EQ(MT_DNS_RESOLVER_UNKNOWN, map.entries[i].kind);
        ASSERT_STR_EQ("", map.entries[i].label);
        ASSERT(!mt_dns_resolvers_validate_entry(&map, &map.entries[i], fixture_root));
    }
    remove_tree(fixture_root); PASS();
}

TEST conflicting_processes_and_table_capacity_suppress_labels(void)
{
    ASSERT(fixture_start());
    const char *a[] = {"https_dns_proxy", "-a127.0.0.1", "-p5053", "-rhttps://a.example/dns-query"};
    const char *b[] = {"https_dns_proxy", "-a127.0.0.1", "-p5053", "-rhttps://b.example/dns-query"};
    ASSERT(make_process(100, 1, a, 4)); ASSERT(make_process(101, 2, b, 4));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(1u, map.count);
    ASSERT(map.entries[0].ambiguous); ASSERT_STR_EQ("", map.entries[0].label);
    ASSERT(!mt_dns_resolvers_validate_entry(&map, &map.entries[0], fixture_root));
    remove_tree(fixture_root);
    ASSERT(fixture_start());
    for (unsigned i = 0; i <= MT_DNS_RESOLVERS_MAX; ++i) {
        char port[16]; (void)snprintf(port, sizeof(port), "-p%u", 5100u + i);
        const char *args[] = {"https_dns_proxy", "-a127.0.0.1", port, "-rhttps://a.example/dns-query"};
        ASSERT(make_process(100u + i, 1000u + i, args, 4));
    }
    ASSERT(!mt_dns_resolvers_discover(&map, fixture_root));
    ASSERT(map.count <= MT_DNS_RESOLVERS_MAX); ASSERT(!map.complete);
    for (size_t i = 0; i < map.count; ++i) {
        ASSERT(map.entries[i].ambiguous); ASSERT_STR_EQ("", map.entries[i].label);
    }
    remove_tree(fixture_root); PASS();
}

TEST pid_reuse_exec_and_exit_invalidate_mapping(void)
{
    ASSERT(fixture_start());
    const char *args[] = {"https_dns_proxy", "-a127.0.0.1", "-p5053", "-rhttps://a.example/dns-query"};
    const char *changed[] = {"https_dns_proxy", "-a127.0.0.1", "-p5053", "-rhttps://b.example/dns-query"};
    ASSERT(make_process(100, 1000, args, 4));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root));
    const mt_dns_resolver_t *entry = lookup(&map, "127.0.0.1", 5053);
    ASSERT(entry); ASSERT(mt_dns_resolvers_validate_entry(&map, entry, fixture_root));
    ASSERT(write_stat(100, 1001));
    ASSERT(!mt_dns_resolvers_validate_entry(&map, entry, fixture_root));
    ASSERT(!lookup(&map, "127.0.0.1", 5053));
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root));
    ASSERT(write_cmdline(100, changed, 4));
    ASSERT(!mt_dns_resolvers_validate_entry(&map, &map.entries[0], fixture_root));
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root));
    ASSERT_STR_EQ("https://b.example/dns-query", map.entries[0].label);
    char path[256]; (void)snprintf(path, sizeof(path), "%s/100/stat", fixture_root);
    ASSERT_EQ(0, unlink(path));
    mt_dns_resolvers_validate(&map, fixture_root);
    ASSERT(!map.entries[0].active); ASSERT_STR_EQ("", map.entries[0].label);
    remove_tree(fixture_root); PASS();
}

TEST stubby_single_tls_server_and_relative_config(void)
{
    ASSERT(fixture_start());
    ASSERT(make_stubby(100, single_tls, true));
    const char *ipv6 = "dns_transport_list: [GETDNS_TRANSPORT_TLS]\n"
        "listen_addresses: ['::1@5453']\n"
        "upstream_recursive_servers: [{address_data: '2001:db8::53', tls_port: 8853}]\n";
    ASSERT(make_stubby(101, ipv6, false));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(3u, map.count);
    const mt_dns_resolver_t *entry = lookup(&map, "127.0.0.1", 40500);
    ASSERT(entry); ASSERT_EQ(MT_DNS_RESOLVER_DOT, entry->kind);
    ASSERT_STR_EQ("tls://cloudflare-dns.com:853", entry->label);
    ASSERT(mt_dns_resolvers_validate_entry(&map, entry, fixture_root));
    entry = lookup(&map, "::1", 40501);
    ASSERT(entry); ASSERT_STR_EQ("tls://cloudflare-dns.com:853", entry->label);
    entry = lookup(&map, "::1", 5453);
    ASSERT(entry); ASSERT_STR_EQ("tls://[2001:db8::53]:8853", entry->label);
    ASSERT(mt_dns_resolvers_validate_entry(&map, entry, fixture_root));
    remove_tree(fixture_root); PASS();
}

TEST stubby_multiple_upstreams_and_fallback_transport_are_unknown(void)
{
    ASSERT(fixture_start());
    const char *multiple = "dns_transport_list: [GETDNS_TRANSPORT_TLS]\n"
        "listen_addresses: [127.0.0.1@5053]\n"
        "upstream_recursive_servers: [{address_data: 1.1.1.1}, {address_data: 9.9.9.9}]\n";
    const char *fallback = "dns_transport_list: [GETDNS_TRANSPORT_TLS, GETDNS_TRANSPORT_UDP]\n"
        "listen_addresses: [127.0.0.1@5054]\n"
        "upstream_recursive_servers: [{address_data: 1.1.1.1}]\n";
    const char *default_transport = "listen_addresses: [127.0.0.1@5055]\n"
        "upstream_recursive_servers: [{address_data: 1.1.1.1}]\n";
    ASSERT(make_stubby(100, multiple, false)); ASSERT(make_stubby(101, fallback, false));
    ASSERT(make_stubby(102, default_transport, false));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(3u, map.count);
    ASSERT(lookup(&map, "127.0.0.1", 5053)->ambiguous);
    for (size_t i = 0; i < map.count; ++i) {
        ASSERT_EQ(MT_DNS_RESOLVER_UNKNOWN, map.entries[i].kind);
        ASSERT_STR_EQ("", map.entries[i].label);
    }
    remove_tree(fixture_root); PASS();
}

TEST changed_stubby_config_invalidates_all_its_listeners(void)
{
    ASSERT(fixture_start()); ASSERT(make_stubby(100, single_tls, false));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(2u, map.count);
    char path[256], replacement[256];
    (void)snprintf(path, sizeof(path), "%s/stubby-100.yml", fixture_root);
    (void)snprintf(replacement, sizeof(replacement), "%s/replacement.yml", fixture_root);
    ASSERT(write_bytes(replacement, single_tls, strlen(single_tls)));
    ASSERT_EQ(0, rename(replacement, path));
    ASSERT(!mt_dns_resolvers_validate_entry(&map, &map.entries[0], fixture_root));
    ASSERT(!map.entries[0].active); ASSERT(!map.entries[1].active);
    remove_tree(fixture_root); PASS();
}

TEST malformed_and_ambiguous_yaml_is_never_interpreted_as_provider(void)
{
    ASSERT(fixture_start());
    const char *configs[] = {
        "listen_addresses: [127.0.0.1@5053\n",
        "listen_addresses: [127.0.0.1@5053]\nlisten_addresses: [127.0.0.1@5054]\n",
        "listen_addresses: &x [127.0.0.1@5053]\nother: *x\n",
        "listen_addresses: [127.0.0.1@5053]\n---\nlisten_addresses: [127.0.0.1@5054]\n",
        "listen_addresses: [127.0.0.1@5053]\nother: [[[[[[[[[[1]]]]]]]]]]\n",
        "listen_addresses: [0.0.0.0@5053, '::@5054', 192.168.1.1@5055]\n",
        "listen_addresses: [127.0.0.1@5053]\nupstream_recursive_servers:\n"
        " - address_data: 1.1.1.1\n   address_data: 9.9.9.9\n"
    };
    for (size_t i = 0; i < sizeof(configs) / sizeof(configs[0]); ++i) {
        ASSERT(make_stubby(100u + (unsigned)i, configs[i], false));
    }
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(0u, map.count);
    remove_tree(fixture_root); PASS();
}

TEST config_size_fifo_and_symlink_to_fifo_are_bounded(void)
{
    ASSERT(fixture_start());
    char large[MT_DNS_RESOLVER_CONFIG_LIMIT + 2]; memset(large, ' ', sizeof(large));
    large[sizeof(large) - 1] = '\0';
    ASSERT(make_stubby(100, large, false));
    char fifo[256], link[256];
    (void)snprintf(fifo, sizeof(fifo), "%s/fifo.yml", fixture_root);
    (void)snprintf(link, sizeof(link), "%s/link.yml", fixture_root);
    ASSERT_EQ(0, mkfifo(fifo, 0600)); ASSERT_EQ(0, symlink(fifo, link));
    const char *args[] = {"stubby", "-C", fifo};
    const char *linked[] = {"stubby", "-C", link};
    ASSERT(make_process(101, 101, args, 3)); ASSERT(make_process(102, 102, linked, 3));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(0u, map.count);
    remove_tree(fixture_root); PASS();
}

TEST truncated_and_oversized_cmdline_are_ignored(void)
{
    ASSERT(fixture_start());
    const char *args[] = {"https_dns_proxy", "-a127.0.0.1", "-p5053", "-rhttps://a.example/dns-query"};
    ASSERT(make_process(100, 1000, args, 4)); ASSERT(make_process(101, 1001, args, 4));
    char path[256]; (void)snprintf(path, sizeof(path), "%s/100/cmdline", fixture_root);
    ASSERT(write_bytes(path, "https_dns_proxy", strlen("https_dns_proxy")));
    char data[4098]; memset(data, 'x', sizeof(data)); data[sizeof(data) - 1] = '\0';
    (void)snprintf(path, sizeof(path), "%s/101/cmdline", fixture_root);
    ASSERT(write_bytes(path, data, sizeof(data)));
    mt_dns_resolvers_t map;
    ASSERT(mt_dns_resolvers_discover(&map, fixture_root)); ASSERT_EQ(0u, map.count);
    remove_tree(fixture_root); PASS();
}

TEST read_budget_and_invalid_api_inputs_fail_closed(void)
{
    ASSERT(fixture_start());
    char argument[4001]; memset(argument, 'x', sizeof(argument) - 1); argument[sizeof(argument) - 1] = '\0';
    const char *args[] = {"unrelated", argument};
    for (unsigned i = 0; i < 280; ++i) { ASSERT(make_process(100 + i, i + 1, args, 2)); }
    mt_dns_resolvers_t map;
    ASSERT(!mt_dns_resolvers_discover(&map, fixture_root)); ASSERT(!map.complete); ASSERT_EQ(0u, map.count);
    ASSERT(!mt_dns_resolvers_discover(NULL, fixture_root));
    ASSERT(!mt_dns_resolvers_lookup(NULL, (const uint8_t *)"1234", 4, 53));
    ASSERT(!mt_dns_resolvers_lookup(&map, NULL, 4, 53));
    ASSERT(!mt_dns_resolvers_lookup(&map, (const uint8_t *)"1234", 3, 53));
    ASSERT(!mt_dns_resolvers_validate_entry(&map, NULL, fixture_root));
    mt_dns_resolver_t foreign = {0};
    ASSERT(!mt_dns_resolvers_validate_entry(&map, &foreign, fixture_root));
    mt_dns_resolvers_validate(NULL, fixture_root);
    remove_tree(fixture_root); PASS();
}

GREATEST_MAIN_DEFS();
int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(doh_discovers_exact_process_and_sanitizes_identity);
    RUN_TEST(doh_rejects_guessed_listeners_and_malformed_arguments);
    RUN_TEST(doh_openwrt_default_address_without_a_is_discovered);
    RUN_TEST(invalid_urls_keep_numeric_endpoint_without_provider_guess);
    RUN_TEST(conflicting_processes_and_table_capacity_suppress_labels);
    RUN_TEST(pid_reuse_exec_and_exit_invalidate_mapping);
    RUN_TEST(stubby_single_tls_server_and_relative_config);
    RUN_TEST(stubby_multiple_upstreams_and_fallback_transport_are_unknown);
    RUN_TEST(changed_stubby_config_invalidates_all_its_listeners);
    RUN_TEST(malformed_and_ambiguous_yaml_is_never_interpreted_as_provider);
    RUN_TEST(config_size_fifo_and_symlink_to_fifo_are_bounded);
    RUN_TEST(truncated_and_oversized_cmdline_are_ignored);
    RUN_TEST(read_budget_and_invalid_api_inputs_fail_closed);
    GREATEST_MAIN_END();
}
