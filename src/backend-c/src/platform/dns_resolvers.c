/* Passive resolver identity discovery. Never enables resolver logging or
 * modifies a resolver's configuration. Only explicit loopback listeners are
 * collected; port numbering and configuration ordering are not identities. */
#define _GNU_SOURCE
#include "magitrickle/dns_resolvers.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <yaml.h>

#define ARGV_LIMIT 4096u
#define ARGC_LIMIT 128u
#define PROC_PATH_LIMIT 512u
#define YAML_EVENT_LIMIT 256u
#define YAML_DEPTH_LIMIT 8u
#define DIRECTORY_ENTRY_LIMIT 8192u

typedef struct {
    char bytes[ARGV_LIMIT + 1];
    char *args[ARGC_LIMIT];
    size_t count;
    uint64_t hash;
} argv_t;

typedef struct {
    mt_dns_resolver_t entries[MT_DNS_RESOLVERS_MAX];
    size_t count;
    bool tls_only;
    unsigned upstream_count;
    bool upstream_valid;
    char upstream_address[INET6_ADDRSTRLEN];
    char upstream_name[254];
    uint16_t upstream_port;
} stubby_t;

typedef struct {
    yaml_parser_t parser;
    unsigned events;
} yaml_input_t;

static bool path_for(char *dst, size_t capacity, const char *root,
                     uint32_t pid, const char *name)
{
    int n = snprintf(dst, capacity, "%s/%u/%s", root, pid, name);
    return n >= 0 && (size_t)n < capacity;
}

/* proc pseudo files have st_size == 0, so the read limit is enforced as well
 * as the size check. O_NONBLOCK + fstat prevent a config FIFO/device from
 * blocking on special files. No shell ever handles the discovered strings. */
static bool read_file(const char *path, void *data, size_t capacity,
                      size_t *length, size_t *budget, struct stat *identity)
{
    if (!budget || !*budget || capacity == 0) { return false; }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) { return false; }
    struct stat before, after;
    bool ok = fstat(fd, &before) == 0 && S_ISREG(before.st_mode) &&
        before.st_size >= 0 && (uint64_t)before.st_size <= (uint64_t)capacity;
    size_t used = 0;
    while (ok && used < capacity) {
        size_t room = capacity - used;
        if (room > *budget) { room = *budget; }
        if (!room) { ok = false; break; }
        ssize_t n = read(fd, (unsigned char *)data + used, room);
        if (n < 0) { if (errno == EINTR) { continue; } ok = false; break; }
        if (!n) { break; }
        used += (size_t)n;
        *budget -= (size_t)n;
    }
    if (ok && used == capacity) {
        unsigned char extra;
        if (!*budget) { ok = false; }
        else {
            ssize_t n;
            do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
            if (n > 0) { --*budget; }
            if (n != 0) { ok = false; }
        }
    }
    if (ok && identity) {
        ok = fstat(fd, &after) == 0 && before.st_dev == after.st_dev &&
            before.st_ino == after.st_ino && before.st_size == after.st_size &&
            before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
            before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
            before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
            before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
        if (ok) { *identity = after; }
    }
    close(fd);
    if (ok) { *length = used; }
    return ok;
}

static bool decimal(const char *s, uint64_t maximum, uint64_t *value)
{
    if (!s || !*s) { return false; }
    uint64_t result = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') { return false; }
        unsigned digit = (unsigned)(*s - '0');
        if (result > (maximum - digit) / 10) { return false; }
        result = result * 10 + digit;
    }
    *value = result;
    return true;
}

static bool port_number(const char *s, uint16_t *port)
{
    uint64_t parsed;
    if (!decimal(s, UINT16_MAX, &parsed) || parsed == 0) { return false; }
    *port = (uint16_t)parsed;
    return true;
}

static bool read_starttime(const char *root, uint32_t pid, size_t *budget,
                           uint64_t *value)
{
    char path[PROC_PATH_LIMIT], data[4097];
    size_t length;
    if (!path_for(path, sizeof(path), root, pid, "stat") ||
        !read_file(path, data, sizeof(data) - 1, &length, budget, NULL)) {
        return false;
    }
    data[length] = '\0';
    /* comm may itself contain spaces and ')'; its final ')' precedes state. */
    char *cursor = strrchr(data, ')');
    if (!cursor) { return false; }
    ++cursor;
    for (unsigned field = 3; field <= 22; ++field) {
        while (*cursor == ' ') { ++cursor; }
        if (!*cursor) { return false; }
        char *end = cursor;
        while (*end && *end != ' ' && *end != '\n') { ++end; }
        if (field == 22) {
            char saved = *end;
            *end = '\0';
            bool ok = decimal(cursor, UINT64_MAX, value);
            *end = saved;
            return ok;
        }
        cursor = end;
    }
    return false;
}

static bool read_argv(const char *root, uint32_t pid, size_t *budget, argv_t *argv)
{
    char path[PROC_PATH_LIMIT];
    size_t length;
    if (!path_for(path, sizeof(path), root, pid, "cmdline") ||
        !read_file(path, argv->bytes, ARGV_LIMIT, &length, budget, NULL) ||
        !length || argv->bytes[length - 1] != '\0') { return false; }
    argv->count = 0;
    argv->hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < length; ++i) {
        argv->hash ^= (unsigned char)argv->bytes[i];
        argv->hash *= UINT64_C(1099511628211);
    }
    for (size_t offset = 0; offset < length;) {
        if (argv->count == ARGC_LIMIT) { return false; }
        argv->args[argv->count++] = argv->bytes + offset;
        offset += strlen(argv->bytes + offset) + 1;
    }
    return argv->count && argv->args[0][0];
}

static const char *basename_of(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static bool loopback_address(const char *text, mt_dns_resolver_t *entry)
{
    memset(entry->address, 0, sizeof(entry->address));
    if (inet_pton(AF_INET, text, entry->address) == 1) {
        entry->address_len = 4;
        return entry->address[0] == 127;
    }
    if (inet_pton(AF_INET6, text, entry->address) == 1) {
        static const uint8_t loopback[16] = {[15] = 1};
        entry->address_len = 16;
        return memcmp(entry->address, loopback, 16) == 0;
    }
    return false;
}

static bool hostname(const char *name)
{
    size_t len = strlen(name);
    if (!len || len > 253 || name[0] == '.' || name[0] == '-') { return false; }
    for (size_t i = 0; i < len; ++i) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '.')) { return false; }
        if (c == '.' && i && name[i - 1] == '.') { return false; }
    }
    return name[len - 1] != '-';
}

static bool authority_valid(const char *authority, size_t length)
{
    if (!length || length >= MT_DNS_RESOLVER_LABEL_MAX) { return false; }
    char text[MT_DNS_RESOLVER_LABEL_MAX];
    memcpy(text, authority, length); text[length] = '\0';
    char *port = NULL;
    if (text[0] == '[') {
        char *end = strchr(text + 1, ']');
        uint8_t address[16];
        if (!end || (end[1] && end[1] != ':')) { return false; }
        if (end[1]) { port = end + 2; }
        *end = '\0';
        if (inet_pton(AF_INET6, text + 1, address) != 1) { return false; }
    } else {
        port = strchr(text, ':');
        if (port) { *port++ = '\0'; }
        if (!hostname(text)) { return false; }
    }
    uint16_t parsed;
    return !port || port_number(port, &parsed);
}

static bool doh_label(const char *url, char *label, size_t capacity)
{
    if (!url || strncasecmp(url, "https://", 8) != 0) { return false; }
    for (const unsigned char *p = (const unsigned char *)url; *p; ++p) {
        if (*p <= 32 || *p >= 127 || *p == '\\' || *p == '"') { return false; }
    }
    const char *authority = url + 8;
    const char *end_authority = authority + strcspn(authority, "/?#");
    for (const char *p = authority; p < end_authority; ++p) {
        if (*p == '@') { authority = p + 1; }
    }
    if (!authority_valid(authority, (size_t)(end_authority - authority))) { return false; }
    const char *end = end_authority + strcspn(end_authority, "?#");
    size_t length = (size_t)(end - authority);
    if (length + 8 >= capacity) { return false; }
    memcpy(label, "https://", 8);
    memcpy(label + 8, authority, length);
    label[length + 8] = '\0';
    return true;
}

static bool option_value(argv_t *argv, size_t *index, char option,
                          const char **value)
{
    const char *arg = argv->args[*index];
    if (arg[0] != '-' || arg[1] != option) { return false; }
    if (*value) { return false; } /* Duplicate identity option: fail closed. */
    if (arg[2]) { *value = arg + 2; return true; }
    if (++*index >= argv->count) { return false; }
    *value = argv->args[*index];
    return **value != '\0';
}

static bool parse_doh(argv_t *argv, mt_dns_resolver_t *entry)
{
    const char *address = NULL, *port = NULL, *url = NULL;
    for (size_t i = 1; i < argv->count; ++i) {
        const char *arg = argv->args[i];
        if (!strcmp(arg, "--")) { break; }
        if (arg[0] != '-' || !arg[1]) { continue; }
        if (arg[1] == 'a' && !option_value(argv, &i, 'a', &address)) { return false; }
        if (arg[1] == 'p' && !option_value(argv, &i, 'p', &port)) { return false; }
        if (arg[1] == 'r' && !option_value(argv, &i, 'r', &url)) { return false; }
    }
    /* Upstream options_set_defaults() binds 127.0.0.1. OpenWrt's service
     * deliberately omits -a for that default, while passing the chosen -p.
     * Keep requiring an explicit port: downstream builds may change it. */
    if (!address) { address = "127.0.0.1"; }
    if (!port || !loopback_address(address, entry) ||
        !port_number(port, &entry->port)) { return false; }
    entry->active = true;
    if (doh_label(url, entry->label, sizeof(entry->label))) {
        entry->kind = MT_DNS_RESOLVER_DOH;
    }
    return true;
}

static bool yaml_next(yaml_input_t *input, yaml_event_t *event)
{
    if (++input->events > YAML_EVENT_LIMIT ||
        !yaml_parser_parse(&input->parser, event)) { return false; }
    bool bad = event->type == YAML_ALIAS_EVENT ||
        (event->type == YAML_SCALAR_EVENT && (event->data.scalar.anchor ||
         event->data.scalar.length > 1024)) ||
        (event->type == YAML_MAPPING_START_EVENT && event->data.mapping_start.anchor) ||
        (event->type == YAML_SEQUENCE_START_EVENT && event->data.sequence_start.anchor);
    if (bad) { yaml_event_delete(event); return false; }
    return true;
}

static bool yaml_expect(yaml_input_t *input, yaml_event_type_t wanted)
{
    yaml_event_t event;
    if (!yaml_next(input, &event)) { return false; }
    bool ok = event.type == wanted;
    yaml_event_delete(&event);
    return ok;
}

static bool scalar_copy(const yaml_event_t *event, char *dst, size_t capacity)
{
    if (event->type != YAML_SCALAR_EVENT || event->data.scalar.length >= capacity ||
        memchr(event->data.scalar.value, 0, event->data.scalar.length)) { return false; }
    memcpy(dst, event->data.scalar.value, event->data.scalar.length);
    dst[event->data.scalar.length] = '\0';
    return true;
}

static bool yaml_scalar(yaml_input_t *input, char *dst, size_t capacity)
{
    yaml_event_t event;
    if (!yaml_next(input, &event)) { return false; }
    bool ok = scalar_copy(&event, dst, capacity);
    yaml_event_delete(&event);
    return ok;
}

static bool yaml_skip(yaml_input_t *input, unsigned depth)
{
    if (depth > YAML_DEPTH_LIMIT) { return false; }
    yaml_event_t event;
    if (!yaml_next(input, &event)) { return false; }
    yaml_event_type_t type = event.type;
    yaml_event_delete(&event);
    if (type == YAML_SCALAR_EVENT) { return true; }
    if (type != YAML_MAPPING_START_EVENT && type != YAML_SEQUENCE_START_EVENT) { return false; }
    yaml_event_type_t end = type == YAML_MAPPING_START_EVENT ? YAML_MAPPING_END_EVENT : YAML_SEQUENCE_END_EVENT;
    unsigned level = 1;
    while (level) {
        if (!yaml_next(input, &event)) { return false; }
        type = event.type;
        yaml_event_delete(&event);
        if (type == YAML_MAPPING_START_EVENT || type == YAML_SEQUENCE_START_EVENT) {
            if (++level + depth > YAML_DEPTH_LIMIT) { return false; }
        } else if (type == YAML_MAPPING_END_EVENT || type == YAML_SEQUENCE_END_EVENT) {
            if (!--level && type != end) { return false; }
        } else if (type != YAML_SCALAR_EVENT) { return false; }
    }
    return true;
}

static bool parse_listener(const char *text, mt_dns_resolver_t *entry)
{
    char address[INET6_ADDRSTRLEN];
    const char *at = strchr(text, '@');
    size_t length = at ? (size_t)(at - text) : strlen(text);
    if (length >= sizeof(address)) { return false; }
    memcpy(address, text, length); address[length] = '\0';
    entry->port = 53;
    if (at && !port_number(at + 1, &entry->port)) { return false; }
    if (!loopback_address(address, entry)) { return false; }
    entry->active = true;
    return true;
}

static bool yaml_listeners(yaml_input_t *input, stubby_t *stubby)
{
    if (!yaml_expect(input, YAML_SEQUENCE_START_EVENT)) { return false; }
    for (;;) {
        yaml_event_t event;
        if (!yaml_next(input, &event)) { return false; }
        if (event.type == YAML_SEQUENCE_END_EVENT) { yaml_event_delete(&event); return true; }
        char value[128];
        bool ok = scalar_copy(&event, value, sizeof(value));
        yaml_event_delete(&event);
        if (!ok) { return false; }
        mt_dns_resolver_t entry = {0};
        /* Wildcard/non-loopback listeners are intentionally not guessed. */
        if (parse_listener(value, &entry)) {
            if (stubby->count == MT_DNS_RESOLVERS_MAX) { return false; }
            stubby->entries[stubby->count++] = entry;
        }
    }
}

static bool yaml_transports(yaml_input_t *input, stubby_t *stubby)
{
    if (!yaml_expect(input, YAML_SEQUENCE_START_EVENT)) { return false; }
    unsigned count = 0;
    bool all_tls = true;
    for (;;) {
        yaml_event_t event;
        if (!yaml_next(input, &event)) { return false; }
        if (event.type == YAML_SEQUENCE_END_EVENT) {
            yaml_event_delete(&event); stubby->tls_only = count == 1 && all_tls; return true;
        }
        char value[64];
        bool ok = scalar_copy(&event, value, sizeof(value));
        yaml_event_delete(&event);
        if (!ok) { return false; }
        ++count;
        if (strcmp(value, "GETDNS_TRANSPORT_TLS")) { all_tls = false; }
    }
}

static bool yaml_upstream(yaml_input_t *input, stubby_t *stubby)
{
    char address[INET6_ADDRSTRLEN] = {0}, name[254] = {0}, port[16] = {0};
    unsigned seen = 0;
    for (;;) {
        yaml_event_t event;
        if (!yaml_next(input, &event)) { return false; }
        if (event.type == YAML_MAPPING_END_EVENT) { yaml_event_delete(&event); break; }
        char key[128];
        bool ok = scalar_copy(&event, key, sizeof(key));
        yaml_event_delete(&event);
        if (!ok) { return false; }
        unsigned field = !strcmp(key, "address_data") ? 1u :
            !strcmp(key, "tls_auth_name") ? 2u : !strcmp(key, "tls_port") ? 4u : 0u;
        if (field && (seen & field)) { return false; }
        seen |= field;
        if (field == 1) { ok = yaml_scalar(input, address, sizeof(address)); }
        else if (field == 2) { ok = yaml_scalar(input, name, sizeof(name)); }
        else if (field == 4) { ok = yaml_scalar(input, port, sizeof(port)); }
        else { ok = yaml_skip(input, 2); }
        if (!ok) { return false; }
    }
    uint8_t binary[16];
    uint16_t tls_port = 853;
    bool valid = (inet_pton(AF_INET, address, binary) == 1 ||
        inet_pton(AF_INET6, address, binary) == 1) &&
        (!(seen & 2u) || hostname(name)) &&
        (!(seen & 4u) || port_number(port, &tls_port));
    ++stubby->upstream_count;
    if (stubby->upstream_count == 1) {
        stubby->upstream_valid = valid;
        memcpy(stubby->upstream_address, address, sizeof(address));
        memcpy(stubby->upstream_name, name, sizeof(name));
        stubby->upstream_port = tls_port;
    }
    return true;
}

static bool yaml_upstreams(yaml_input_t *input, stubby_t *stubby)
{
    if (!yaml_expect(input, YAML_SEQUENCE_START_EVENT)) { return false; }
    for (;;) {
        yaml_event_t event;
        if (!yaml_next(input, &event)) { return false; }
        yaml_event_type_t type = event.type;
        yaml_event_delete(&event);
        if (type == YAML_SEQUENCE_END_EVENT) { return true; }
        if (type != YAML_MAPPING_START_EVENT || !yaml_upstream(input, stubby)) { return false; }
    }
}

static bool parse_stubby_yaml(const unsigned char *data, size_t length, stubby_t *stubby)
{
    yaml_input_t input = {0};
    if (!yaml_parser_initialize(&input.parser)) { return false; }
    yaml_parser_set_input_string(&input.parser, data, length);
    bool ok = yaml_expect(&input, YAML_STREAM_START_EVENT) &&
        yaml_expect(&input, YAML_DOCUMENT_START_EVENT) && yaml_expect(&input, YAML_MAPPING_START_EVENT);
    unsigned seen = 0;
    while (ok) {
        yaml_event_t event;
        if (!yaml_next(&input, &event)) { ok = false; break; }
        if (event.type == YAML_MAPPING_END_EVENT) { yaml_event_delete(&event); break; }
        char key[128];
        ok = scalar_copy(&event, key, sizeof(key));
        yaml_event_delete(&event);
        if (!ok) { break; }
        unsigned field = !strcmp(key, "listen_addresses") ? 1u :
            !strcmp(key, "upstream_recursive_servers") ? 2u :
            !strcmp(key, "dns_transport_list") ? 4u : 0u;
        if (field && (seen & field)) { ok = false; break; }
        seen |= field;
        if (field == 1) { ok = yaml_listeners(&input, stubby); }
        else if (field == 2) { ok = yaml_upstreams(&input, stubby); }
        else if (field == 4) { ok = yaml_transports(&input, stubby); }
        else { ok = yaml_skip(&input, 1); }
    }
    ok = ok && yaml_expect(&input, YAML_DOCUMENT_END_EVENT) && yaml_expect(&input, YAML_STREAM_END_EVENT);
    yaml_parser_delete(&input.parser);
    if (!ok || !stubby->count) { return false; }
    if (stubby->tls_only && stubby->upstream_count == 1 && stubby->upstream_valid) {
        const char *host = stubby->upstream_name[0] ? stubby->upstream_name : stubby->upstream_address;
        bool ipv6 = !stubby->upstream_name[0] && strchr(host, ':');
        char label[MT_DNS_RESOLVER_LABEL_MAX];
        int n = snprintf(label, sizeof(label), ipv6 ? "tls://[%s]:%u" : "tls://%s:%u",
            host, (unsigned)stubby->upstream_port);
        if (n >= 0 && (size_t)n < sizeof(label)) {
            for (size_t i = 0; i < stubby->count; ++i) {
                stubby->entries[i].kind = MT_DNS_RESOLVER_DOT;
                memcpy(stubby->entries[i].label, label, (size_t)n + 1);
            }
        }
    } else if (stubby->upstream_count > 1) {
        for (size_t i = 0; i < stubby->count; ++i) { stubby->entries[i].ambiguous = true; }
    }
    return true;
}

static void save_config_identity(mt_dns_resolver_process_t *process, const struct stat *st)
{
    process->config_dev = (uint64_t)st->st_dev;
    process->config_ino = (uint64_t)st->st_ino;
    process->config_size = (uint64_t)st->st_size;
    process->config_mtime = (int64_t)st->st_mtim.tv_sec;
    process->config_mtime_nsec = (int64_t)st->st_mtim.tv_nsec;
    process->config_ctime = (int64_t)st->st_ctim.tv_sec;
    process->config_ctime_nsec = (int64_t)st->st_ctim.tv_nsec;
}

static bool parse_stubby(argv_t *argv, const char *root, mt_dns_resolver_process_t *process,
                         size_t *budget, stubby_t *stubby)
{
    const char *config = NULL;
    for (size_t i = 1; i < argv->count; ++i) {
        const char *arg = argv->args[i];
        if (!strcmp(arg, "--")) { break; }
        if (arg[0] == '-' && arg[1] == 'C' && !option_value(argv, &i, 'C', &config)) { return false; }
    }
    if (!config || !*config) { return false; }
    if (*config == '/') {
        size_t length = strlen(config);
        if (length >= sizeof(process->config_path)) { return false; }
        memcpy(process->config_path, config, length + 1);
    } else {
        char relative[MT_DNS_RESOLVER_PATH_MAX];
        int n = snprintf(relative, sizeof(relative), "cwd/%s", config);
        if (n < 0 || (size_t)n >= sizeof(relative) ||
            !path_for(process->config_path, sizeof(process->config_path), root, process->pid, relative)) { return false; }
    }
    unsigned char data[MT_DNS_RESOLVER_CONFIG_LIMIT];
    size_t length;
    struct stat st;
    if (!read_file(process->config_path, data, sizeof(data), &length, budget, &st)) { return false; }
    save_config_identity(process, &st);
    return parse_stubby_yaml(data, length, stubby);
}

static bool same_endpoint(const mt_dns_resolver_t *a, const mt_dns_resolver_t *b)
{
    return a->port == b->port && a->address_len == b->address_len &&
        memcmp(a->address, b->address, a->address_len) == 0;
}

static bool add_entry(mt_dns_resolvers_t *map, mt_dns_resolver_t entry, uint8_t process)
{
    entry.process_index = process;
    for (size_t i = 0; i < map->count; ++i) {
        mt_dns_resolver_t *existing = &map->entries[i];
        if (!same_endpoint(existing, &entry)) { continue; }
        if (existing->process_index != process || existing->kind != entry.kind ||
            strcmp(existing->label, entry.label) || entry.ambiguous) {
            existing->ambiguous = true;
            existing->label[0] = '\0';
            existing->kind = MT_DNS_RESOLVER_UNKNOWN;
        }
        return true;
    }
    if (map->count == MT_DNS_RESOLVERS_MAX) { return false; }
    map->entries[map->count++] = entry;
    return true;
}

static bool process_valid(const mt_dns_resolver_process_t *process, const char *root,
                           size_t *scan_budget)
{
    size_t validation_budget = 3u * (ARGV_LIMIT + 1u);
    size_t *budget = scan_budget ? scan_budget : &validation_budget;
    uint64_t start, after;
    argv_t argv;
    if (!process->active || !read_starttime(root, process->pid, budget, &start) ||
        start != process->starttime || !read_argv(root, process->pid, budget, &argv) ||
        argv.hash != process->argv_hash || !read_starttime(root, process->pid, budget, &after) ||
        after != start) { return false; }
    if (process->config_path[0]) {
        struct stat st;
        if (stat(process->config_path, &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_size < 0 || (uint64_t)st.st_dev != process->config_dev ||
            (uint64_t)st.st_ino != process->config_ino || (uint64_t)st.st_size != process->config_size ||
            (int64_t)st.st_mtim.tv_sec != process->config_mtime ||
            (int64_t)st.st_mtim.tv_nsec != process->config_mtime_nsec ||
            (int64_t)st.st_ctim.tv_sec != process->config_ctime ||
            (int64_t)st.st_ctim.tv_nsec != process->config_ctime_nsec) { return false; }
    }
    return true;
}

bool mt_dns_resolvers_discover(mt_dns_resolvers_t *map, const char *proc_root)
{
    if (!map) { return false; }
    memset(map, 0, sizeof(*map));
    const char *root = proc_root ? proc_root : "/proc";
    DIR *dir = opendir(root);
    if (!dir) { return false; }
    map->complete = true;
    size_t budget = MT_DNS_RESOLVERS_READ_LIMIT, scanned = 0, directory_entries = 0;
    struct dirent *de;
    for (;;) {
        errno = 0;
        de = readdir(dir);
        if (!de) { if (errno) { map->complete = false; } break; }
        if (++directory_entries > DIRECTORY_ENTRY_LIMIT) { map->complete = false; break; }
        uint64_t pid;
        if (!decimal(de->d_name, INT_MAX, &pid) || !pid) { continue; }
        if (++scanned > MT_DNS_RESOLVERS_PID_LIMIT || !budget) { map->complete = false; break; }
        argv_t argv;
        if (!read_argv(root, (uint32_t)pid, &budget, &argv)) { continue; }
        const char *name = basename_of(argv.args[0]);
        bool doh = !strcmp(name, "https_dns_proxy") || !strcmp(name, "https-dns-proxy");
        bool dot = !strcmp(name, "stubby");
        if (!doh && !dot) { continue; }
        if (map->process_count == MT_DNS_RESOLVERS_MAX) { map->complete = false; break; }
        mt_dns_resolver_process_t process = {.pid = (uint32_t)pid, .argv_hash = argv.hash, .active = true};
        if (!read_starttime(root, process.pid, &budget, &process.starttime)) { continue; }
        stubby_t parsed = {0};
        if (doh) {
            if (!parse_doh(&argv, &parsed.entries[0])) { continue; }
            parsed.count = 1;
        } else if (!parse_stubby(&argv, root, &process, &budget, &parsed)) { continue; }
        if (!process_valid(&process, root, &budget)) { continue; }
        uint8_t index = (uint8_t)map->process_count;
        map->processes[map->process_count++] = process;
        for (size_t i = 0; i < parsed.count; ++i) {
            if (!add_entry(map, parsed.entries[i], index)) { map->complete = false; break; }
        }
        if (!map->complete) { break; }
    }
    closedir(dir);
    if (!budget) { map->complete = false; }
    if (!map->complete) {
        for (size_t i = 0; i < map->count; ++i) {
            map->entries[i].label[0] = '\0';
            map->entries[i].kind = MT_DNS_RESOLVER_UNKNOWN;
            map->entries[i].ambiguous = true;
        }
    }
    return map->complete;
}

const mt_dns_resolver_t *mt_dns_resolvers_lookup(const mt_dns_resolvers_t *map,
    const uint8_t *address, uint8_t address_len, uint16_t port)
{
    if (!map || !address || (address_len != 4 && address_len != 16)) { return NULL; }
    for (size_t i = 0; i < map->count; ++i) {
        const mt_dns_resolver_t *entry = &map->entries[i];
        if (entry->active && entry->address_len == address_len && entry->port == port &&
            memcmp(entry->address, address, address_len) == 0) { return entry; }
    }
    return NULL;
}

static void invalidate_process(mt_dns_resolvers_t *map, size_t index)
{
    map->processes[index].active = false;
    for (size_t i = 0; i < map->count; ++i) {
        if (map->entries[i].process_index == index) {
            map->entries[i].active = false;
            map->entries[i].label[0] = '\0';
            map->entries[i].kind = MT_DNS_RESOLVER_UNKNOWN;
        }
    }
}

bool mt_dns_resolvers_validate_entry(mt_dns_resolvers_t *map,
    const mt_dns_resolver_t *entry, const char *proc_root)
{
    if (!map || !entry) { return false; }
    bool found = false;
    for (size_t i = 0; i < map->count; ++i) {
        if (entry == &map->entries[i]) { found = true; break; }
    }
    if (!found || !entry->active || entry->ambiguous || !entry->label[0] ||
        entry->process_index >= map->process_count) { return false; }
    if (!process_valid(&map->processes[entry->process_index], proc_root ? proc_root : "/proc", NULL)) {
        invalidate_process(map, entry->process_index);
        return false;
    }
    return true;
}

void mt_dns_resolvers_validate(mt_dns_resolvers_t *map, const char *proc_root)
{
    if (!map) { return; }
    for (size_t i = 0; i < map->process_count; ++i) {
        if (map->processes[i].active && !process_valid(&map->processes[i], proc_root ? proc_root : "/proc", NULL)) {
            invalidate_process(map, i);
        }
    }
}
