/* Exercise the real system-package handoff, never a real package manager. */
#define _GNU_SOURCE
#include <sys/stat.h>
#include <sys/syscall.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

/* Test the real pidof guard without depending on any running host daemon.
 * Distinct names also allow the platform variants to run concurrently. */
#if defined(MT_PLATFORM_ENTWARE)
#define MT_UPDATE_PROCESS_NAME "mt-up-live-e"
#elif defined(MT_PLATFORM_OPENWRT)
#define MT_UPDATE_PROCESS_NAME "mt-up-live-o"
#else
#define MT_UPDATE_PROCESS_NAME "mt-up-live-h"
#endif

#if defined(MT_TEST_ENTWARE_SHELL)
/* Keep the production Entware path selection, but execute a real host shell.
 * A regression to the firmware /bin/sh must fail rather than silently pass
 * because the CI host happens to have a fully functional POSIX /bin/sh. */
static bool fixture_shell_available = true;
static bool fixture_shell_checked;
static int fixture_access(const char *path, int mode) {
    if (strcmp(path, "/opt/bin/sh") == 0) {
        fixture_shell_checked = true;
        if (fixture_shell_available) { return 0; }
        errno = ENOENT;
        return -1;
    }
    if (strcmp(path, "/opt/bin/opkg") == 0) { return 0; }
    return access(path, mode);
}
static uid_t fixture_geteuid(void) { return 0; }
static int fixture_execve(const char *path, char *const args[], char *const env[]) {
    if (strcmp(path, "/opt/bin/sh") != 0) { errno = ENOEXEC; return -1; }
    if (!fixture_shell_available) { errno = ENOENT; return -1; }
    return execve("/bin/sh", args, env);
}
#define access fixture_access
#define geteuid fixture_geteuid
#define execve fixture_execve
#endif

static int fixture_fstat(int fd, struct stat *st) {
#if defined(SYS_fstat) && defined(__LP64__)
    /* The install shell deliberately drops fakeroot's preload/environment.
     * Its file changes can leave stale inode modes in the parent fakeroot.
     * Use the real stat on hosts with the matching 64-bit kernel ABI. */
    int result = (int)syscall(SYS_fstat, fd, st);
#else
    int result = fstat(fd, st);
#endif
    if (result == 0) { st->st_uid = 0; }
    return result;
}
#define fstat fixture_fstat
#include "../../src/platform/update.c"
#undef fstat
#if defined(MT_TEST_ENTWARE_SHELL)
#undef access
#undef geteuid
#undef execve
#endif

static void script(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
    assert(fd >= 0 && write_all(fd, text, strlen(text)) && close(fd) == 0);
}

static void wait_file(const char *path) {
    for (unsigned i = 0; i < 500; i++) {
        if (access(path, F_OK) == 0) { return; }
        usleep(10000);
    }
    assert(!"timed out waiting for fixture");
}

static void download_write_failure(void) {
    /* Removing the guessed preflight must not hide an actual ENOSPC. */
    int fd = open("/dev/full", O_WRONLY | O_CLOEXEC);
    assert(fd >= 0);
    char chunk[] = "package bytes";
    transfer_t transfer = {.fd = fd, .limit = sizeof(chunk) - 1};
    mt_sha256_init(&transfer.hash);
    errno = 0;
    assert(receive(chunk, 1, sizeof(chunk) - 1, &transfer) == 0);
    assert(errno == ENOSPC);
    assert(transfer.len == 0);
    assert(close(fd) == 0);
}

static void saved_result_validation(void) {
    char root[] = "/tmp/mt-package-result-XXXXXX";
    assert(mkdtemp(root));
    int dir = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);
    update_job_t job = {.job_id = "0123456789abcdef0123456789abcdef", .tag = "0.8.7.6", .release_id = 100};
    assert(save_attempt(dir, &job));
    int fd = openat(dir, "result", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(fd >= 0 && write_all(fd, "install 7\n", 10) && close(fd) == 0);
    /* UTF-8 may be cut at either end of tail output. Embedded NUL/control
     * bytes must not truncate the rest of the package-manager diagnostic. */
    const char output[] = "\x80\xff\0\x1b" "\xd0\x9e\xd1\x88\xd0\xb8\xd0\xb1\xd0\xba\xd0\xb0\n" "\xe2\x82";
    const char expected[] = "??  " "\xd0\x9e\xd1\x88\xd0\xb8\xd0\xb1\xd0\xba\xd0\xb0\n??";
    fd = openat(dir, "output", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    assert(fd >= 0 && write_all(fd, output, sizeof(output) - 1) && close(fd) == 0);
    install_result_t result = {0};
    assert(read_install_result(dir, &result) == 1);
    assert(!strcmp(result.output, expected) && result.exit_code == 7);
    assert(!strcmp(result.stage, "failed"));
    /* Deterministically exercise the installer's clean environment boundary:
     * fakeroot remembers 0644 while the real child restores private mode. */
    fd = openat(dir, "output", O_WRONLY | O_CLOEXEC);
    assert(fd >= 0 && fchmod(fd, 0644) == 0 && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1); /* real unsafe mode is rejected */
    char output_path[512];
    snprintf(output_path, sizeof(output_path), "%s/output", root);
    pid_t mode_child = fork();
    assert(mode_child >= 0);
    if (mode_child == 0) {
        char *const args[] = {"chmod", "600", output_path, NULL};
        char *const env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
        execve("/bin/chmod", args, env);
        _exit(127);
    }
    int mode_status;
    assert(waitpid(mode_child, &mode_status, 0) == mode_child && mode_status == 0);
    assert(read_install_result(dir, &result) == 1);
    assert(!strcmp(result.output, expected) && result.exit_code == 7);
    fd = openat(dir, "output", O_WRONLY | O_TRUNC | O_CLOEXEC);
    assert(fd >= 0 && ftruncate(fd, UPDATE_OUTPUT_LIMIT + 1) == 0 && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1);
    assert(unlinkat(dir, "output", 0) == 0);
    assert(symlinkat("/dev/null", dir, "output") == 0);
    assert(read_install_result(dir, &result) == -1);
    assert(unlinkat(dir, "output", 0) == 0);
    fd = openat(dir, "result", O_WRONLY | O_TRUNC | O_CLOEXEC);
    assert(fd >= 0 && write_all(fd, "restart 999\n", 12) && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1);
    fd = openat(dir, "result", O_WRONLY | O_TRUNC | O_CLOEXEC);
    const char overflow[] = "install 4294967296\n";
    assert(fd >= 0 && write_all(fd, overflow, sizeof(overflow) - 1) && close(fd) == 0);
    assert(read_install_result(dir, &result) == -1);
    snprintf(job.job_id, sizeof(job.job_id), "fedcba9876543210fedcba9876543210");
    assert(save_attempt(dir, &job));
    memset(&result, 0, sizeof(result));
    assert(read_install_result(dir, &result) == 1);
    assert(!strcmp(result.stage, "interrupted") && result.exit_code == -1);
    assert(!strcmp(result.job.job_id, job.job_id) && !result.output[0]);
    assert(unlinkat(dir, "attempt", 0) == 0);
    assert(read_install_result(dir, &result) == 0);
    close(dir);
    assert(rmdir(root) == 0);
}

static pid_t healthy_daemon(void) {
    int ready[2];
    assert(pipe2(ready, O_CLOEXEC) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(ready[0]);
        execl("/bin/sleep", MT_UPDATE_PROCESS_NAME, "60", (char *)NULL);
        (void)write_all(ready[1], "x", 1);
        _exit(127);
    }
    close(ready[1]);
    char error;
    assert(read(ready[0], &error, 1) == 0); /* exec completed before pidof */
    close(ready[0]);
    return pid;
}

static void handoff(bool apk, int manager_status, int init_status, unsigned closed_stdio, bool noisy,
                    bool keep_running) {
    char root[] = "/tmp/mt-package-handoff-XXXXXX";
    assert(mkdtemp(root));
    int dir = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);
    char temp[512], package[512], manager[512], init[512], ready[512], gate[512], restarted[512], started[512];
    snprintf(temp, sizeof(temp), "%s/payload", root);
    snprintf(package, sizeof(package), "%s/payload/package.%s", root, apk ? "apk" : "ipk");
    snprintf(manager, sizeof(manager), "%s/manager", root);
    snprintf(init, sizeof(init), "%s/init", root);
    snprintf(ready, sizeof(ready), "%s/ready", root);
    snprintf(gate, sizeof(gate), "%s/gate", root);
    snprintf(restarted, sizeof(restarted), "%s/restarted", root);
    snprintf(started, sizeof(started), "%s/started", root);
    assert(mkdir(temp, 0700) == 0);
    script(package, "verified package fixture\n");
    update_job_t job = {.job_id = "0123456789abcdef0123456789abcdef", .tag = "0.8.7.6", .release_id = 100};
    assert(save_attempt(dir, &job));
    install_result_t pending = {0};
    assert(read_install_result(dir, &pending) == 1 && !strcmp(pending.stage, "interrupted"));
    char text[4096];
    /* Exact argument counts also reject flags that bypass manager space checks. */
    snprintf(text, sizeof(text),
        "#!/bin/sh\nset -eu\n[ ! -e /proc/self/fd/3 ]\n[ ! -e /proc/self/fd/19 ]\n"
        "[ \"$#\" -eq %d ]\n[ \"$1\" = '%s' ]\n%s[ -f \"$%d\" ]\n"
        "%secho package-manager-progress\necho package-manager-diagnostics >&2\ntouch '%s'\n"
        "while [ ! -f '%s' ]; do sleep 0.01; done\nexit %d\n",
        apk ? 3 : 2, apk ? "add" : "install", apk ? "[ \"$2\" = '--allow-untrusted' ]\n" : "",
        apk ? 3 : 2, noisy ? "head -c 20000 /dev/zero | tr '\\000' x\n" : "", ready, gate, manager_status);
    script(manager, text);
    snprintf(text, sizeof(text), "#!/bin/sh\nset -eu\n[ \"$#\" -eq 1 ]\n"
        "[ ! -e /proc/self/fd/3 ]\n[ ! -e /proc/self/fd/19 ]\ncase \"$1\" in\n"
        "  start) touch '%s'; echo service-start-diagnostics >&2;;\n"
        "  restart) touch '%s'; echo service-restart-diagnostics >&2;;\n"
        "  *) exit 99;;\nesac\nexit %d\n", started, restarted, init_status);
    script(init, text);
    pid_t healthy = keep_running ? healthy_daemon() : 0;
    int notice[2];
    assert(pipe2(notice, O_CLOEXEC) == 0);
    pid_t daemon = fork();
    assert(daemon >= 0);
    if (daemon == 0) {
        close(notice[0]);
        assert(setsid() >= 0);
        int lock = open_lock(dir);
        assert(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0);
        int inherited = open("/dev/null", O_RDONLY);
        assert(inherited >= 0 && dup2(inherited, 19) == 19);
        assert(fcntl(19, F_SETFD, 0) == 0); /* Intentionally non-CLOEXEC. */
        /* Simulate service managers that close some or all stdio fds. */
        for (int stream = 0; stream < 3; stream++) {
            if (closed_stdio & (1U << stream)) { close(stream); }
        }
        assert(launch_install(lock, manager, package, init, temp, apk, "/dev/null", root));
        close(lock);
        assert(write_all(notice[1], "x", 1));
        close(notice[1]);
        for (;;) { pause(); }
    }
    close(notice[1]);
    char byte;
    assert(read(notice[0], &byte, 1) == 1);
    close(notice[0]);
    wait_file(ready);
    /* The launching daemon and its process group die mid-transaction. */
    assert(kill(-daemon, SIGTERM) == 0);
    int status;
    assert(waitpid(daemon, &status, 0) == daemon && WIFSIGNALED(status));
    int lock = open_lock(dir);
    assert(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == -1);
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    script(gate, "continue\n");
    bool unlocked = false;
    for (unsigned i = 0; i < 500; i++) {
        if (flock(lock, LOCK_EX | LOCK_NB) == 0) { unlocked = true; break; }
        usleep(10000);
    }
    assert(unlocked);
    assert(access(restarted, F_OK) == (manager_status ? -1 : 0));
    bool recovery_start = manager_status != 0 && !keep_running;
    assert(access(started, F_OK) == (recovery_start ? 0 : -1));
    install_result_t saved = {0};
    assert(read_install_result(dir, &saved) == 1);
    assert(!strcmp(saved.job.job_id, job.job_id) && !strcmp(saved.job.tag, job.tag));
    assert(saved.job.release_id == 100 && !strcmp(saved.job.target_version, "0.8.7.6"));
    assert(saved.job.target_revision == 1);
    assert(saved.exit_code == (manager_status ? manager_status : init_status));
    assert(!strcmp(saved.stage, saved.exit_code ? "failed" : "succeeded"));
    assert(strstr(saved.output, "package-manager-progress") && strstr(saved.output, "package-manager-diagnostics"));
    if (recovery_start) { assert(strstr(saved.output, "service-start-diagnostics")); }
    if (!manager_status) { assert(strstr(saved.output, "service-restart-diagnostics")); }
    assert(strlen(saved.output) <= UPDATE_OUTPUT_LIMIT);
    if (noisy) { assert(strlen(saved.output) == UPDATE_OUTPUT_LIMIT); }
    if (manager_status) { assert(!strcmp(saved.error, "Package installation failed")); }
    else if (init_status) { assert(!strcmp(saved.error, "Service restart failed")); }
    assert(access(package, F_OK) == -1 && access(temp, F_OK) == -1);
    assert(faccessat(dir, "install.log", F_OK, 0) == -1);
    assert(faccessat(dir, "status.json", F_OK, 0) == -1);
    assert(faccessat(dir, "request.json", F_OK, 0) == -1);
    if (healthy > 0) {
        assert(kill(healthy, 0) == 0); /* no start/restart disturbed the live service */
        assert(kill(healthy, SIGTERM) == 0);
        assert(waitpid(healthy, &status, 0) == healthy && WIFSIGNALED(status));
    }
    close(lock);
    unlink(manager); unlink(init); unlink(ready); unlink(gate); unlink(restarted); unlink(started);
    assert(unlinkat(dir, "attempt", 0) == 0);
    assert(unlinkat(dir, "result", 0) == 0);
    assert(unlinkat(dir, "output", 0) == 0);
    assert(unlinkat(dir, "lock", 0) == 0);
    close(dir);
    assert(rmdir(root) == 0);
}

static void repeated_failure_cleanup(bool apk, int manager_status) {
    char root[] = "/tmp/mt-package-retry-XXXXXX";
    assert(mkdtemp(root));
    int dir = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dir >= 0);
    char temp[512], package[512], manager[512], init[512];
    snprintf(temp, sizeof(temp), "%s/payload", root);
    snprintf(package, sizeof(package), "%s/payload/package.%s", root, apk ? "apk" : "ipk");
    snprintf(manager, sizeof(manager), "%s/manager", root);
    snprintf(init, sizeof(init), "%s/init", root);
    script(init, "#!/bin/sh\nexit 23\n");
    update_job_t job = {.tag = "0.8.7.6", .release_id = 100};
    for (unsigned attempt = 1; attempt <= 3; attempt++) {
        /* Reuse the real last-result directory without clearing it between
         * rejected installs/restarts, just as repeated Update presses do. */
        assert(mkdir(temp, 0700) == 0);
        script(package, "verified package fixture\n");
        snprintf(job.job_id, sizeof(job.job_id), "%032u", attempt);
        assert(save_attempt(dir, &job));
        char text[128], expected[32];
        snprintf(expected, sizeof(expected), "retry %u\n", attempt);
        snprintf(text, sizeof(text), "#!/bin/sh\necho 'retry %u' >&2\nexit %d\n", attempt, manager_status);
        script(manager, text);
        int lock = open_lock(dir);
        assert(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0);
        assert(launch_install(lock, manager, package, init, temp, apk, "/dev/null", root));
        close(lock);
        lock = open_lock(dir);
        assert(lock >= 0);
        bool unlocked = false;
        for (unsigned i = 0; i < 500; i++) {
            if (flock(lock, LOCK_EX | LOCK_NB) == 0) { unlocked = true; break; }
            usleep(10000);
        }
        assert(unlocked);
        install_result_t saved = {0};
        assert(read_install_result(dir, &saved) == 1);
        assert(!strcmp(saved.job.job_id, job.job_id) && !strcmp(saved.stage, "failed"));
        assert(saved.exit_code == (manager_status ? manager_status : 23));
        assert(!strcmp(saved.output, expected)); /* only this attempt is kept */
        assert(access(package, F_OK) == -1 && errno == ENOENT);
        assert(access(temp, F_OK) == -1 && errno == ENOENT);
        assert(faccessat(dir, "attempt.tmp", F_OK, 0) == -1 && errno == ENOENT);
        assert(faccessat(dir, "result.tmp", F_OK, 0) == -1 && errno == ENOENT);
        assert(faccessat(dir, "output.tmp", F_OK, 0) == -1 && errno == ENOENT);
        close(lock);
    }
    unlink(manager); unlink(init);
    assert(unlinkat(dir, "attempt", 0) == 0);
    assert(unlinkat(dir, "result", 0) == 0);
    assert(unlinkat(dir, "output", 0) == 0);
    assert(unlinkat(dir, "lock", 0) == 0);
    close(dir);
    assert(rmdir(root) == 0); /* no package/history files accumulated */
}

int main(void) {
    download_write_failure();
    saved_result_validation();
#if defined(MT_TEST_ENTWARE_SHELL)
    char suffix[192];
    assert(strcmp(INSTALL_SHELL, "/opt/bin/sh") == 0);
    assert(capability(suffix, sizeof(suffix)) == NULL);
    assert(fixture_shell_checked);
    assert(strcmp(suffix, "entware_mipsel-3.4_kn.ipk") == 0);
    fixture_shell_available = false;
    assert(strcmp(capability(suffix, sizeof(suffix)), "Installer unavailable") == 0);
    /* Also handle removal between capability preflight and exec: do not
     * fall back to /bin/sh, and never start a package transaction. */
    int unavailable_lock = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(unavailable_lock >= 0);
    assert(!launch_install(unavailable_lock, "/nonexistent-manager", "/missing-package",
                           "/missing-init", "/missing-temp", false, "/dev/null", "/missing-result"));
    close(unavailable_lock);
    fixture_shell_available = true;
#elif !defined(MT_PLATFORM_ENTWARE)
    assert(strcmp(INSTALL_SHELL, "/bin/sh") == 0);
#endif
    for (unsigned mask = 0; mask < 8; mask++) {
        handoff(false, 0, 0, mask, false, false);
        handoff(true, 0, 0, mask, false, false);
    }
    /* A missing service gets start after manager failure. Neither successful
     * nor failed recovery may hide the original manager exit/error. */
    handoff(false, 7, 0, 0, true, false);
    handoff(true, 7, 0, 1, false, false);
    handoff(false, 7, 23, 0, false, false);
    handoff(true, 7, 23, 0, false, false);
    /* A still-running service is left alone on early package rejection. */
    handoff(false, 7, 23, 0, false, true);
    handoff(true, 7, 23, 0, false, true);
    handoff(false, 0, 23, 0, false, false);
    handoff(true, 0, 23, 0, false, false);
    repeated_failure_cleanup(false, 7);
    repeated_failure_cleanup(true, 7);
    repeated_failure_cleanup(false, 0);
    repeated_failure_cleanup(true, 0);
    int lock = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(lock >= 0);
    assert(!launch_install(lock, "/nonexistent-manager", "/missing-package", "/missing-init",
                           "/missing-temp", false, "/nonexistent-console", "/missing-result"));
    close(lock);
    atomic_store(&stopping, true);
    assert(cancel_transfer(NULL, 0, 0, 0, 0) == 1);
    mt_update_shutdown();
    puts("system package handoff, parent death, descriptor isolation, failure and cleanup: passed");
    return 0;
}
