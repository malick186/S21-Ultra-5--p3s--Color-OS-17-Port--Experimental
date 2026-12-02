#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define OUTPUT "/mnt/p3s_rc9_tzlogs/welcome-watchdog.txt"
#define COMPOSITOR_OUTPUT "/mnt/p3s_rc9_tzlogs/welcome-compositor.txt"
#define LIMIT (1024 * 1024)

static int process_matches(long pid, const char *expected) {
    char path[64], cmdline[128] = {0};
    snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t size = read(fd, cmdline, sizeof(cmdline) - 1);
    close(fd);
    return size > 0 && strcmp(cmdline, expected) == 0;
}

static long surfaceflinger_pid(void) {
    DIR *proc = opendir("/proc");
    if (!proc) return -1;
    long target = -1;
    struct dirent *entry;
    while ((entry = readdir(proc))) {
        char *end;
        long pid = strtol(entry->d_name, &end, 10);
        if (pid > 0 && !*end && process_matches(pid, "/system/bin/surfaceflinger")) {
            target = pid;
            break;
        }
    }
    closedir(proc);
    return target;
}

static void capture_compositor(void) {
    long target = surfaceflinger_pid();
    int output = open(COMPOSITOR_OUTPUT, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (output < 0) return;
    dprintf(output, "ColorOS SurfaceFlinger at watchdog PID=%ld\n", target);
    fsync(output);
    if (target <= 0) {
        close(output);
        return;
    }
    pid_t child = fork();
    if (child == 0) {
        const struct rlimit limit = {LIMIT, LIMIT};
        if (setrlimit(RLIMIT_FSIZE, &limit) || dup2(output, STDOUT_FILENO) < 0 ||
            dup2(output, STDERR_FILENO) < 0) _exit(125);
        char pid[24];
        snprintf(pid, sizeof(pid), "%ld", target);
        execl("/system/bin/debuggerd", "debuggerd", "-b", pid, (char *)NULL);
        perror("debuggerd");
        _exit(126);
    }
    if (child > 0) {
        int status, elapsed;
        for (elapsed = 0; elapsed < 20; elapsed++) {
            if (waitpid(child, &status, WNOHANG) == child) break;
            sleep(1);
        }
        if (elapsed == 20) {
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
            dprintf(output, "debuggerd timed out\n");
        }
    }
    fsync(output);
    close(output);
}

static int capture(DIR *directory) {
    struct dirent *entry;
    while ((entry = readdir(directory))) {
        char *end;
        if (strncmp(entry->d_name, "anr_", 4) != 0) continue;
        long pid = strtol(entry->d_name + 4, &end, 10);
        if (pid <= 0 || *end != '_' || !process_matches(pid, "system_server")) continue;
        int fd = openat(dirfd(directory), entry->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        struct stat info;
        if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_size < 4096) {
            close(fd);
            continue;
        }
        sleep(2);
        int output = open(OUTPUT, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (output < 0) {
            close(fd);
            return 0;
        }
        dprintf(output, "ColorOS system_server watchdog PID=%ld\n", pid);
        char buffer[4096];
        for (size_t total = 0; total < LIMIT;) {
            ssize_t bytes = read(fd, buffer, sizeof(buffer));
            if (bytes <= 0 || write(output, buffer, bytes) != bytes) break;
            total += bytes;
        }
        fsync(output);
        close(output);
        close(fd);
        return 1;
    }
    return 0;
}

int main(void) {
    int status = open(OUTPUT, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (status < 0) return 1;
    dprintf(status, "Waiting for the system_server watchdog stack.\n");
    fsync(status);
    close(status);
    for (int elapsed = 0; elapsed < 1200; elapsed += 2) {
        DIR *directory = opendir("/data/anr");
        if (directory) {
            int found = capture(directory);
            closedir(directory);
            if (found) {
                capture_compositor();
                return 0;
            }
        }
        sleep(2);
    }
    return 1;
}
