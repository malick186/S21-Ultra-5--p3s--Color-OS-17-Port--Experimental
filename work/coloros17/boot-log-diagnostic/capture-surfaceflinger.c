#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int surfaceflinger_pid(void) {
    struct dirent *entry;
    DIR *proc = opendir("/proc");
    if (!proc) return -1;
    int found = -1;
    while ((entry = readdir(proc))) {
        char *end;
        long pid = strtol(entry->d_name, &end, 10);
        if (*end || pid <= 0 || pid > 4194304) continue;
        char path[64], name[128] = {0};
        snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t length = read(fd, name, sizeof(name) - 1);
        close(fd);
        if (length > 0 && strcmp(name, "/system/bin/surfaceflinger") == 0) {
            found = (int)pid;
            break;
        }
    }
    closedir(proc);
    return found;
}

int main(void) {
    sleep(18);
    int output = open("/mnt/p3s_rc9_tzlogs/surfaceflinger-backtrace.txt",
                      O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (output < 0) { perror("open backtrace"); return 1; }
    int target = surfaceflinger_pid();
    dprintf(output, "RC9 SurfaceFlinger diagnostic PID=%d\n", target);
    fsync(output);
    if (target < 0) return 1;
    pid_t child = fork();
    if (child == 0) {
        const struct rlimit limit = {1024 * 1024, 1024 * 1024};
        if (setrlimit(RLIMIT_FSIZE, &limit) || dup2(output, STDOUT_FILENO) < 0 ||
            dup2(output, STDERR_FILENO) < 0) _exit(125);
        char pid[16];
        snprintf(pid, sizeof(pid), "%d", target);
        execl("/system/bin/debuggerd", "debuggerd", "-b", pid, (char *)NULL);
        perror("exec debuggerd");
        _exit(126);
    }
    if (child < 0) { dprintf(output, "fork: %s\n", strerror(errno)); return 1; }
    for (int elapsed = 0; elapsed < 25; elapsed++) {
        int status;
        if (waitpid(child, &status, WNOHANG) == child) {
            dprintf(output, "\ndebuggerd wait status=%d\n", status);
            fsync(output);
            return status == 0 ? 0 : 1;
        }
        sleep(1);
    }
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    dprintf(output, "\ndebuggerd timed out\n");
    fsync(output);
    return 1;
}
