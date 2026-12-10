#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

static int run(char *const args[])
{
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }
    if (child == 0) {
        execv(args[0], args);
        perror("execv");
        _exit(125);
    }
    int status;
    if (waitpid(child, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 126;
}

#define TC(...) run((char *const[]){"/probe/linker64", "/probe/tc", __VA_ARGS__, NULL})
#define FILTER(...) run((char *const[]){"/probe/linker64", "/probe/ip6tables", "-w", "1", __VA_ARGS__, NULL})
#define RULE "-p", "icmpv6", "-o", "dummy0", "-s", "2001:db8::1/128", "-m", "comment", \
             "--comment", "p3s-epdg-probe", "-j", "DROP"
#define COOKIE "b512da2eec684fe6975c7cbc16890d01"

static int expect_state(const char *source, const char *hook, const char *target,
                        const char *cookie, const char *expected)
{
    int channel[2];
    if (pipe(channel) != 0) return 1;
    pid_t child = fork();
    if (child < 0) {
        close(channel[0]);
        close(channel[1]);
        return 1;
    }
    if (child == 0) {
        close(channel[0]);
        if (dup2(channel[1], STDOUT_FILENO) < 0) _exit(125);
        close(channel[1]);
        execl("/probe/read-tc-ownership", "/probe/read-tc-ownership", source, hook, target, cookie, NULL);
        _exit(125);
    }
    close(channel[1]);
    char reply[32] = {0};
    ssize_t size = read(channel[0], reply, sizeof(reply) - 1);
    close(channel[0]);
    int status;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        size <= 0 || strcmp(reply, expected)) return 1;
    return 0;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (mount("proc", "/proc", "proc", 0, NULL) ||
        mount("sysfs", "/sys", "sysfs", 0, NULL) ||
        setenv("LD_LIBRARY_PATH", "/probe/lib", 1) ||
        setenv("XTABLES_LOCKFILE", "/probe/xtables.lock", 1)) {
        perror("probe bootstrap");
        goto failed;
    }
    if (!if_nametoindex("dummy0") || !if_nametoindex("dummy1")) {
        fprintf(stderr, "EPDG_ARM64_PROBE no dummy interfaces\n");
        goto failed;
    }
    if (TC("qdisc", "add", "dev", "dummy0", "clsact") ||
        TC("qdisc", "add", "dev", "dummy1", "clsact") ||
        TC("filter", "add", "dev", "dummy0", "egress", "protocol", "all", "pref", "49140",
           "handle", "0x6e9e", "matchall", "action", "mirred", "egress", "redirect", "dev", "dummy1",
           "cookie", COOKIE) ||
        TC("filter", "add", "dev", "dummy1", "ingress", "protocol", "all", "pref", "49140",
           "handle", "0x6e9e", "matchall", "action", "mirred", "ingress", "redirect", "dev", "dummy0",
           "cookie", COOKIE) ||
        TC("-s", "-d", "filter", "show", "dev", "dummy0", "egress", "pref", "49140") ||
        TC("-s", "-d", "filter", "show", "dev", "dummy1", "ingress", "pref", "49140")) {
        fprintf(stderr, "EPDG_ARM64_PROBE traffic control failed\n");
        goto failed;
    }
    puts("EPDG_ARM64_PROBE redirects passed");
    if (expect_state("dummy0", "egress", "dummy1", COOKIE, "owned\n") ||
        expect_state("dummy1", "ingress", "dummy0", COOKIE, "owned\n") ||
        expect_state("dummy0", "egress", "dummy1", "ac69062b574e4467b9ea45f370bcfc79", "conflict\n")) {
        fprintf(stderr, "EPDG_ARM64_PROBE ownership readback failed\n");
        goto failed;
    }
    puts("EPDG_ARM64_PROBE filter ownership passed");
    if (FILTER("-I", "OUTPUT", "1", RULE) ||
        FILTER("-C", "OUTPUT", RULE) ||
        FILTER("-D", "OUTPUT", RULE) ||
        FILTER("-C", "OUTPUT", RULE) != 1) {
        fprintf(stderr, "EPDG_ARM64_PROBE IPv6 rule lifecycle failed\n");
        goto failed;
    }
    puts("EPDG_ARM64_PROBE IPv6 rule lifecycle passed");
    char mobile[12], tunnel[12];
    snprintf(mobile, sizeof(mobile), "%u", if_nametoindex("dummy0"));
    snprintf(tunnel, sizeof(tunnel), "%u", if_nametoindex("dummy1"));
    if (run((char *const[]){"/probe/read-tc-ownership", mobile, "egress", tunnel,
                           "ac69062b574e4467b9ea45f370bcfc79", "--retire", NULL}) != 2 ||
        expect_state("dummy0", "egress", "dummy1", COOKIE, "owned\n") ||
        run((char *const[]){"/probe/read-tc-ownership", mobile, "egress", tunnel,
                           COOKIE, "--retire", NULL}) ||
        run((char *const[]){"/probe/read-tc-ownership", tunnel, "ingress", mobile,
                           COOKIE, "--retire", NULL}) ||
        expect_state("dummy0", "egress", "dummy1", COOKIE, "absent\n") ||
        expect_state("dummy1", "ingress", "dummy0", COOKIE, "absent\n")) goto failed;
    puts("EPDG_ARM64_PROBE owned retirement passed");
    puts("EPDG_ARM64_PROBE PASS");
    reboot(RB_AUTOBOOT);
    return 0;

failed:
    puts("EPDG_ARM64_PROBE FAIL");
    reboot(RB_AUTOBOOT);
    return 1;
}
