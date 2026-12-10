#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

enum { SHOW_QUEUE = 1, ADD_QUEUE, READ_FILTER, ADD_FILTER, REMOVE_FILTER,
       CHECK_DROP, INSERT_DROP, REMOVE_DROP, VERIFY_ERIS, RETIRE_FILTER };
enum { FIELD_SIZE = 48, MAX_OUTPUT = 32768 };

static int valid_chars(const char *str, const char *allowed, size_t min, size_t max) {
    size_t n = strlen(str);
    return n >= min && n <= max && strspn(str, allowed) == n;
}

static int iface_valid(const char *name) {
    static const char alnum[] =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.-";
    return valid_chars(name, alnum, 1, 15) && strspn(name, "_.-") == 0;
}

static int peer_context_is(int fd, const char *expected) {
    char context[128] = {0};
    socklen_t size = sizeof(context) - 1;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERSEC, context, &size)) return 0;
    return strcmp(context, expected) == 0;
}

static int system_server_peer(int fd) {
    struct ucred cred;
    socklen_t size = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &size) || size != sizeof(cred)
        || cred.uid != 1000) return 0;
    return peer_context_is(fd, "u:r:system_server:s0");
}

/* Inspect the connected descriptor without reading or writing the Eris stream. */
static int eris_socket_cookie(int fd, uint64_t *cookie) {
    static const char eris_path[] = "/dev/socket/eris";
    struct sockaddr_un peer = {0};
    socklen_t size = sizeof(peer);
    if (getpeername(fd, (struct sockaddr *)&peer, &size) || peer.sun_family != AF_UNIX
        || size < offsetof(struct sockaddr_un, sun_path) + sizeof(eris_path) - 1
        || size > offsetof(struct sockaddr_un, sun_path) + sizeof(eris_path)
        || memcmp(peer.sun_path, eris_path, sizeof(eris_path))) return 0;
    int type;
    size = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) || type != SOCK_STREAM
        || !peer_context_is(fd, "u:r:p3s_eris:s0")) return 0;
    struct pollfd state = {.fd = fd, .events = POLLRDHUP};
    if (poll(&state, 1, 0) < 0 || state.revents &
        (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) return 0;
    size = sizeof(*cookie);
    return getsockopt(fd, SOL_SOCKET, SO_COOKIE, cookie, &size) == 0
        && size == sizeof(*cookie) && *cookie != 0;
}

static size_t make_command(unsigned op, char fields[4][FIELD_SIZE], char *argv[23],
                           char comment[42], char cidr[FIELD_SIZE + 4]) {
    char *source = fields[0], *orientation = fields[1], *target = fields[2];
    char *cookie = fields[3];
    if (op == RETIRE_FILTER) {
        if (!valid_chars(source, "0123456789", 1, 10) || !valid_chars(target, "0123456789", 1, 10)
            || !valid_chars(cookie, "0123456789abcdef", 32, 32)
            || (strcmp(orientation, "ingress") && strcmp(orientation, "egress"))) return 0;
        char *remove[] = {"/system/bin/p3s_epdg/read-tc-ownership", source, orientation,
                          target, cookie, "--retire", NULL};
        memcpy(argv, remove, sizeof(remove));
        return 1;
    }
    if (!iface_valid(source)) return 0;
    if (op == SHOW_QUEUE || op == ADD_QUEUE) {
        if (*orientation || *target || *cookie) return 0;
        char *queue[] = {"/system/bin/p3s_epdg/tc", "qdisc", op == SHOW_QUEUE ? "show" : "add",
                         "dev", source, op == SHOW_QUEUE ? NULL : "clsact", NULL};
        memcpy(argv, queue, sizeof(queue));
        return 1;
    }
    if (!valid_chars(cookie, "0123456789abcdef", 32, 32)) return 0;
    if (op >= READ_FILTER && op <= REMOVE_FILTER) {
        if ((strcmp(orientation, "ingress") && strcmp(orientation, "egress"))
            || !iface_valid(target) || !strcmp(source, target)) return 0;
        if (op == READ_FILTER) {
            char *read[] = {"/system/bin/p3s_epdg/read-tc-ownership", source, orientation, target, cookie, NULL};
            memcpy(argv, read, sizeof(read));
        } else {
            char *filter[] = {"/system/bin/p3s_epdg/tc", "filter", op == ADD_FILTER ? "add" : "del",
                "dev", source, orientation, "protocol", "all", "pref", "49140", "handle", "0x6e9e",
                "matchall", NULL};
            memcpy(argv, filter, sizeof(filter));
            if (op == ADD_FILTER) {
                char *action[] = {"action", "mirred", orientation, "redirect", "dev", target,
                                  "cookie", cookie, NULL};
                memcpy(argv + 13, action, sizeof(action));
            }
        }
        return 1;
    }
    if (op < CHECK_DROP || op > REMOVE_DROP || *target) return 0;
    if (*orientation) {
        struct in6_addr address;
        if (inet_pton(AF_INET6, orientation, &address) != 1 || IN6_IS_ADDR_UNSPECIFIED(&address)
            || IN6_IS_ADDR_MULTICAST(&address) || IN6_IS_ADDR_V4MAPPED(&address)) return 0;
        snprintf(cidr, FIELD_SIZE + 4, "%s/128", orientation);
    }
    snprintf(comment, 42, "p3s-epdg-%s", cookie);
    size_t n = 0;
    argv[n++] = "/system/bin/p3s_epdg/ip6tables";
    argv[n++] = "-w";
    argv[n++] = "1";
    argv[n++] = op == CHECK_DROP ? "-C" : op == INSERT_DROP ? "-I" : "-D";
    argv[n++] = "OUTPUT";
    if (op == INSERT_DROP) argv[n++] = "1";
    argv[n++] = "-p";
    argv[n++] = "icmpv6";
    argv[n++] = "-o";
    argv[n++] = source;
    if (*orientation) {
        argv[n++] = "-s";
        argv[n++] = cidr;
    }
    argv[n++] = "-m";
    argv[n++] = "comment";
    argv[n++] = "--comment";
    argv[n++] = comment;
    argv[n++] = "-j";
    argv[n++] = "DROP";
    argv[n] = NULL;
    return 1;
}

static int run(char *const argv[], char output[MAX_OUTPUT], uint32_t *length) {
    int fd[2];
    if (pipe2(fd, O_CLOEXEC)) return 125;
    pid_t pid = fork();
    if (pid == 0) {
        alarm(3);
        close(fd[0]);
        if (dup2(fd[1], STDOUT_FILENO) == -1 || dup2(fd[1], STDERR_FILENO) == -1) _exit(125);
        close(fd[1]);
        char *const env[] = {"PATH=/system/bin", NULL};
        execve(argv[0], argv, env);
        _exit(126);
    }
    close(fd[1]);
    if (pid < 0) {
        close(fd[0]);
        return 125;
    }
    int oversized = 0;
    char block[1024];
    ssize_t count;
    while ((count = read(fd[0], block, sizeof(block))) != 0) {
        if (count < 0) {
            if (errno == EINTR) continue;
            oversized = 1;
            break;
        }
        if (*length + (size_t)count > MAX_OUTPUT) {
            oversized = 1;
            break;
        }
        memcpy(output + *length, block, (size_t)count);
        *length += (uint32_t)count;
    }
    close(fd[0]);
    if (oversized) kill(pid, SIGKILL);
    int status;
    while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return 125;
    return !oversized && WIFEXITED(status) ? WEXITSTATUS(status) : 125;
}

static int read_exact(int fd, void *data, size_t length) {
    char *next = data;
    while (length) {
        ssize_t count = read(fd, next, length);
        if (count <= 0) return 0;
        next += count;
        length -= (size_t)count;
    }
    return 1;
}

static int send_exact(int fd, const void *data, size_t length) {
    const char *next = data;
    while (length) {
        ssize_t count = send(fd, next, length, MSG_NOSIGNAL);
        if (count <= 0) return 0;
        next += count;
        length -= (size_t)count;
    }
    return 1;
}

static int read_operation(int fd, unsigned char *op, int *passed_fd) {
    *passed_fd = -1;
    struct iovec part = {.iov_base = op, .iov_len = 1};
    union {
        struct cmsghdr header;
        char bytes[CMSG_SPACE(4 * sizeof(int))];
    } control;
    struct msghdr msg = {
        .msg_iov = &part, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
    };
    if (recvmsg(fd, &msg, MSG_CMSG_CLOEXEC) != 1) return 0;
    int valid = !(msg.msg_flags & MSG_CTRUNC);
    for (struct cmsghdr *item = CMSG_FIRSTHDR(&msg); item; item = CMSG_NXTHDR(&msg, item)) {
        if (item->cmsg_level != SOL_SOCKET || item->cmsg_type != SCM_RIGHTS) {
            valid = 0;
            continue;
        }
        size_t count = (item->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; ++i) {
            int next;
            memcpy(&next, CMSG_DATA(item) + i * sizeof(next), sizeof(next));
            if (*passed_fd < 0) {
                *passed_fd = next;
            } else {
                close(next);
                valid = 0;
            }
        }
    }
    if ((*op == VERIFY_ERIS) != (*passed_fd >= 0)) valid = 0;
    if (!valid && *passed_fd >= 0) {
        close(*passed_fd);
        *passed_fd = -1;
    }
    return valid;
}

static void handle(int fd) {
    if (!system_server_peer(fd)) return;
    const struct timeval timeout = {.tv_sec = 2};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))
        || setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) return;
    unsigned char op;
    int passed_fd;
    if (!read_operation(fd, &op, &passed_fd)) return;
    if (op == VERIFY_ERIS) {
        uint64_t cookie = 0;
        int authenticated = eris_socket_cookie(passed_fd, &cookie);
        close(passed_fd);
        char hex[17];
        if (authenticated) snprintf(hex, sizeof(hex), "%016llx", (unsigned long long)cookie);
        const uint32_t reply[] = {htonl(authenticated ? 0 : 124), htonl(authenticated ? 16 : 0)};
        if (send_exact(fd, reply, sizeof(reply)) && authenticated) send_exact(fd, hex, 16);
        return;
    }
    char fields[4][FIELD_SIZE] = {{0}};
    for (size_t i = 0; i < 4; ++i) {
        unsigned char len;
        if (!read_exact(fd, &len, 1) || len >= FIELD_SIZE || !read_exact(fd, fields[i], len)
            || strlen(fields[i]) != len) return;
    }
    char *argv[23], comment[42], cidr[FIELD_SIZE + 4], output[MAX_OUTPUT];
    uint32_t length = 0;
    int status = make_command(op, fields, argv, comment, cidr) ? run(argv, output, &length) : 124;
    const uint32_t reply[] = {htonl((uint32_t)status), htonl(length)};
    if (send_exact(fd, reply, sizeof(reply))) send_exact(fd, output, length);
}

int main(void) {
    const char *socket_fd = getenv("ANDROID_SOCKET_p3s_epdg_rules");
    if (!socket_fd || !valid_chars(socket_fd, "0123456789", 1, 8)) return 1;
    int listener = atoi(socket_fd);
    if (listener < 3 || fcntl(listener, F_SETFD, FD_CLOEXEC) || listen(listener, 4)) return 1;
    for (;;) {
        int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        handle(fd);
        close(fd);
    }
}
