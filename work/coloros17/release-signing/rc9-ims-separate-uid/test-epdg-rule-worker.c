#define main worker_main
#include "epdg-rule-worker.c"
#undef main
#include <assert.h>

static void send_operation(int fd, unsigned char operation, const int *fds, size_t count) {
    union {
        struct cmsghdr header;
        char bytes[CMSG_SPACE(2 * sizeof(int))];
    } control;
    struct iovec part = {.iov_base = &operation, .iov_len = 1};
    struct msghdr msg = {.msg_iov = &part, .msg_iovlen = 1};
    if (count) {
        assert(count <= 2);
        msg.msg_control = control.bytes;
        msg.msg_controllen = CMSG_SPACE(count * sizeof(int));
        struct cmsghdr *item = CMSG_FIRSTHDR(&msg);
        item->cmsg_level = SOL_SOCKET;
        item->cmsg_type = SCM_RIGHTS;
        item->cmsg_len = CMSG_LEN(count * sizeof(int));
        memcpy(CMSG_DATA(item), fds, count * sizeof(int));
    }
    assert(sendmsg(fd, &msg, 0) == 1);
}

int main(void) {
    char fields[4][FIELD_SIZE] = {"ims0", "egress", "iwlan0",
                                 "0123456789abcdef0123456789abcdef"};
    char *argv[23], comment[42], cidr[FIELD_SIZE + 4];
    assert(make_command(ADD_FILTER, fields, argv, comment, cidr));
    assert(!strcmp(argv[0], "/system/bin/p3s_epdg/tc"));
    assert(!strcmp(argv[17], "dev") && !strcmp(argv[18], "iwlan0") && argv[21] == NULL);
    assert(make_command(REMOVE_FILTER, fields, argv, comment, cidr));
    assert(!strcmp(argv[2], "del") && argv[13] == NULL);
    strcpy(fields[1], "root");
    assert(!make_command(ADD_FILTER, fields, argv, comment, cidr));
    strcpy(fields[1], "ingress");
    strcpy(fields[2], "ims0");
    assert(!make_command(ADD_FILTER, fields, argv, comment, cidr));
    fields[2][0] = 0;
    strcpy(fields[1], "2001:db8::5");
    assert(make_command(INSERT_DROP, fields, argv, comment, cidr));
    assert(!strcmp(argv[5], "1") && !strcmp(argv[11], "2001:db8::5/128"));
    assert(!strcmp(argv[15], "p3s-epdg-0123456789abcdef0123456789abcdef"));
    assert(!strcmp(argv[17], "DROP") && argv[18] == NULL);
    strcpy(fields[1], "fe80::1%wlan0");
    assert(!make_command(INSERT_DROP, fields, argv, comment, cidr));
    strcpy(fields[1], "::ffff:192.0.2.1");
    assert(!make_command(INSERT_DROP, fields, argv, comment, cidr));
    fields[1][0] = 0;
    assert(make_command(CHECK_DROP, fields, argv, comment, cidr));
    assert(!strcmp(argv[3], "-C") && !strcmp(argv[8], "ims0"));
    strcpy(fields[0], "-w");
    assert(!make_command(REMOVE_DROP, fields, argv, comment, cidr));
    strcpy(fields[0], "ims0");
    assert(!make_command(255, fields, argv, comment, cidr));
    fields[3][0] = 0;
    assert(make_command(ADD_QUEUE, fields, argv, comment, cidr));
    assert(!strcmp(argv[5], "clsact") && argv[6] == NULL);

    int sockets[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets));
    assert(!system_server_peer(sockets[0]));
    unsigned char operation;
    int received;
    uint64_t cookie = 0;
    send_operation(sockets[0], SHOW_QUEUE, NULL, 0);
    assert(read_operation(sockets[1], &operation, &received));
    assert(operation == SHOW_QUEUE && received == -1);
    send_operation(sockets[0], VERIFY_ERIS, NULL, 0);
    assert(!read_operation(sockets[1], &operation, &received));
    send_operation(sockets[0], VERIFY_ERIS, sockets, 1);
    assert(read_operation(sockets[1], &operation, &received));
    assert(operation == VERIFY_ERIS && received >= 0);
    assert(fcntl(received, F_GETFD) & FD_CLOEXEC);
    assert(!eris_socket_cookie(received, &cookie));
    close(received);
    send_operation(sockets[0], VERIFY_ERIS, sockets, 2);
    assert(!read_operation(sockets[1], &operation, &received) && received == -1);
    send_operation(sockets[0], ADD_FILTER, sockets, 1);
    assert(!read_operation(sockets[1], &operation, &received) && received == -1);
    close(sockets[0]);
    close(sockets[1]);
    puts("Worker command validation, exact argv and foreign-peer rejection passed.");
    puts("Eris descriptor framing rejects missing, excess and unrelated descriptors.");
}
