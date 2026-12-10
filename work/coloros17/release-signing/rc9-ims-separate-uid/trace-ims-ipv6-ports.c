/* Record IPv6 IMS port headers without retaining addresses or SIP contents. */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static long long milliseconds(clockid_t clock)
{
    struct timespec stamp;
    clock_gettime(clock, &stamp);
    return (long long)stamp.tv_sec * 1000 + stamp.tv_nsec / 1000000;
}

int main(int argc, char **argv)
{
    const int duration = argc == 2 ? atoi(argv[1]) : 0;
    if (duration < 1 || duration > 360) {
        fprintf(stderr, "Specify a duration between 1 and 360 seconds.\n");
        return 2;
    }

    /* Inspect direct IPv6 TCP/UDP ports and count ESP. Use ETH_P_ALL for outbound packet taps,
       then check the link protocol in the kernel before reading the IP header. */
    struct sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, 0, 10),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ESP, 13, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 6),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 40),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5060, 5, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5061, 4, 0),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 42),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5060, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 5061, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 54),
        BPF_STMT(BPF_RET | BPF_K, 44),
        BPF_STMT(BPF_RET | BPF_K, 40),
    };
    const struct sock_fprog filter = {
        .len = sizeof(instructions) / sizeof(instructions[0]),
        .filter = instructions,
    };
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) < 0) {
        perror("opening IPv6 header counter");
        return 1;
    }
    const struct sockaddr_ll link = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL)};
    if (bind(fd, (const struct sockaddr *)&link, sizeof(link)) < 0) {
        perror("binding IPv6 header counter");
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    puts("epoch-ms interface direction protocol source-port destination-port tcp-flags");
    long long deadline = milliseconds(CLOCK_MONOTONIC) + duration * 1000LL;
    struct pollfd reader = {.fd = fd, .events = POLLIN};
    for (;;) {
        long long remaining = deadline - milliseconds(CLOCK_MONOTONIC);
        if (remaining <= 0) break;
        int ready = poll(&reader, 1, (int)remaining);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) break;
        struct sockaddr_ll origin = {0};
        socklen_t origin_size = sizeof(origin);
        uint8_t header[54];
        ssize_t bytes = recvfrom(fd, header, sizeof(header), 0, (struct sockaddr *)&origin, &origin_size);
        char name[IF_NAMESIZE];
        if (bytes < 40 || !if_indextoname(origin.sll_ifindex, name)
                || strncmp(name, "rmnet", 5) != 0) continue;
        const char *direction = origin.sll_pkttype == PACKET_OUTGOING ? "out" : "in";
        if (header[6] == IPPROTO_ESP) {
            printf("%lld %s %s esp - - -\n", milliseconds(CLOCK_REALTIME), name, direction);
            continue;
        }
        if (bytes < 44) continue;
        printf("%lld %s %s %s %u %u %02x\n", milliseconds(CLOCK_REALTIME), name,
               direction,
               header[6] == IPPROTO_UDP ? "udp" : "tcp",
               (unsigned)(header[40] * 256 + header[41]),
               (unsigned)(header[42] * 256 + header[43]), bytes == 54 ? header[53] : 0);
    }
    close(fd);
    return 0;
}
