#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_mirred.h>
#include <net/if.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define PRIORITY 49140
#define HANDLE 0x6e9e
#define COOKIE_BYTES 16

static struct rtattr *attribute(struct rtattr *entry, int length, unsigned int type)
{
    while (RTA_OK(entry, length)) {
        if ((entry->rta_type & NLA_TYPE_MASK) == type) return entry;
        entry = RTA_NEXT(entry, length);
    }
    return NULL;
}

static struct rtattr *inside(struct rtattr *parent, unsigned int type)
{
    if (!parent) return NULL;
    return attribute(RTA_DATA(parent), RTA_PAYLOAD(parent), type);
}

static bool equals_text(struct rtattr *entry, const char *text)
{
    return entry && RTA_PAYLOAD(entry) == strlen(text) + 1 &&
           !memcmp(RTA_DATA(entry), text, RTA_PAYLOAD(entry));
}

static bool parse_cookie(const char *value, uint8_t cookie[COOKIE_BYTES])
{
    static const char digits[] = "0123456789abcdef";
    if (strlen(value) != COOKIE_BYTES * 2) return false;
    for (size_t i = 0; i < COOKIE_BYTES; ++i) {
        const char *high = strchr(digits, value[i * 2]);
        const char *low = strchr(digits, value[i * 2 + 1]);
        if (!high || !low) return false;
        cookie[i] = (uint8_t)((high - digits) * 16 + (low - digits));
    }
    return true;
}

static bool matches_action(struct rtattr *actions, unsigned int target, int direction,
                           const uint8_t cookie[COOKIE_BYTES], bool retiring)
{
    if (!actions) return false;
    int remaining = RTA_PAYLOAD(actions);
    struct rtattr *action = RTA_DATA(actions);
    if (!RTA_OK(action, remaining) || (action->rta_type & NLA_TYPE_MASK) != 1) return false;
    struct rtattr *tag = inside(action, TCA_ACT_COOKIE);
    struct rtattr *parameters = inside(inside(action, TCA_ACT_OPTIONS), TCA_MIRRED_PARMS);
    struct tc_mirred mirred;
    if (!equals_text(inside(action, TCA_ACT_KIND), "mirred") ||
        !tag || RTA_PAYLOAD(tag) != COOKIE_BYTES ||
        memcmp(RTA_DATA(tag), cookie, COOKIE_BYTES) ||
        !parameters || RTA_PAYLOAD(parameters) < sizeof(mirred)) return false;
    memcpy(&mirred, RTA_DATA(parameters), sizeof(mirred));
    /* The kernel can clear mirred's reference when the target link disappears. */
    return (mirred.ifindex == target || (retiring && !mirred.ifindex)) && mirred.eaction == direction &&
           mirred.action == TC_ACT_STOLEN && RTA_ALIGN(action->rta_len) == (unsigned int)remaining;
}

static unsigned int parse_index(const char *value)
{
    if (!*value || strspn(value, "0123456789") != strlen(value)) return 0;
    errno = 0;
    unsigned long index = strtoul(value, NULL, 10);
    return errno || index > INT_MAX ? 0 : (unsigned int)index;
}

/* Delete only the exact filter established by the ownership dump above. */
static int delete_owned(int fd, int source, unsigned int parent, const struct sockaddr_nl *kernel)
{
    struct {
        struct nlmsghdr header;
        struct tcmsg filter;
    } request = {
        .header = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)), .nlmsg_type = RTM_DELTFILTER,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK, .nlmsg_seq = 2,
        },
        .filter = {
            .tcm_family = AF_UNSPEC, .tcm_ifindex = source, .tcm_parent = parent,
            .tcm_handle = HANDLE, .tcm_info = (PRIORITY << 16u) | htons(ETH_P_ALL),
        },
    };
    if (sendto(fd, &request, request.header.nlmsg_len, 0,
               (const struct sockaddr *)kernel, sizeof(*kernel)) < 0) return 2;
    struct sockaddr_nl from = {0};
    socklen_t from_length = sizeof(from);
    union { struct nlmsghdr alignment; char bytes[4096]; } buffer;
    ssize_t received;
    do {
        received = recvfrom(fd, buffer.bytes, sizeof(buffer.bytes), 0,
                            (struct sockaddr *)&from, &from_length);
    } while (received < 0 && errno == EINTR);
    struct nlmsghdr *reply = &buffer.alignment;
    if (received < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) || from.nl_pid != 0
        || !NLMSG_OK(reply, received) || reply->nlmsg_seq != 2 || reply->nlmsg_type != NLMSG_ERROR) return 2;
    int result = ((struct nlmsgerr *)NLMSG_DATA(reply))->error;
    return result == 0 || result == -ENOENT || result == -ENODEV ? 0 : 2;
}

int main(int argc, char **argv)
{
    uint8_t cookie[COOKIE_BYTES];
    bool retire = argc == 6 && !strcmp(argv[5], "--retire");
    if ((argc != 5 && !retire) || !parse_cookie(argv[4], cookie)) return 2;
    bool ingress = !strcmp(argv[2], "ingress");
    if (!ingress && strcmp(argv[2], "egress")) return 2;
    int direction = ingress ? TCA_INGRESS_REDIR : TCA_EGRESS_REDIR;
    unsigned int source = retire ? parse_index(argv[1]) : if_nametoindex(argv[1]);
    unsigned int target = retire ? parse_index(argv[3]) : if_nametoindex(argv[3]);
    if (!source || !target || source == target) return 2;
    char name[IF_NAMESIZE];
    if (retire && !if_indextoname(source, name) && (errno == ENXIO || errno == ENODEV)) {
        puts("absent");
        return 0;
    }
    unsigned int parent = TC_H_MAKE(TC_H_CLSACT, ingress ? TC_H_MIN_INGRESS : TC_H_MIN_EGRESS);
    struct {
        struct nlmsghdr header;
        struct tcmsg filter;
    } request = {
        .header = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)), .nlmsg_type = RTM_GETTFILTER,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1,
        },
        .filter = { .tcm_family = AF_UNSPEC, .tcm_ifindex = (int)source, .tcm_parent = parent },
    };
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return 2;
    struct timeval limit = { .tv_sec = 2 };
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) ||
        sendto(fd, &request, request.header.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel)) < 0) {
        close(fd);
        return 2;
    }
    bool owned = false, conflict = false;
    int result = 2;
    for (;;) {
        union { struct nlmsghdr alignment; char bytes[65536]; } buffer;
        struct sockaddr_nl from = {0};
        struct iovec payload = { .iov_base = buffer.bytes, .iov_len = sizeof(buffer.bytes) };
        struct msghdr message = { .msg_name = &from, .msg_namelen = sizeof(from),
                                  .msg_iov = &payload, .msg_iovlen = 1 };
        ssize_t received = recvmsg(fd, &message, 0);
        if (received < 0 && errno == EINTR) continue;
        if (received <= 0 || (message.msg_flags & MSG_TRUNC) || from.nl_pid != 0) break;
        int length = (int)received;
        for (struct nlmsghdr *h = &buffer.alignment; NLMSG_OK(h, length); h = NLMSG_NEXT(h, length)) {
            if (h->nlmsg_seq != 1 || (h->nlmsg_flags & NLM_F_DUMP_INTR)) goto finish;
            if (h->nlmsg_type == NLMSG_ERROR) goto finish;
            if (h->nlmsg_type == NLMSG_DONE) {
                if (NLMSG_PAYLOAD(h, 0) >= sizeof(int) && *(int *)NLMSG_DATA(h) != 0) goto finish;
                if (retire) {
                    if (owned && !conflict) {
                        result = delete_owned(fd, (int)source, parent, &kernel);
                        if (result == 0) puts("removed");
                    } else if (!owned && !conflict) {
                        puts("absent");
                        result = 0;
                    } else {
                        puts("conflict");
                    }
                    goto finish;
                }
                if (if_nametoindex(argv[1]) != source || if_nametoindex(argv[3]) != target) goto finish;
                puts(conflict ? "conflict" : owned ? "owned" : "absent");
                result = 0;
                goto finish;
            }
            if (h->nlmsg_type != RTM_NEWTFILTER || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct tcmsg))) {
                goto finish;
            }
            struct tcmsg *f = NLMSG_DATA(h);
            if (f->tcm_ifindex != (int)source || f->tcm_parent != parent ||
                (f->tcm_info >> 16) != PRIORITY) continue;
            if (f->tcm_handle == 0) continue; /* Linux also emits the classifier header. */
            struct rtattr *attrs = TCA_RTA(f);
            int attrs_length = TCA_PAYLOAD(h);
            struct rtattr *chain = attribute(attrs, attrs_length, TCA_CHAIN);
            uint32_t chain_id = 0;
            if (chain) {
                if (RTA_PAYLOAD(chain) != sizeof(chain_id)) goto finish;
                memcpy(&chain_id, RTA_DATA(chain), sizeof(chain_id));
            }
            struct rtattr *kind = attribute(attrs, attrs_length, TCA_KIND);
            struct rtattr *options = attribute(attrs, attrs_length, TCA_OPTIONS);
            if (chain_id != 0 || f->tcm_handle != HANDLE || (f->tcm_info & 0xffff) != htons(ETH_P_ALL) ||
                !equals_text(kind, "matchall") ||
                !matches_action(inside(options, TCA_MATCHALL_ACT), target, direction, cookie, retire) || owned) {
                conflict = true;
            } else {
                owned = true;
            }
        }
        if (length != 0) break;
    }
finish:
    close(fd);
    return result;
}
