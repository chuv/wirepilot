// Read-only route lookup for the optional macOS TCP interception adapter.
// Compiled against the installed Darwin SDK to keep routing ABI details in C.
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

// Darwin pads routing socket addresses to 32-bit boundaries. The trailing
// zero bytes of the netmask can be omitted (including all of a /0 mask).
static int ipv4_range(const struct rt_msghdr *header, const unsigned char *data,
                      uint32_t *first, uint32_t *last, uint32_t *gateway) {
    size_t off = sizeof(*header);
    uint32_t address = 0, mask = UINT32_MAX;
    *gateway = 0;
    if (!(header->rtm_addrs & RTA_DST))
        return 0;
    for (int bit = RTA_DST; bit <= RTA_NETMASK; bit <<= 1) {
        if (!(header->rtm_addrs & bit))
            continue;
        if (off >= header->rtm_msglen)
            return 0;
        size_t length = data[off];
        size_t padded = length ? (length + 3u) & ~3u : 4;
        if (off + padded > header->rtm_msglen)
            return 0;
        if (bit == RTA_GATEWAY) {
            if (length >= 8 && length <= sizeof(struct sockaddr_in)) {
                struct sockaddr_in ip = {0};
                memcpy(&ip, data + off, length);
                if (ip.sin_family == AF_INET)
                    *gateway = ntohl(ip.sin_addr.s_addr);
            }
        } else {
            struct sockaddr_in ip = {0};
            if (length > sizeof(ip))
                return 0;
            memcpy(&ip, data + off, length);
            if (bit == RTA_DST) {
                if (ip.sin_family != AF_INET || length < 8)
                    return 0;
                address = ntohl(ip.sin_addr.s_addr);
            } else {
                mask = ntohl(ip.sin_addr.s_addr);
            }
        }
        off += padded;
    }
    if (!(header->rtm_flags & RTF_HOST) && !(header->rtm_addrs & RTA_NETMASK))
        return 0;
    if ((~mask & (~mask + 1u)) != 0)
        return 0;
    if (header->rtm_flags & RTF_HOST)
        mask = UINT32_MAX;
    *first = address & mask;
    *last = address | ~mask;
    return 1;
}

struct hop {
    uint32_t index, gateway;
};

enum path_kind {
    DEFAULT_GATEWAY = 1, VERIFIED_CLONE = 2,
    EXPLICIT_ROUTE = -1, TUNNEL_OR_NON_ETHERNET = -2, LINK_OR_REJECT = -3,
    CLONE_PENDING = -4, CLONE_UNVERIFIED = -5, LOOKUP_FAILED = -6
};

static int lookup(uint32_t address, struct hop *result);

static int gateway_route(int flags) {
    return (flags & RTF_UP) && (flags & RTF_GATEWAY) &&
        !(flags & (RTF_REJECT | RTF_BLACKHOLE | RTF_LOCAL | RTF_BROADCAST | RTF_MULTICAST));
}

static int cloned_host(int flags) {
    return gateway_route(flags) && (flags & RTF_WASCLONED) && (flags & RTF_HOST) &&
        !(flags & (RTF_DYNAMIC | RTF_MODIFIED | RTF_LLINFO));
}

// Darwin materializes ordinary destinations as cached /32 hosts after
// a connection. Ignore only gateway clones on the very same physical
// interface and next hop as the active default. Any non-cloned overlapping
// route, including a split VPN prefix, still excludes the destination.
static int exclusions(uint32_t *pairs, int capacity, const struct hop *primary,
                      uint32_t target, uint32_t *omitted) {
    int query[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    size_t length = 0;
    if (sysctl(query, 6, NULL, &length, NULL, 0) || !length || length > 4 * 1024 * 1024)
        return -1;
    length += 4096;
    unsigned char *table = malloc(length);
    if (!table)
        return -1;
    int result = -1, count = 0;
    if (sysctl(query, 6, table, &length, NULL, 0))
        goto done;
    for (size_t off = 0; off < length;) {
        struct rt_msghdr route;
        if (length - off < sizeof(route))
            goto done;
        memcpy(&route, table + off, sizeof(route));
        if (route.rtm_version != RTM_VERSION || route.rtm_msglen < sizeof(route) ||
            route.rtm_msglen > length - off)
            goto done;
        uint32_t first, last, gateway;
        if (!ipv4_range(&route, table + off, &first, &last, &gateway))
            goto done;
        off += route.rtm_msglen;
        if (first == 0 && last == UINT32_MAX)
            continue;
        if (primary->index && cloned_host(route.rtm_flags) && primary->index == route.rtm_index &&
            gateway && primary->gateway == gateway) {
            (*omitted)++;
            continue;
        }
        if (!pairs) {
            if (first <= target && target <= last)
                goto done;
            continue;
        }
        if (count >= capacity)
            goto done;
        pairs[count * 2] = first;
        pairs[count * 2 + 1] = last;
        count++;
    }
    result = count;
done:
    free(table);
    return result;
}

// Fill a flat array of excluded network pairs for the CLI's immutable
// profile. If the primary route is ambiguous, keep every exclusion.
int wp_route_exclusions(uint32_t *pairs, int capacity, uint32_t *omitted) {
    struct hop primary = {0};
    *omitted = 0;
    if (lookup(0, &primary) != DEFAULT_GATEWAY)
        primary.index = 0;
    return exclusions(pairs, capacity, &primary, 0, omitted);
}

// A VPN can appear after the CLI has consumed its immutable profile.
// RTM_GET looks up one destination without opening a connection to it.
// Refuse any more specific route, tunnel or ambiguous response.
static int lookup(uint32_t address, struct hop *result) {
    static atomic_uint sequence = 0;
    struct {
        struct rt_msghdr header;
        struct sockaddr_in dst;
    } msg = {0};
    msg.header.rtm_msglen = sizeof(msg);
    msg.header.rtm_version = RTM_VERSION;
    msg.header.rtm_type = RTM_GET;
    msg.header.rtm_seq = (int)atomic_fetch_add(&sequence, 1);
    msg.header.rtm_addrs = RTA_DST;
    msg.dst.sin_len = sizeof(msg.dst);
    msg.dst.sin_family = AF_INET;
    msg.dst.sin_addr.s_addr = htonl(address);
    int fd = socket(PF_ROUTE, SOCK_RAW, AF_INET);
    if (fd < 0)
        return LOOKUP_FAILED;
    int kind = LOOKUP_FAILED;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
        write(fd, &msg, sizeof(msg)) != (ssize_t)sizeof(msg))
        goto done;
    for (int i = 0; i < 32; i++) {
        unsigned char data[2048];
        struct pollfd read_fd = {.fd = fd, .events = POLLIN};
        if (poll(&read_fd, 1, 50) != 1)
            break;
        ssize_t length = read(fd, data, sizeof(data));
        struct rt_msghdr response;
        if (length < (ssize_t)sizeof(response))
            break;
        memcpy(&response, data, sizeof(response));
        if (response.rtm_type != RTM_GET || response.rtm_seq != msg.header.rtm_seq ||
            response.rtm_pid != getpid())
            continue;
        uint32_t first, last, gateway;
        char name[IF_NAMESIZE];
        int flags = response.rtm_flags;
        if (response.rtm_version != RTM_VERSION || response.rtm_msglen != length ||
            response.rtm_errno || !ipv4_range(&response, data, &first, &last, &gateway))
            goto done;
        result->index = response.rtm_index;
        result->gateway = gateway;
        if (!if_indextoname(response.rtm_index, name) || strncmp(name, "en", 2) ||
            !name[2] || name[2 + strspn(name + 2, "0123456789")])
            kind = TUNNEL_OR_NON_ETHERNET;
        else if (!gateway_route(flags) || !gateway)
            kind = LINK_OR_REJECT;
        else if (first == 0 && last == UINT32_MAX)
            kind = DEFAULT_GATEWAY;
        else if (first == address && last == address && cloned_host(flags))
            kind = CLONE_PENDING;
        else
            kind = EXPLICIT_ROUTE;
        break;
    }
done:
    close(fd);
    return kind;
}

// Positive codes alone are eligible for private CONNECT forwarding.
int wp_default_route(uint32_t address) {
    struct hop effective = {0}, primary = {0};
    int kind = lookup(address, &effective);
    if (kind != CLONE_PENDING)
        return kind;
    uint32_t omitted = 0;
    if (lookup(0, &primary) != DEFAULT_GATEWAY || effective.index != primary.index ||
        effective.gateway != primary.gateway ||
        exclusions(NULL, 0, &primary, address, &omitted) < 0)
        return CLONE_UNVERIFIED;
    return VERIFIED_CLONE;
}

// Secure Client can omit its secure-routes section on macOS. Count
// only active, explicit IPv4 destinations on the utun serving Cisco DNS.
// This observation never decides whether traffic may enter the relay.
int wp_vpn_route_count(uint32_t dns, uint32_t expected_index) {
    struct hop selected = {0};
    char name[IF_NAMESIZE];
    if (!dns || lookup(dns, &selected) != TUNNEL_OR_NON_ETHERNET ||
        !selected.index || (expected_index && expected_index != selected.index) ||
        !if_indextoname(selected.index, name) || strncmp(name, "utun", 4) ||
        !name[4] || name[4 + strspn(name + 4, "0123456789")])
        return -1;
    int query[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    size_t length = 0;
    if (sysctl(query, 6, NULL, &length, NULL, 0) || !length || length > 4 * 1024 * 1024)
        return -1;
    length += 4096;
    unsigned char *table = malloc(length);
    if (!table)
        return -1;
    int result = -1, count = 0, matched = 0;
    if (sysctl(query, 6, table, &length, NULL, 0))
        goto done;
    for (size_t off = 0; off < length;) {
        struct rt_msghdr route;
        if (length - off < sizeof(route))
            goto done;
        memcpy(&route, table + off, sizeof(route));
        if (route.rtm_version != RTM_VERSION || route.rtm_msglen < sizeof(route) ||
            route.rtm_msglen > length - off)
            goto done;
        uint32_t first, last, gateway;
        if (!ipv4_range(&route, table + off, &first, &last, &gateway))
            goto done;
        off += route.rtm_msglen;
        if (route.rtm_index != selected.index || !(route.rtm_flags & RTF_UP) ||
            (route.rtm_flags & (RTF_LOCAL | RTF_REJECT | RTF_BLACKHOLE | RTF_WASCLONED |
                                RTF_IFSCOPE | RTF_LLINFO | RTF_BROADCAST | RTF_MULTICAST)) ||
            first >= 0xe0000000U || (first == 0 && last == UINT32_MAX))
            continue;
        count++;
        if (dns >= first && dns <= last)
            matched = 1;
    }
    if (matched)
        result = count;
done:
    free(table);
    return result;
}
