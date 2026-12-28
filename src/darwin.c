// Check a specific worker via libproc. For the privileged extension only,
// match the reverse UDP tuple in a bounded kernel snapshot. The optional
// socket journal enumerates processes of the current user on demand.
#include <arpa/inet.h>
#include <errno.h>
#include <libproc.h>
#include <netinet/in_pcb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int bound_loopback(const struct in_sockinfo *in, uint16_t port) {
    return ntohs((uint16_t)in->insi_lport) == port &&
           ntohl(in->insi_laddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK;
}

static int matches_udp(const struct socket_info *socket, uint16_t port) {
    if (socket->soi_kind != SOCKINFO_IN || socket->soi_family != AF_INET ||
        socket->soi_type != SOCK_DGRAM || socket->soi_protocol != IPPROTO_UDP ||
        (socket->soi_state & (SOI_S_ISCONNECTED | SOI_S_ISCONNECTING | SOI_S_ISDISCONNECTING)))
        return 0;
    const struct in_sockinfo *in = &socket->soi_proto.pri_in;
    return bound_loopback(in, port) && in->insi_fport == 0 &&
           in->insi_faddr.ina_46.i46a_addr4.s_addr == INADDR_ANY;
}

static int matches_tcp(const struct tcp_sockinfo *tcp, uint16_t port, uint16_t peer) {
    const struct in_sockinfo *in = &tcp->tcpsi_ini;
    if (!bound_loopback(in, port))
        return 0;
    if (!peer)
        return tcp->tcpsi_state == TSI_S_LISTEN;
    return tcp->tcpsi_state == TSI_S_ESTABLISHED &&
           ntohs((uint16_t)in->insi_fport) == peer &&
           ntohl(in->insi_faddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK;
}

// wp_tcp_rows keeps its original layout and 0/1 established flag.
// Only wp_socket_rows can return the two additional UDP states.
enum { WP_TCP_CONNECTING = 0, WP_TCP_ESTABLISHED = 1, WP_UDP_BOUND = 2, WP_UDP_CONNECTED = 3 };
struct wp_tcp_row {
    uint8_t local[16], remote[16];
    uint16_t local_port, remote_port;
    uint8_t v6, state;
};

static int observe(struct wp_tcp_row *row, const struct socket_info *socket, int include_udp) {
    if (socket->soi_family != AF_INET && socket->soi_family != AF_INET6)
        return 0;
    const struct in_sockinfo *in;
    if (socket->soi_kind == SOCKINFO_TCP && socket->soi_type == SOCK_STREAM &&
        socket->soi_protocol == IPPROTO_TCP) {
        const struct tcp_sockinfo *tcp = &socket->soi_proto.pri_tcp;
        if (tcp->tcpsi_state != TSI_S_ESTABLISHED &&
            tcp->tcpsi_state != TSI_S_SYN_SENT && tcp->tcpsi_state != TSI_S_SYN_RECEIVED)
            return 0;
        in = &tcp->tcpsi_ini;
        row->state = tcp->tcpsi_state == TSI_S_ESTABLISHED ? WP_TCP_ESTABLISHED : WP_TCP_CONNECTING;
    } else if (include_udp && socket->soi_kind == SOCKINFO_IN && socket->soi_type == SOCK_DGRAM &&
               socket->soi_protocol == IPPROTO_UDP) {
        in = &socket->soi_proto.pri_in;
        if (!in->insi_lport)
            return 0;
        // A sendto() destination on an unconnected socket is not a peer.
        row->state = (socket->soi_state & SOI_S_ISCONNECTED) ? WP_UDP_CONNECTED : WP_UDP_BOUND;
    } else {
        return 0;
    }
    row->local_port = ntohs((uint16_t)in->insi_lport);
    row->remote_port = row->state == WP_UDP_BOUND ? 0 : ntohs((uint16_t)in->insi_fport);
    row->v6 = socket->soi_family == AF_INET6;
    if (row->v6) {
        memcpy(row->local, &in->insi_laddr.ina_6, 16);
        memcpy(row->remote, &in->insi_faddr.ina_6, 16);
    } else {
        memcpy(row->local, &in->insi_laddr.ina_46.i46a_addr4, 4);
        memcpy(row->remote, &in->insi_faddr.ina_46.i46a_addr4, 4);
    }
    return 1;
}

static int scan(int pid, int protocol, uint16_t port, uint16_t peer, struct wp_tcp_row *rows, int limit) {
    struct proc_fdinfo stack[128], *fds = stack;
    int capacity = sizeof(stack);
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, capacity);
    if (bytes == capacity) {
        // A busy worker may have more than 128 descriptors. Include slack for
        // racing accepts. A partial list still requires a positive match.
        int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (size <= 0 || size > 1024 * 1024)
            return -EOVERFLOW;
        capacity = size + sizeof(stack);
        fds = malloc(capacity);
        if (!fds)
            return -ENOMEM;
        bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, capacity);
    }
    int result = 0;
    if (bytes <= 0 || bytes > capacity || bytes % sizeof(*fds) != 0) {
        result = -EIO;
    } else {
        size_t count = (size_t)bytes / sizeof(*fds);
        for (size_t i = 0; i < count; ++i) {
            if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET)
                continue;
            struct socket_fdinfo info;
            int n = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
            if (n != (int)sizeof(info))
                continue;
            if (rows) {
                result += observe(rows + result, &info.psi, protocol == 0);
                if (result >= limit)
                    break;
                continue;
            }
            if (protocol == IPPROTO_UDP) {
                if (matches_udp(&info.psi, port)) {
                    result = 1;
                    break;
                }
                continue;
            }
            if (info.psi.soi_kind != SOCKINFO_TCP ||
                info.psi.soi_type != SOCK_STREAM || info.psi.soi_protocol != IPPROTO_TCP)
                continue;
            const struct tcp_sockinfo *tcp = &info.psi.soi_proto.pri_tcp;
            if (info.psi.soi_family == AF_INET && matches_tcp(tcp, port, peer)) {
                result = 1;
                break;
            }
        }
    }
    if (fds != stack)
        free(fds);
    return result;
}

// 1 is affirmative evidence, 0 means no matching socket, negative is -errno.
int wp_owns_tcp(int pid, uint16_t port, uint16_t peer) {
    return scan(pid, IPPROTO_TCP, port, peer, NULL, 0);
}

int wp_owns_udp(int pid, uint16_t port) {
    return scan(pid, IPPROTO_UDP, port, 0, NULL, 0);
}

// Unlike the worker, the system extension runs as root. The first datagram
// must have a matching connected socket in the kernel's UDP snapshot. Only
// a boolean crosses the FFI boundary. No socket addresses are kept or logged.
static int extension_peer(const unsigned char *data, size_t size, uint16_t port, uint16_t relay) {
    struct xinpgen first, last;
    struct xinpcb64 row;
    if (size < 2 * sizeof(first) || (size - 2 * sizeof(first)) % sizeof(row))
        return -EIO;
    memcpy(&first, data, sizeof(first));
    memcpy(&last, data + size - sizeof(last), sizeof(last));
    if (first.xig_len != sizeof(first) || last.xig_len != sizeof(last))
        return -EIO;
    if (first.xig_gen != last.xig_gen)
        return -EAGAIN;
    int found = 0;
    for (size_t offset = sizeof(first); offset < size - sizeof(last); offset += sizeof(row)) {
        memcpy(&row, data + offset, sizeof(row));
        if (row.xi_len != sizeof(row))
            return -EIO;
        if (row.inp_lport != htons(port) || row.inp_fport != htons(relay) ||
            !(row.inp_vflag & INP_IPV4) ||
            ntohl(row.inp_laddr.s_addr) != INADDR_LOOPBACK ||
            ntohl(row.inp_faddr.s_addr) != INADDR_LOOPBACK)
            continue;
        const struct xsocket64 *so = &row.xi_socket;
        if (found || row.inp_gencnt > first.xig_gen || so->xso_len != sizeof(*so) ||
            so->xso_family != AF_INET || so->xso_protocol != IPPROTO_UDP ||
            so->so_type != SOCK_DGRAM || !(so->so_state & SOI_S_ISCONNECTED) || so->so_uid != 0)
            return 0;
        found = 1;
    }
    return found;
}

int wp_extension_udp(uint16_t port, uint16_t relay) {
    const char *name = "net.inet.udp.pcblist64";
    // At most one retry if the table grows or changes while being copied.
    for (int attempt = 0; attempt < 2; ++attempt) {
        size_t capacity = 0;
        if (sysctlbyname(name, NULL, &capacity, NULL, 0) < 0)
            return -errno;
        if (!capacity || capacity > 4 * 1024 * 1024)
            return -EOVERFLOW;
        unsigned char *data = malloc(capacity);
        if (!data)
            return -ENOMEM;
        size_t size = capacity;
        int result;
        if (sysctlbyname(name, data, &size, NULL, 0) < 0)
            result = -errno;
        else
            result = size > capacity ? -EOVERFLOW : extension_peer(data, size, port, relay);
        free(data);
        if (result != -ENOMEM && result != -EAGAIN)
            return result;
    }
    return -EAGAIN;
}

int wp_user_pids(int *pids, int bytes) {
    return proc_listpids(PROC_UID_ONLY, getuid(), pids, bytes);
}

uint64_t wp_user_start(int pid) {
    struct proc_bsdinfo info;
    int bytes = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info));
    if (bytes != (int)sizeof(info) || info.pbi_uid != getuid() || info.pbi_pid != (uint32_t)pid)
        return 0;
    return info.pbi_start_tvsec * 1000000ULL + info.pbi_start_tvusec;
}

int wp_tcp_rows(int pid, struct wp_tcp_row *rows, int limit) {
    if (limit <= 0 || !rows)
        return -EINVAL;
    return scan(pid, IPPROTO_TCP, 0, 0, rows, limit);
}

int wp_socket_rows(int pid, struct wp_tcp_row *rows, int limit) {
    if (limit <= 0 || !rows)
        return -EINVAL;
    return scan(pid, 0, 0, 0, rows, limit);
}
