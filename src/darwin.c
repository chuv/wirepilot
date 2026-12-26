// Check only a specific worker for relay traffic. The optional desktop
// journal enumerates processes of the current user on demand.
#include <arpa/inet.h>
#include <errno.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <unistd.h>

static int matches(const struct tcp_sockinfo *tcp, uint16_t port, uint16_t peer) {
    const struct in_sockinfo *in = &tcp->tcpsi_ini;
    if (ntohs((uint16_t)in->insi_lport) != port ||
        ntohl(in->insi_laddr.ina_46.i46a_addr4.s_addr) != INADDR_LOOPBACK)
        return 0;
    if (!peer)
        return tcp->tcpsi_state == TSI_S_LISTEN;
    return tcp->tcpsi_state == TSI_S_ESTABLISHED &&
           ntohs((uint16_t)in->insi_fport) == peer &&
           ntohl(in->insi_faddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK;
}

// Keep OS-private fields in C. Only connecting or established endpoints
// are visible in the journal. Both addresses use network byte order.
struct wp_tcp_row {
    uint8_t local[16], remote[16];
    uint16_t local_port, remote_port;
    uint8_t v6, established;
};

static int observe(struct wp_tcp_row *row, const struct tcp_sockinfo *tcp, int v6) {
    const struct in_sockinfo *in = &tcp->tcpsi_ini;
    if (tcp->tcpsi_state != TSI_S_ESTABLISHED &&
        tcp->tcpsi_state != TSI_S_SYN_SENT && tcp->tcpsi_state != TSI_S_SYN_RECEIVED)
        return 0;
    row->local_port = ntohs((uint16_t)in->insi_lport);
    row->remote_port = ntohs((uint16_t)in->insi_fport);
    row->established = tcp->tcpsi_state == TSI_S_ESTABLISHED;
    row->v6 = v6;
    if (v6) {
        memcpy(row->local, &in->insi_laddr.ina_6, 16);
        memcpy(row->remote, &in->insi_faddr.ina_6, 16);
    } else {
        memcpy(row->local, &in->insi_laddr.ina_46.i46a_addr4, 4);
        memcpy(row->remote, &in->insi_faddr.ina_46.i46a_addr4, 4);
    }
    return 1;
}

static int scan(int pid, uint16_t port, uint16_t peer, struct wp_tcp_row *rows, int limit) {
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
            if (n != (int)sizeof(info) || info.psi.soi_kind != SOCKINFO_TCP ||
                info.psi.soi_type != SOCK_STREAM || info.psi.soi_protocol != IPPROTO_TCP)
                continue;
            const struct tcp_sockinfo *tcp = &info.psi.soi_proto.pri_tcp;
            if (rows) {
                if (info.psi.soi_family != AF_INET && info.psi.soi_family != AF_INET6)
                    continue;
                result += observe(rows + result, tcp, info.psi.soi_family == AF_INET6);
                if (result >= limit)
                    break;
            } else if (info.psi.soi_family == AF_INET && matches(tcp, port, peer)) {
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
    return scan(pid, port, peer, NULL, 0);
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
    return scan(pid, 0, 0, rows, limit);
}
