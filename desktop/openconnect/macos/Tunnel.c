// The OpenConnect binary is validated by the root-owned hook before
// and after this check. Do not rely on /bin/sh preserving an extra FD.
#include "Tunnel.h"
#include <errno.h>
#include <libproc.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <stdlib.h>
#include <string.h>
#include <sys/kern_control.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/types.h>

int wp_owns_utun(pid_t owner, unsigned unit) {
    if (owner <= 1 || unit == 0 || unit > 255) return 0;
    struct proc_fdinfo fds[1024];
    int n = proc_pidinfo(owner, PROC_PIDLISTFDS, 0, fds, sizeof fds);
    if (n <= 0 || n >= (int)sizeof fds || n % sizeof fds[0] != 0) return 0;
    unsigned matches = 0;
    for (size_t i = 0; i < (size_t)n / sizeof fds[0]; i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo info = {0};
        if (proc_pidfdinfo(owner, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof info)
            != (int)sizeof info) continue;
        const struct socket_info *s = &info.psi;
        if (s->soi_family != AF_SYSTEM || s->soi_type != SOCK_DGRAM ||
            s->soi_kind != SOCKINFO_KERN_CTL) continue;
        const struct kern_ctl_info *c = &s->soi_proto.pri_kern_ctl;
        if (c->kcsi_unit == unit &&
            strncmp(c->kcsi_name, UTUN_CONTROL_NAME, sizeof c->kcsi_name) == 0)
            matches++;
    }
    return matches == 1;
}

uint8_t *wp_ipv4_table(size_t *length) {
    int query[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    *length = 0;
    for (unsigned attempt = 0; attempt < 3; attempt++) {
        size_t bytes = 0;
        if (sysctl(query, 6, NULL, &bytes, NULL, 0) || !bytes || bytes > 4 * 1024 * 1024)
            return NULL;
        // Routes can be added between the two sysctls. Never interpret a
        // partial dump, even when it contains all the expected prefixes.
        const size_t capacity = bytes + 4096;
        uint8_t *table = malloc(capacity);
        if (!table) return NULL;
        bytes = capacity;
        int rc = sysctl(query, 6, table, &bytes, NULL, 0);
        if (rc == 0 && bytes && bytes <= capacity) {
            *length = bytes;
            return table;
        }
        int error = errno;
        free(table);
        if (rc == 0 || error != ENOMEM) break;
    }
    return NULL;
}
