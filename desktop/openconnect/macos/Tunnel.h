#pragma once
#include <stdint.h>
#include <sys/types.h>

int wp_owns_utun(pid_t owner, unsigned unit);

// Returns an owned byte array for one complete snapshot. Caller frees it.
uint8_t *wp_ipv4_table(size_t *length);
