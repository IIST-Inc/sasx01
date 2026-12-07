/*
 * Copyright (c) 2026 IIST Inc. All rights reserved.
 *
 * This software is the proprietary intellectual property of IIST Inc.
 *
 * Access to this source code is granted only to authorized recipients under
 * explicit agreement with IIST Inc.
 *
 * You may:
 * - Use this software internally for evaluation and integration with IIST
 *   products
 *
 * You may NOT:
 * - Copy, distribute, publish, or disclose this software to any third party
 * - Use this software for commercial purposes without a valid commercial
 *   license from IIST Inc.
 * - Modify or adapt this software for the purpose of creating competing
 *   products or services
 * - Use this software with non-IIST hardware or platforms
 *
 * Any unauthorized use is strictly prohibited.
 *
 * This software is provided "as is", without warranty of any kind.
 *
 * Contact IIST Inc. for licensing and commercial use.
 */

#include "lockfile.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "util.h"

struct PortLock {
    char *port;
    char *path;
};

static uint32_t fnv1a_hash(const char *s) {
    uint32_t hash = 2166136261u;
    while (s && *s) {
        hash ^= (uint8_t)(*s++);
        hash *= 16777619u;
    }
    return hash;
}

PortLock *port_lock_create(const char *port_name) {
    if (!port_name) {
        return NULL;
    }
    PortLock *lock = calloc(1, sizeof(*lock));
    if (!lock) {
        return NULL;
    }
    lock->port = safe_strdup(port_name);
    if (!lock->port) {
        free(lock);
        return NULL;
    }
    char sanitized[256];
    size_t idx = 0;
    for (const char *p = port_name; *p && idx + 1 < sizeof(sanitized); ++p) {
        char c = *p;
        if (c == '/' || c == '\\' || c == ':') {
            c = '_';
        }
        sanitized[idx++] = c;
    }
    sanitized[idx] = '\0';

    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) {
        tmp = "/tmp";
    }
    char filename[512];
    snprintf(filename, sizeof(filename), "sase_%s_%08x.lock", sanitized, fnv1a_hash(port_name));
    lock->path = join_path(tmp, filename);
    if (!lock->path) {
        free(lock->port);
        free(lock);
        return NULL;
    }
    return lock;
}

void port_lock_destroy(PortLock *lock) {
    if (!lock) {
        return;
    }
    port_lock_release(lock);
    free(lock->port);
    free(lock->path);
    free(lock);
}

bool port_lock_acquire(PortLock *lock, bool force, bool disable) {
    if (!lock || disable) {
        return disable;
    }
    while (1) {
        int fd = open(lock->path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) {
            dprintf(fd, "%ld", (long)getpid());
            close(fd);
            return true;
        }
        if (errno == EEXIST && force) {
            unlink(lock->path);
            continue;
        }
        return false;
    }
}

void port_lock_release(PortLock *lock) {
    if (!lock) {
        return;
    }
    unlink(lock->path);
}

const char *port_lock_path(const PortLock *lock) {
    return lock ? lock->path : NULL;
}
