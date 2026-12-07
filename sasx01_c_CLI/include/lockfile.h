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

#ifndef SASE_LOCKFILE_H
#define SASE_LOCKFILE_H

#include <stdbool.h>

typedef struct PortLock PortLock;

PortLock *port_lock_create(const char *port_name);
void port_lock_destroy(PortLock *lock);
bool port_lock_acquire(PortLock *lock, bool force, bool disable);
void port_lock_release(PortLock *lock);
const char *port_lock_path(const PortLock *lock);

#endif  // SASE_LOCKFILE_H
