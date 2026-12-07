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

#ifndef SASE_SERIAL_PORT_H
#define SASE_SERIAL_PORT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct SerialPort SerialPort;

SerialPort *serial_port_open(const char *path, int baudrate, double timeout);
void serial_port_close(SerialPort *port);
ssize_t serial_port_write(SerialPort *port, const uint8_t *buf, size_t len);
ssize_t serial_port_read(SerialPort *port, uint8_t *buf, size_t len);
int serial_port_fd(const SerialPort *port);
void serial_port_flush(SerialPort *port);

#endif  // SASE_SERIAL_PORT_H
