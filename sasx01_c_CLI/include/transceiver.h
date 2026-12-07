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

#ifndef SASE_TRANSCEIVER_H
#define SASE_TRANSCEIVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "serial_port.h"

typedef enum {
    PKT_STATUS_DATA,
    PKT_STATUS_ERROR,
    PKT_STATUS_TIMEOUT,
    PKT_STATUS_PKT_OUT,
    PKT_STATUS_PKT_IN,
    PKT_STATUS_PKT_IN_ACK,
    PKT_STATUS_PKT_IN_NACK,
} PktStatus;

typedef struct Transceiver Transceiver;

typedef void (*transceiver_data_cb)(PktStatus status, const uint8_t *data, size_t len, void *ctx);
typedef void (*transceiver_status_cb)(bool ok, void *ctx);

typedef struct {
    transceiver_data_cb on_data;
    transceiver_status_cb on_status;
    void *ctx;
} TransceiverCallbacks;

Transceiver *transceiver_create(const char *port, int baudrate, double timeout, const TransceiverCallbacks *cb);
void transceiver_destroy(Transceiver *xcv);
bool transceiver_start(Transceiver *xcv);
void transceiver_stop(Transceiver *xcv);
void transceiver_set_verbose(Transceiver *xcv, bool enabled);
bool transceiver_send(Transceiver *xcv, const uint8_t *payload, size_t len);
bool transceiver_send_expected(Transceiver *xcv,
                               const uint8_t *payload,
                               size_t len,
                               size_t expected_response_len);

#endif  // SASE_TRANSCEIVER_H
