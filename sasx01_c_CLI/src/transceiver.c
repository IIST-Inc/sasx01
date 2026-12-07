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

#include "transceiver.h"

#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "serial_port.h"
#include "util.h"

#define PKT_ACK_SIZE 6
#define PKT_HDR_SIZE 3
#define PKT_FIX_LEN 7
#define PKT_SC_FIX_LEN 24
#define PKT_IV_SIZE 16
#define PKT_DAT_MAX 254
#define PKT_SEQ_MAX 253

#define PKT_LEN_IDX 3
#define PKT_LCS_IDX 4
#define PKT_TFI_IDX 5
#define PKT_DCS_OFS 5

#define DATA_TFI_IDX 0
#define DATA_RSP_IDX 1
#define DATA_SEQNUM_IDX 2
#define DATA_SEQDAT_IDX 3
#define DATA_SEQFLG 0x80
#define DATA_RSP_MSK 0x7F

#define SEQ_PKT_IDX 1
#define SEQ_SEQDAT_IDX 2

#define SESSION_CMD 0x02
#define SESSION_RSP_LEN 67
#define SESSION_PK_OFS 2

#define DEV_TFI_DAT 0xD5
#define DEV_TFI_SEQDAT 0xD7
#define DEV_TFI_ERR 0x7F

static const uint8_t ACK_PKT[] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
static const uint8_t NACK_PKT[] = {0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00};

static void short_backoff(void) {
    const struct timespec req = {.tv_sec = 0, .tv_nsec = 500000};
    nanosleep(&req, NULL);
}

typedef enum {
    ACK_NONE,
    ACK_OK,
    ACK_NACK,
    ACK_TIMEOUT
} AckStatus;

struct TxItem {
    uint8_t *data;
    size_t len;
    size_t expected_response_len;
    struct TxItem *next;
};

struct PacketList {
    uint8_t **items;
    size_t *lens;
    size_t count;
    size_t cap;
};

struct Transceiver {
    char *port_name;
    int baudrate;
    double timeout;

    SerialPort *port;
    pthread_t thread;
    bool running;
    bool verbose;

    pthread_mutex_t tx_lock;
    pthread_cond_t tx_cond;
    struct TxItem *tx_head;
    struct TxItem *tx_tail;

    uint8_t *rx_buf;
    size_t rx_len;
    size_t rx_cap;

    uint8_t *seq_buf;
    size_t seq_len;
    size_t seq_cap;
    uint8_t seq_idx;
    uint8_t seq_num;
    size_t expected_response_len;

    AckStatus ack;

    bool has_ses_key;
    uint8_t ses_key[32];
    EC_KEY *ec_key;
    uint8_t pub_key[64];
    size_t pub_len;

    TransceiverCallbacks cb;
};

static void packet_list_init(struct PacketList *pl) {
    pl->items = NULL;
    pl->lens = NULL;
    pl->count = 0;
    pl->cap = 0;
}

static void packet_list_free(struct PacketList *pl) {
    if (!pl) {
        return;
    }
    for (size_t i = 0; i < pl->count; ++i) {
        free(pl->items[i]);
    }
    free(pl->items);
    free(pl->lens);
    pl->items = NULL;
    pl->lens = NULL;
    pl->count = pl->cap = 0;
}

static bool packet_list_append(struct PacketList *pl, uint8_t *pkt, size_t len) {
    if (pl->count == pl->cap) {
        size_t new_cap = pl->cap ? pl->cap * 2 : 4;
        uint8_t **items = malloc(new_cap * sizeof(uint8_t *));
        size_t *lens = malloc(new_cap * sizeof(size_t));
        if (!items || !lens) {
            free(items);
            free(lens);
            return false;
        }
        if (pl->items) {
            memcpy(items, pl->items, pl->count * sizeof(uint8_t *));
            free(pl->items);
        }
        if (pl->lens) {
            memcpy(lens, pl->lens, pl->count * sizeof(size_t));
            free(pl->lens);
        }
        pl->items = items;
        pl->lens = lens;
        pl->cap = new_cap;
    }
    pl->items[pl->count] = pkt;
    pl->lens[pl->count] = len;
    pl->count++;
    return true;
}

static void emit_status(struct Transceiver *xcv, bool ok) {
    if (xcv->cb.on_status) {
        xcv->cb.on_status(ok, xcv->cb.ctx);
    }
}

static void emit_data(struct Transceiver *xcv, PktStatus st, const uint8_t *data, size_t len) {
    if (xcv->cb.on_data) {
        xcv->cb.on_data(st, data, len, xcv->cb.ctx);
    }
}

static bool ensure_capacity(uint8_t **buf, size_t *cap, size_t needed) {
    if (*cap >= needed) {
        return true;
    }
    size_t new_cap = *cap ? *cap : 512;
    while (new_cap < needed) {
        new_cap *= 2;
    }
    uint8_t *tmp = realloc(*buf, new_cap);
    if (!tmp) {
        return false;
    }
    *buf = tmp;
    *cap = new_cap;
    return true;
}

static void append_rx(struct Transceiver *xcv, const uint8_t *data, size_t len) {
    if (!ensure_capacity(&xcv->rx_buf, &xcv->rx_cap, xcv->rx_len + len)) {
        return;
    }
    memcpy(xcv->rx_buf + xcv->rx_len, data, len);
    xcv->rx_len += len;
}

static void trim_buffer(struct Transceiver *xcv, size_t count) {
    if (count >= xcv->rx_len) {
        xcv->rx_len = 0;
        return;
    }
    if (count > 0) {
        memmove(xcv->rx_buf, xcv->rx_buf + count, xcv->rx_len - count);
        xcv->rx_len -= count;
        return;
    }
    if (xcv->rx_len < PKT_HDR_SIZE) {
        return;
    }
    for (size_t i = 0; i + PKT_HDR_SIZE <= xcv->rx_len; ++i) {
        if (memcmp(xcv->rx_buf + i, ACK_PKT, PKT_HDR_SIZE) == 0) {
            if (i) {
                memmove(xcv->rx_buf, xcv->rx_buf + i, xcv->rx_len - i);
                xcv->rx_len -= i;
            }
            return;
        }
        if (xcv->rx_buf[i] == 0x00 && xcv->rx_buf[i + 1] == 0x00 && xcv->rx_buf[i + 2] == 0xFF) {
            if (i) {
                memmove(xcv->rx_buf, xcv->rx_buf + i, xcv->rx_len - i);
                xcv->rx_len -= i;
            }
            return;
        }
    }
    if (xcv->rx_len > PKT_HDR_SIZE) {
        memmove(xcv->rx_buf, xcv->rx_buf + xcv->rx_len - (PKT_HDR_SIZE - 1), PKT_HDR_SIZE - 1);
        xcv->rx_len = PKT_HDR_SIZE - 1;
    }
}

static bool checksum_valid(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; ++i) {
        sum += data[i];
    }
    return (sum & 0xFF) == 0;
}

static void aes_ctr(uint8_t *buf, size_t len, const uint8_t *key, const uint8_t *iv) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return;
    }
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return;
    }
    int out_len = 0;
    EVP_EncryptUpdate(ctx, buf, &out_len, buf, (int)len);
    EVP_CIPHER_CTX_free(ctx);
}

static bool derive_session_key(struct Transceiver *xcv, const uint8_t *peer) {
    if (!xcv->ec_key) {
        return false;
    }
    EC_KEY *peer_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (!peer_key) {
        return false;
    }
    uint8_t buf[65];
    buf[0] = 0x04;
    memcpy(buf + 1, peer, 64);
    const uint8_t *pp = buf;
    if (!o2i_ECPublicKey(&peer_key, &pp, sizeof(buf))) {
        EC_KEY_free(peer_key);
        return false;
    }
    const EC_POINT *point = EC_KEY_get0_public_key(peer_key);
    int secret_len = ECDH_compute_key(xcv->ses_key, sizeof(xcv->ses_key), point, xcv->ec_key, NULL);
    EC_KEY_free(peer_key);
    if (secret_len < 32) {
        return false;
    }
    xcv->has_ses_key = true;
    return true;
}

static bool gen_data_packet(struct Transceiver *xcv, const uint8_t *data, size_t len, bool seq, uint8_t seq_idx, uint8_t **out, size_t *out_len) {
    uint8_t tfi = seq ? 0xD6 : 0xD4;
    uint8_t len_field = seq ? (uint8_t)(len + 2) : (uint8_t)(len + 1);
    uint8_t lcs = seq ? (uint8_t)(0xFF - len - 1) : (uint8_t)(0xFF - len);
    size_t base = seq ? (7 + len + 2) : (6 + len + 2);
    size_t extra = (xcv->has_ses_key && tfi != DEV_TFI_ERR) ? 17 : 0;
    uint8_t *pkt = malloc(base + extra);
    if (!pkt) {
        return false;
    }
    size_t idx = 0;
    pkt[idx++] = 0x00;
    pkt[idx++] = 0x00;
    pkt[idx++] = 0xFF;
    pkt[idx++] = len_field;
    pkt[idx++] = lcs;
    pkt[idx++] = tfi;
    if (seq) {
        pkt[idx++] = seq_idx;
    }
    memcpy(pkt + idx, data, len);
    idx += len;
    uint32_t sum = tfi + (seq ? seq_idx : 0);
    for (size_t i = 0; i < len; ++i) {
        sum += data[i];
    }
    pkt[idx++] = (uint8_t)((0x100 - (sum & 0xFF)) & 0xFF);
    pkt[idx++] = 0x00;
    size_t final_len = idx;

    if (!(xcv->has_ses_key && tfi != DEV_TFI_ERR)) {
        *out = pkt;
        *out_len = final_len;
        return true;
    }

    size_t data_ofs = seq ? 7 : 6;
    uint8_t *payload = pkt + data_ofs;
    uint8_t iv[PKT_IV_SIZE];
    RAND_bytes(iv, sizeof(iv));
    uint8_t *tmp = malloc(len);
    if (!tmp) {
        free(pkt);
        return false;
    }
    memcpy(tmp, payload, len);
    aes_ctr(tmp, len, xcv->ses_key, iv);
    memcpy(payload, tmp, len);
    free(tmp);

    sum = tfi + (seq ? seq_idx : 0);
    for (size_t i = 0; i < len; ++i) {
        sum += payload[i];
    }
    pkt[data_ofs + len] = (uint8_t)((0x100 - (sum & 0xFF)) & 0xFF);

    size_t tail = data_ofs + len + 1;  // currently pointing to 0x00
    memmove(pkt + tail + PKT_IV_SIZE + 1, pkt + tail, 1);
    memcpy(pkt + tail, iv, PKT_IV_SIZE);
    uint32_t iv_sum = 0;
    for (size_t i = 0; i < PKT_IV_SIZE; ++i) {
        iv_sum += iv[i];
    }
    pkt[tail + PKT_IV_SIZE] = (uint8_t)((0x100 - (iv_sum & 0xFF)) & 0xFF);
    final_len = tail + PKT_IV_SIZE + 1 + 1;
    *out = pkt;
    *out_len = final_len;
    return true;
}

static bool wrap_packet(struct Transceiver *xcv, const uint8_t *payload, size_t len, struct PacketList *list) {
    packet_list_init(list);
    const size_t max_payload = (PKT_DAT_MAX - 1u) + (UINT8_MAX * PKT_SEQ_MAX);
    if (!payload || len == 0 || len > max_payload) {
        return false;
    }
    size_t work_cap = len + sizeof(xcv->pub_key) + 4;
    uint8_t *work = malloc(work_cap);
    if (!work) {
        return false;
    }
    memcpy(work, payload, len);
    size_t work_len = len;
    if (!xcv->has_ses_key && len == 1 && payload[0] == SESSION_CMD && xcv->pub_len == 64) {
        memcpy(work + work_len, xcv->pub_key, xcv->pub_len);
        work_len += xcv->pub_len;
    }

    if (work_len <= PKT_DAT_MAX) {
        uint8_t *pkt = NULL;
        size_t pkt_len = 0;
        if (!gen_data_packet(xcv, work, work_len, false, 0, &pkt, &pkt_len)) {
            free(work);
            packet_list_free(list);
            return false;
        }
        bool ok = packet_list_append(list, pkt, pkt_len);
        free(work);
        if (!ok) {
            free(pkt);
            packet_list_free(list);
        }
        return ok;
    }

    size_t arr_len = work_len + 1;
    uint8_t *arr = malloc(arr_len);
    if (!arr) {
        free(work);
        packet_list_free(list);
        return false;
    }
    arr[0] = work[0] | DATA_SEQFLG;
    size_t remaining = work_len + 1 - PKT_DAT_MAX;
    size_t seq_needed = (remaining + PKT_SEQ_MAX - 1) / PKT_SEQ_MAX;
    if (seq_needed == 0 || seq_needed > UINT8_MAX) {
        free(arr);
        free(work);
        packet_list_free(list);
        return false;
    }
    arr[1] = (uint8_t)seq_needed;
    memcpy(arr + 2, work + 1, work_len - 1);
    free(work);

    uint8_t *first = malloc(PKT_DAT_MAX);
    if (!first) {
        free(arr);
        packet_list_free(list);
        return false;
    }
    memcpy(first, arr, PKT_DAT_MAX);
    uint8_t *pkt = NULL;
    size_t pkt_len = 0;
    if (!gen_data_packet(xcv, first, PKT_DAT_MAX, false, 0, &pkt, &pkt_len)) {
        free(first);
        free(arr);
        packet_list_free(list);
        return false;
    }
    free(first);
    if (!packet_list_append(list, pkt, pkt_len)) {
        free(arr);
        free(pkt);
        packet_list_free(list);
        return false;
    }

    size_t offset = PKT_DAT_MAX;
    uint8_t seq_idx = 0;
    while (offset < arr_len) {
        size_t chunk = (arr_len - offset > PKT_SEQ_MAX) ? PKT_SEQ_MAX : (arr_len - offset);
        if (!gen_data_packet(xcv, arr + offset, chunk, true, seq_idx, &pkt, &pkt_len)) {
            free(arr);
            packet_list_free(list);
            return false;
        }
        if (!packet_list_append(list, pkt, pkt_len)) {
            free(arr);
            free(pkt);
            packet_list_free(list);
            return false;
        }
        offset += chunk;
        seq_idx++;
    }
    free(arr);
    return true;
}

static void handle_raw_response(struct Transceiver *xcv);

static void wait_for_ack(struct Transceiver *xcv) {
    uint64_t start = now_millis();
    while (now_millis() - start < 500) {
        handle_raw_response(xcv);
        if (xcv->ack == ACK_OK || xcv->ack == ACK_NACK) {
            return;
        }
        short_backoff();
    }
    xcv->ack = ACK_TIMEOUT;
}

static bool send_packet_and_wait(struct Transceiver *xcv, uint8_t *pkt, size_t len) {
    while (xcv->running) {
        xcv->ack = ACK_NONE;
        serial_port_write(xcv->port, pkt, len);
        if (xcv->verbose) {
            emit_data(xcv, PKT_STATUS_PKT_OUT, pkt, len);
        }
        wait_for_ack(xcv);
        if (xcv->ack == ACK_OK) {
            return true;
        }
        if (xcv->ack == ACK_NACK) {
            continue;
        }
        if (xcv->ack == ACK_TIMEOUT) {
            emit_data(xcv, PKT_STATUS_TIMEOUT, NULL, 0);
            return false;
        }
    }
    return false;
}

static bool send_payload(struct Transceiver *xcv, const uint8_t *payload, size_t len) {
    struct PacketList list;
    if (!wrap_packet(xcv, payload, len, &list)) {
        return false;
    }
    bool ok = true;
    for (size_t i = 0; i < list.count; ++i) {
        if (!send_packet_and_wait(xcv, list.items[i], list.lens[i])) {
            ok = false;
            break;
        }
    }
    packet_list_free(&list);
    return ok;
}

static void handle_dat_packet(struct Transceiver *xcv, uint8_t *data, size_t data_len) {
    if (data[DATA_RSP_IDX] & DATA_SEQFLG) {
        xcv->seq_num = data[DATA_SEQNUM_IDX];
        xcv->seq_idx = 0;
        xcv->seq_len = 0;
        if (!ensure_capacity(&xcv->seq_buf, &xcv->seq_cap, data_len)) {
            return;
        }
        xcv->seq_buf[0] = data[DATA_RSP_IDX] & DATA_RSP_MSK;
        xcv->seq_len = 1;
        if (data_len <= DATA_SEQDAT_IDX) {
            return;
        }
        size_t payload_len = data_len - DATA_SEQDAT_IDX;
        if (ensure_capacity(&xcv->seq_buf, &xcv->seq_cap, xcv->seq_len + payload_len)) {
            memcpy(xcv->seq_buf + xcv->seq_len, data + DATA_SEQDAT_IDX, payload_len);
            xcv->seq_len += payload_len;
        }
    } else if (data_len > DATA_RSP_IDX) {
        size_t effective = data_len - DATA_RSP_IDX;
        if (xcv->expected_response_len > effective && effective > 1 && data[DATA_RSP_IDX + 1] == 0x00) {
            size_t remaining = xcv->expected_response_len - effective;
            size_t continuation_count = (remaining + PKT_SEQ_MAX - 1) / PKT_SEQ_MAX;
            if (continuation_count == 0 || continuation_count > UINT8_MAX ||
                !ensure_capacity(&xcv->seq_buf, &xcv->seq_cap, xcv->expected_response_len)) {
                xcv->expected_response_len = 0;
                return;
            }
            memcpy(xcv->seq_buf, data + DATA_RSP_IDX, effective);
            xcv->seq_len = effective;
            xcv->seq_idx = 0;
            xcv->seq_num = (uint8_t)continuation_count;
            return;
        }
        if (!xcv->has_ses_key && data[DATA_RSP_IDX] == SESSION_CMD && data_len == SESSION_RSP_LEN) {
            if (data_len >= DATA_RSP_IDX + SESSION_PK_OFS + 64) {
                derive_session_key(xcv, data + DATA_RSP_IDX + SESSION_PK_OFS);
            }
            effective = SESSION_PK_OFS;
        }
        emit_data(xcv, PKT_STATUS_DATA, data + DATA_RSP_IDX, effective);
        xcv->expected_response_len = 0;
    }
}

static void handle_seq_packet(struct Transceiver *xcv, uint8_t *data, size_t data_len) {
    if (data_len <= SEQ_SEQDAT_IDX) {
        return;
    }
    if (data[SEQ_PKT_IDX] != xcv->seq_idx) {
        return;
    }
    size_t payload_len = data_len - SEQ_SEQDAT_IDX;
    if (ensure_capacity(&xcv->seq_buf, &xcv->seq_cap, xcv->seq_len + payload_len)) {
        memcpy(xcv->seq_buf + xcv->seq_len, data + SEQ_SEQDAT_IDX, payload_len);
        xcv->seq_len += payload_len;
    }
    xcv->seq_idx++;
    if (xcv->seq_idx == xcv->seq_num) {
        emit_data(xcv, PKT_STATUS_DATA, xcv->seq_buf, xcv->seq_len);
        xcv->seq_len = 0;
        xcv->seq_num = 0;
        xcv->expected_response_len = 0;
    }
}

static void handle_raw_response(struct Transceiver *xcv) {
    if (!xcv->port) {
        return;
    }
    uint8_t buf[512];
    ssize_t rd;
    while ((rd = serial_port_read(xcv->port, buf, sizeof(buf))) > 0) {
        append_rx(xcv, buf, (size_t)rd);
    }
    while (xcv->rx_len >= PKT_ACK_SIZE) {
        if (memcmp(xcv->rx_buf, ACK_PKT, PKT_ACK_SIZE) == 0) {
            xcv->ack = ACK_OK;
            if (xcv->verbose) {
                emit_data(xcv, PKT_STATUS_PKT_IN_ACK, xcv->rx_buf, PKT_ACK_SIZE);
            }
            trim_buffer(xcv, PKT_ACK_SIZE);
            continue;
        }
        if (memcmp(xcv->rx_buf, NACK_PKT, PKT_ACK_SIZE) == 0) {
            xcv->ack = ACK_NACK;
            if (xcv->verbose) {
                emit_data(xcv, PKT_STATUS_PKT_IN_NACK, xcv->rx_buf, PKT_ACK_SIZE);
            }
            trim_buffer(xcv, PKT_ACK_SIZE);
            continue;
        }
        if (xcv->rx_len < PKT_HDR_SIZE) {
            return;
        }
        if (!(xcv->rx_buf[0] == 0x00 && xcv->rx_buf[1] == 0x00 && xcv->rx_buf[2] == 0xFF)) {
            trim_buffer(xcv, 1);
            continue;
        }
        uint8_t len_field = xcv->rx_buf[PKT_LEN_IDX];
        if (!checksum_valid(xcv->rx_buf + PKT_LEN_IDX, 2)) {
            trim_buffer(xcv, PKT_HDR_SIZE);
            continue;
        }
        size_t pkt_len = PKT_FIX_LEN + len_field;
        bool encrypted = xcv->has_ses_key && xcv->rx_buf[PKT_TFI_IDX] != DEV_TFI_ERR;
        if (encrypted) {
            pkt_len = PKT_SC_FIX_LEN + len_field;
        }
        if (pkt_len > xcv->rx_len) {
            return;
        }
        if (xcv->rx_buf[pkt_len - 1] != 0x00) {
            trim_buffer(xcv, PKT_HDR_SIZE);
            continue;
        }
        uint8_t tfi = xcv->rx_buf[PKT_TFI_IDX];
        if (!(tfi == DEV_TFI_DAT || tfi == DEV_TFI_SEQDAT || tfi == DEV_TFI_ERR)) {
            trim_buffer(xcv, PKT_HDR_SIZE);
            continue;
        }
        size_t dcs_idx = PKT_DCS_OFS + len_field;
        if (!checksum_valid(xcv->rx_buf + PKT_TFI_IDX, len_field + 1)) {
            trim_buffer(xcv, PKT_HDR_SIZE);
            continue;
        }
        if (xcv->verbose) {
            emit_data(xcv, PKT_STATUS_PKT_IN, xcv->rx_buf, pkt_len);
        }
        uint8_t *data = xcv->rx_buf + PKT_TFI_IDX;
        size_t data_len = dcs_idx - PKT_TFI_IDX;
        if (encrypted && tfi != DEV_TFI_ERR) {
            size_t iv_idx = dcs_idx + 1;
            if (!checksum_valid(xcv->rx_buf + iv_idx, PKT_IV_SIZE + 1)) {
                trim_buffer(xcv, pkt_len);
                continue;
            }
            uint8_t *iv = xcv->rx_buf + iv_idx;
            uint8_t *payload = NULL;
            size_t payload_len = 0;
            if (tfi == DEV_TFI_DAT) {
                payload = data + DATA_RSP_IDX;
                payload_len = data_len - DATA_RSP_IDX;
            } else if (tfi == DEV_TFI_SEQDAT) {
                payload = data + DATA_RSP_IDX + 1;
                payload_len = data_len - DATA_RSP_IDX - 1;
            }
            if (payload && payload_len > 0) {
                aes_ctr(payload, payload_len, xcv->ses_key, iv);
            }
        }
        if (tfi == DEV_TFI_DAT) {
            handle_dat_packet(xcv, data, data_len);
        } else if (tfi == DEV_TFI_SEQDAT) {
            handle_seq_packet(xcv, data, data_len);
        } else {
            emit_data(xcv, PKT_STATUS_ERROR, data + DATA_RSP_IDX, data_len > 1 ? data_len - 1 : 0);
        }
        trim_buffer(xcv, pkt_len);
    }
}

static void free_tx_queue(struct Transceiver *xcv) {
    struct TxItem *item = xcv->tx_head;
    while (item) {
        struct TxItem *next = item->next;
        free(item->data);
        free(item);
        item = next;
    }
    xcv->tx_head = xcv->tx_tail = NULL;
}

static void *transceiver_thread(void *arg) {
    Transceiver *xcv = arg;
    emit_status(xcv, true);
    while (xcv->running) {
        struct TxItem *job = NULL;
        pthread_mutex_lock(&xcv->tx_lock);
        while (xcv->running && !xcv->tx_head) {
            pthread_mutex_unlock(&xcv->tx_lock);
            handle_raw_response(xcv);
            short_backoff();
            pthread_mutex_lock(&xcv->tx_lock);
        }
        if (!xcv->running) {
            pthread_mutex_unlock(&xcv->tx_lock);
            break;
        }
        job = xcv->tx_head;
        if (!job) {
            pthread_mutex_unlock(&xcv->tx_lock);
            continue;
        }
        xcv->tx_head = job->next;
        if (!xcv->tx_head) {
            xcv->tx_tail = NULL;
        }
        pthread_mutex_unlock(&xcv->tx_lock);
        if (job && xcv->port) {
            xcv->expected_response_len = job->expected_response_len;
            send_payload(xcv, job->data, job->len);
        }
        if (job) {
            free(job->data);
            free(job);
        }
    }
    emit_status(xcv, false);
    return NULL;
}

Transceiver *transceiver_create(const char *port, int baudrate, double timeout, const TransceiverCallbacks *cb) {
    Transceiver *xcv = calloc(1, sizeof(*xcv));
    if (!xcv) {
        return NULL;
    }
    xcv->port_name = safe_strdup(port);
    xcv->baudrate = baudrate;
    xcv->timeout = timeout;
    if (cb) {
        xcv->cb = *cb;
    }
    pthread_mutex_init(&xcv->tx_lock, NULL);
    pthread_cond_init(&xcv->tx_cond, NULL);
    xcv->ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    if (xcv->ec_key) {
        EC_KEY_generate_key(xcv->ec_key);
        const EC_POINT *pub = EC_KEY_get0_public_key(xcv->ec_key);
        uint8_t buf[65];
        size_t len = EC_POINT_point2oct(EC_KEY_get0_group(xcv->ec_key), pub, POINT_CONVERSION_UNCOMPRESSED, buf, sizeof(buf), NULL);
        if (len == 65) {
            memcpy(xcv->pub_key, buf + 1, 64);
            xcv->pub_len = 64;
        }
    }
    return xcv;
}

void transceiver_destroy(Transceiver *xcv) {
    if (!xcv) {
        return;
    }
    transceiver_stop(xcv);
    if (xcv->port) {
        serial_port_close(xcv->port);
    }
    free_tx_queue(xcv);
    free(xcv->rx_buf);
    free(xcv->seq_buf);
    free(xcv->port_name);
    if (xcv->ec_key) {
        EC_KEY_free(xcv->ec_key);
    }
    pthread_mutex_destroy(&xcv->tx_lock);
    pthread_cond_destroy(&xcv->tx_cond);
    free(xcv);
}

bool transceiver_start(Transceiver *xcv) {
    if (!xcv || xcv->running) {
        return false;
    }
    xcv->port = serial_port_open(xcv->port_name, xcv->baudrate, xcv->timeout);
    if (!xcv->port) {
        return false;
    }
    xcv->running = true;
    if (pthread_create(&xcv->thread, NULL, transceiver_thread, xcv) != 0) {
        xcv->running = false;
        serial_port_close(xcv->port);
        xcv->port = NULL;
        return false;
    }
    return true;
}

void transceiver_stop(Transceiver *xcv) {
    if (!xcv || !xcv->running) {
        return;
    }
    xcv->running = false;
    pthread_mutex_lock(&xcv->tx_lock);
    pthread_cond_broadcast(&xcv->tx_cond);
    pthread_mutex_unlock(&xcv->tx_lock);
    pthread_join(xcv->thread, NULL);
}

void transceiver_set_verbose(Transceiver *xcv, bool enabled) {
    if (xcv) {
        xcv->verbose = enabled;
    }
}

bool transceiver_send(Transceiver *xcv, const uint8_t *payload, size_t len) {
    return transceiver_send_expected(xcv, payload, len, 0);
}

bool transceiver_send_expected(Transceiver *xcv,
                               const uint8_t *payload,
                               size_t len,
                               size_t expected_response_len) {
    if (!xcv || !payload || !len) {
        return false;
    }
    struct TxItem *item = calloc(1, sizeof(*item));
    if (!item) {
        return false;
    }
    item->data = malloc(len);
    if (!item->data) {
        free(item);
        return false;
    }
    memcpy(item->data, payload, len);
    item->len = len;
    item->expected_response_len = expected_response_len;
    pthread_mutex_lock(&xcv->tx_lock);
    if (xcv->tx_tail) {
        xcv->tx_tail->next = item;
        xcv->tx_tail = item;
    } else {
        xcv->tx_head = xcv->tx_tail = item;
    }
    pthread_mutex_unlock(&xcv->tx_lock);
    return true;
}
