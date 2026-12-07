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

#include "sase_api.h"

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "util.h"

#define CMD_GET_INFO 0x00
#define CMD_TRNG 0x01
#define CMD_SECURE 0x02
#define CMD_CHECK_MODE 0x03
#define CMD_SWITCH_MODE 0x04
#define CMD_PIN_STATUS 0x10
#define CMD_SET_PIN 0x11
#define CMD_CHANGE_PIN 0x12
#define CMD_IS_ACTIVATED 0x13
#define CMD_ACTIVATE 0x14
#define CMD_DEACTIVATE 0x15
#define CMD_RESET_APP 0x16
#define CMD_API_LIST 0x30
#define CMD_API_GET 0x31
#define CMD_API_ADD 0x32
#define CMD_API_DEL 0x33
#define CMD_PM_LIST 0x30
#define CMD_PM_GET 0x31
#define CMD_PM_ADD 0x32
#define CMD_PM_DEL 0x33
#define CMD_OTP_LIST 0x30
#define CMD_OTP_GET 0x31
#define CMD_OTP_ADD 0x32
#define CMD_OTP_DEL 0x33
#define CMD_BYO_KEY_STATUS 0x30
#define CMD_BYO_GEN 0x31
#define CMD_BYO_DEL 0x32
#define CMD_BYO_SET_IV 0x33
#define CMD_BYO_ENC 0x34
#define CMD_BYO_DEC 0x35
#define CMD_BYO_GET_KEY 0x36
#define CMD_BYO_EDGE_ENC 0x37
#define CMD_BYO_EDGE_DEC 0x38
#define CMD_BYO_PAIR_INIT 0x39
#define CMD_BYO_PAIR 0x3A
#define CMD_BYO_SECRET_STATUS 0x3B
#define CMD_BYO_READ_SECRET 0x3C
#define CMD_BYO_SAVE_SECRET 0x3D
#define CMD_BYO_DEL_SECRET 0x3E
#define CMD_BYO_SIGNKEY_STATUS 0x40
#define CMD_BYO_SIGN 0x41
#define CMD_BYO_GEN_SIGNKEY 0x42
#define CMD_BYO_DEL_SIGNKEY 0x43
#define CMD_BYO_VERIFY 0x44
#define CMD_BYO_GET_VERIFY_KEY 0x45
#define CMD_BYO_MLDSA_KEY_STATUS 0x60
#define CMD_BYO_MLDSA_SIGN 0x61
#define CMD_BYO_MLDSA_GEN_KEY 0x62
#define CMD_BYO_MLDSA_DEL_KEY 0x63
#define CMD_BYO_MLDSA_GET_PUBLIC_KEY 0x65
#define CMD_BYO_MLKEM_KEY_STATUS 0x70
#define CMD_BYO_MLKEM_ENCAPSULATE 0x71
#define CMD_BYO_MLKEM_DEL_KEY 0x72
#define CMD_BYO_MLKEM_PAIR_INIT 0x79
#define CMD_BYO_MLKEM_PAIR_FINAL 0x7A

#define BYO_PQC_TIMEOUT_MS 120000

struct SaseApi {
    Transceiver *xcv;
    bool connected;
    bool firmware_known;
    unsigned firmware_major, firmware_minor, firmware_patch;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    pthread_cond_t status_cond;
    bool status_ready;
    uint8_t *pending;
    size_t pending_len;
    size_t pending_cap;
    bool pending_ready;
    int pending_expect;
    SaseApiCallbacks cb;
};

static bool ensure_capacity(uint8_t **buf, size_t *cap, size_t needed) {
    if (*cap >= needed) {
        return true;
    }
    size_t new_cap = *cap ? *cap : 256;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = needed;
            break;
        }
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

static void api_on_status(bool ok, void *ctx) {
    SaseApi *api = ctx;
    pthread_mutex_lock(&api->lock);
    api->connected = ok;
    if (!ok) api->firmware_known = false;
    api->status_ready = true;
    pthread_cond_broadcast(&api->status_cond);
    pthread_mutex_unlock(&api->lock);
    if (api->cb.on_connected) {
        api->cb.on_connected(ok, api->cb.ctx);
    }
}

static void api_on_pkt(PktStatus st, const uint8_t *data, size_t len, void *ctx) {
    SaseApi *api = ctx;
    if (st == PKT_STATUS_DATA && len > 0) {
        pthread_mutex_lock(&api->lock);
        if (!api->pending_ready) {
            int cmd = data[0];
            if (api->pending_expect < 0 || cmd == api->pending_expect) {
                if (ensure_capacity(&api->pending, &api->pending_cap, len)) {
                    memcpy(api->pending, data, len);
                    api->pending_len = len;
                    api->pending_ready = true;
                    pthread_cond_signal(&api->cond);
                }
            }
        }
        pthread_mutex_unlock(&api->lock);
    }
    if (api->cb.on_pkt) {
        api->cb.on_pkt(st, data, len, api->cb.ctx);
    }
}

SaseApi *sase_api_create(const SaseApiCallbacks *cb) {
    SaseApi *api = calloc(1, sizeof(*api));
    if (!api) {
        return NULL;
    }
    if (cb) {
        api->cb = *cb;
    }
    if (pthread_mutex_init(&api->lock, NULL) != 0) {
        free(api);
        return NULL;
    }
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) {
        pthread_mutex_destroy(&api->lock);
        free(api);
        return NULL;
    }
    /* Relative operation timeouts must survive wall-clock corrections. */
#ifdef _WIN32
    int rc = 0;
#else
    int rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
#endif
    if (rc == 0) {
        rc = pthread_cond_init(&api->cond, &attr);
        if (rc == 0) {
            rc = pthread_cond_init(&api->status_cond, &attr);
            if (rc != 0) pthread_cond_destroy(&api->cond);
        }
    }
    pthread_condattr_destroy(&attr);
    if (rc != 0) {
        pthread_mutex_destroy(&api->lock);
        free(api);
        return NULL;
    }
    api->pending_expect = -1;
    return api;
}

void sase_api_destroy(SaseApi *api) {
    if (!api) {
        return;
    }
    sase_api_disconnect(api);
    free(api->pending);
    pthread_mutex_destroy(&api->lock);
    pthread_cond_destroy(&api->cond);
    pthread_cond_destroy(&api->status_cond);
    free(api);
}

/* Windows winpthreads supports relative waits, but not a monotonic
 * condition-variable attribute. Recompute the remaining duration after wakes. */
static int wait_until(pthread_cond_t *cond, pthread_mutex_t *lock,
                      const struct timespec *deadline) {
#ifdef _WIN32
    struct timespec now, remaining;
    clock_gettime(CLOCK_MONOTONIC, &now);
    remaining.tv_sec = deadline->tv_sec - now.tv_sec;
    remaining.tv_nsec = deadline->tv_nsec - now.tv_nsec;
    if (remaining.tv_nsec < 0) {
        --remaining.tv_sec;
        remaining.tv_nsec += 1000000000L;
    }
    if (remaining.tv_sec < 0) return ETIMEDOUT;
    return pthread_cond_timedwait_relative_np(cond, lock, &remaining);
#else
    return pthread_cond_timedwait(cond, lock, deadline);
#endif
}

static bool wait_for_status(SaseApi *api, int timeout_ms) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    while (!api->status_ready) {
        int rc = wait_until(&api->status_cond, &api->lock, &ts);
        if (rc != 0) {
            return false;
        }
    }
    return api->connected;
}

bool sase_api_connect(SaseApi *api, const char *port, int baudrate, double timeout) {
    if (!api || !port) {
        return false;
    }
    sase_api_disconnect(api);
    TransceiverCallbacks cb = {
        .on_data = api_on_pkt,
        .on_status = api_on_status,
        .ctx = api,
    };
    api->xcv = transceiver_create(port, baudrate, timeout, &cb);
    if (!api->xcv) {
        return false;
    }
    api->status_ready = false;
    if (!transceiver_start(api->xcv)) {
        transceiver_destroy(api->xcv);
        api->xcv = NULL;
        return false;
    }
    pthread_mutex_lock(&api->lock);
    bool ok = wait_for_status(api, 1000);
    pthread_mutex_unlock(&api->lock);
    if (!ok) {
        sase_api_disconnect(api);
    }
    return ok;
}

void sase_api_disconnect(SaseApi *api) {
    if (!api) {
        return;
    }
    if (api->xcv) {
        transceiver_stop(api->xcv);
        transceiver_destroy(api->xcv);
        api->xcv = NULL;
    }
    pthread_mutex_lock(&api->lock);
    api->connected = false;
    api->firmware_known = false;
    api->pending_ready = false;
    api->pending_len = 0;
    pthread_mutex_unlock(&api->lock);
}

bool sase_api_connected(const SaseApi *api) {
    return api && api->connected;
}

void sase_api_set_verbose(SaseApi *api, bool enabled) {
    if (api && api->xcv) {
        transceiver_set_verbose(api->xcv, enabled);
    }
}

void sase_api_flush_buffers(SaseApi *api) {
    (void)api;
}

static bool is_pqc_command(uint8_t cmd) {
    switch (cmd & 0x7f) {
    case CMD_BYO_MLDSA_KEY_STATUS: case CMD_BYO_MLDSA_SIGN:
    case CMD_BYO_MLDSA_GEN_KEY: case CMD_BYO_MLDSA_DEL_KEY:
    case CMD_BYO_MLDSA_GET_PUBLIC_KEY: case CMD_BYO_MLKEM_KEY_STATUS:
    case CMD_BYO_MLKEM_ENCAPSULATE: case CMD_BYO_MLKEM_DEL_KEY:
    case CMD_BYO_MLKEM_PAIR_INIT: case CMD_BYO_MLKEM_PAIR_FINAL:
        return true;
    default:
        return false;
    }
}

static bool require_pqc_firmware(SaseApi *api) {
    if (!api->firmware_known) {
        SaseDeviceInfo info;
        (void)sase_api_get_device_info(api, &info);
    }
    /* The first component identifies the product family. */
    if (api->firmware_known && api->firmware_minor >= 17) return true;
    if (api->firmware_known) {
        fprintf(stderr, "Warning: firmware %u.%u.%u is not compatible with PQC; ",
                api->firmware_major, api->firmware_minor, api->firmware_patch);
    } else {
        fprintf(stderr, "Warning: firmware unknown is not compatible with PQC; ");
    }
    fprintf(stderr, "requires x.17.0 or later. No PQC command sent.\n");
    return false;
}

static bool rpc_call_expected(SaseApi *api,
                              const uint8_t *req,
                              size_t len,
                              int expect_cmd,
                              int timeout_ms,
                              size_t expected_response_len,
                              uint8_t **rsp,
                              size_t *rsp_len) {
    if (!api || !api->xcv || !req || !len) {
        return false;
    }
    if (is_pqc_command(req[0]) && !require_pqc_firmware(api)) return false;
    pthread_mutex_lock(&api->lock);
    api->pending_expect = (expect_cmd >= 0) ? expect_cmd : req[0];
    api->pending_ready = false;
    pthread_mutex_unlock(&api->lock);
    if (api->cb.on_log) {
        api->cb.on_log(req, len, true, api->cb.ctx);
    }
    if (!transceiver_send_expected(api->xcv, req, len, expected_response_len)) {
        return false;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&api->lock);
    while (!api->pending_ready) {
        int rc = wait_until(&api->cond, &api->lock, &ts);
        if (rc != 0) {
            pthread_mutex_unlock(&api->lock);
            return false;
        }
    }
    size_t sz = api->pending_len;
    uint8_t *out = malloc(sz);
    if (!out) {
        pthread_mutex_unlock(&api->lock);
        return false;
    }
    memcpy(out, api->pending, sz);
    api->pending_ready = false;
    pthread_mutex_unlock(&api->lock);
    *rsp = out;
    *rsp_len = sz;
    return true;
}

static bool rpc_call(SaseApi *api,
                     const uint8_t *req,
                     size_t len,
                     int expect_cmd,
                     int timeout_ms,
                     uint8_t **rsp,
                     size_t *rsp_len) {
    return rpc_call_expected(api, req, len, expect_cmd, timeout_ms, 0, rsp, rsp_len);
}

bool sase_api_rpc_raw(SaseApi *api, const uint8_t *req, size_t len, int expect_cmd, int timeout_ms, uint8_t **rsp, size_t *rsp_len) {
    return rpc_call(api, req, len, expect_cmd, timeout_ms, rsp, rsp_len);
}

static bool parse_device_info(const uint8_t *buf, size_t len, SaseDeviceInfo *info) {
    if (!info || len < 2 || buf[1] != 0x00) {
        return false;
    }
    size_t offset = 2;
    size_t model_len = 0;
    for (size_t i = offset; i < len; ++i) {
        if (buf[i] == '\0') {
            model_len = i - offset + 1;
            break;
        }
    }
    const size_t fixed_tail_len = 32 + 32 + 3;
    if (model_len == 0 || len - offset - model_len < fixed_tail_len) {
        return false;
    }
    memset(info, 0, sizeof(*info));
    size_t model_copy_len = model_len - 1;
    if (model_copy_len >= sizeof(info->model)) {
        model_copy_len = sizeof(info->model) - 1;
    }
    memcpy(info->model, buf + offset, model_copy_len);
    offset += model_len;
    memcpy(info->name, buf + offset, 32);
    offset += 32;
    char uid_hex[65];
    for (size_t i = 0; i < 32; ++i) {
        sprintf(uid_hex + i * 2, "%02x", buf[offset + i]);
    }
    strcpy(info->uid, uid_hex);
    offset += 32;
    snprintf(info->fw, sizeof(info->fw), "%u.%u.%u", buf[offset], buf[offset + 1], buf[offset + 2]);
    offset += 3;
    size_t remain = len - offset;
    memcpy(info->sesip, buf + offset, remain < sizeof(info->sesip) ? remain : sizeof(info->sesip) - 1);
    return true;
}

bool sase_api_get_device_info(SaseApi *api, SaseDeviceInfo *info) {
    if (!api || !info) return false;
    api->firmware_known = false;
    uint8_t cmd = CMD_GET_INFO;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_GET_INFO, 2000, &rsp, &rsp_len);
    if (!ok) {
        return false;
    }
    ok = parse_device_info(rsp, rsp_len, info);
    if (ok) {
        api->firmware_known = sscanf(info->fw, "%u.%u.%u", &api->firmware_major,
                                     &api->firmware_minor, &api->firmware_patch) == 3;
    }
    free(rsp);
    return ok;
}

bool sase_api_trng(SaseApi *api, uint8_t *out, size_t len) {
    uint8_t cmd = CMD_TRNG;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_TRNG, 2000, &rsp, &rsp_len);
    if (!ok) {
        return false;
    }
    bool success = rsp_len >= 2 && rsp[1] == 0x00 && (rsp_len - 2) >= len;
    if (success) {
        memcpy(out, rsp + 2, len);
    }
    free(rsp);
    return success;
}

bool sase_api_secure_channel(SaseApi *api) {
    uint8_t cmd = CMD_SECURE;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_SECURE, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_check_mode(SaseApi *api, uint8_t *mode_code) {
    uint8_t cmd = CMD_CHECK_MODE;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_CHECK_MODE, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 3 && rsp[1] == 0x00;
    if (success && mode_code) {
        *mode_code = rsp[2];
    }
    free(rsp);
    return success;
}

bool sase_api_is_activated(SaseApi *api) {
    uint8_t cmd = CMD_IS_ACTIVATED;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_IS_ACTIVATED, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 3 && rsp[1] == 0x00 && rsp[2] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_change_mode(SaseApi *api, uint8_t code) {
    uint8_t buf[2] = {CMD_SWITCH_MODE, code};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_SWITCH_MODE, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_deactivate(SaseApi *api) {
    uint8_t cmd = CMD_DEACTIVATE;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_DEACTIVATE, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_app_pin_status(SaseApi *api, bool *isset, uint8_t *retries) {
    uint8_t cmd = CMD_PIN_STATUS;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_PIN_STATUS, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 &&
        ((rsp[1] == 0x00 && rsp_len >= 3) || rsp[1] == 0x01);
    if (success) {
        if (rsp[1] == 0x00 && rsp_len >= 3) {
            if (isset) {
                *isset = true;
            }
            if (retries) {
                *retries = rsp[2];
            }
        } else {
            if (isset) {
                *isset = false;
            }
            if (retries) {
                *retries = 0;
            }
        }
    }
    free(rsp);
    return success;
}

bool sase_api_app_set_pin(SaseApi *api, const uint8_t *pin, size_t len) {
    uint8_t *buf = malloc(1 + len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_SET_PIN;
    memcpy(buf + 1, pin, len);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, 1 + len, CMD_SET_PIN, 12000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_app_change_pin(SaseApi *api, const uint8_t *old_pin, size_t old_len, const uint8_t *new_pin, size_t new_len) {
    size_t req_len = 3 + old_len + new_len;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_CHANGE_PIN;
    buf[1] = (uint8_t)old_len;
    memcpy(buf + 2, old_pin, old_len);
    buf[2 + old_len] = (uint8_t)new_len;
    memcpy(buf + 3 + old_len, new_pin, new_len);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_CHANGE_PIN, 12000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_app_reset(SaseApi *api) {
    uint8_t cmd = CMD_RESET_APP;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_RESET_APP, 12000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_app_activate(SaseApi *api, const uint8_t *pin, size_t len, int *retries_left) {
    uint8_t *buf = malloc(1 + len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_ACTIVATE;
    memcpy(buf + 1, pin, len);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, 1 + len, CMD_ACTIVATE, 3500, &rsp, &rsp_len);
    free(buf);
    bool success = false;
    if (ok) {
        if (rsp_len == 2 && rsp[1] == 0x00) {
            success = true;
            if (retries_left) {
                *retries_left = 0;
            }
        } else if (rsp_len >= 2 && rsp[1] == 0x01) {
            bool isset = false;
            uint8_t retries = 0;
            sase_api_app_pin_status(api, &isset, &retries);
            if (!isset && retries_left) {
                *retries_left = -1;
            } else if (retries_left) {
                *retries_left = retries;
            }
        }
    }
    free(rsp);
    return success;
}

static char *dup_ascii(const uint8_t *buf, size_t len) {
    char *out = malloc(len + 1);
    if (!out) {
        return NULL;
    }
    memcpy(out, buf, len);
    out[len] = '\0';
    return out;
}

bool sase_api_akm_list(SaseApi *api, SaseStringList *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    uint8_t cmd = CMD_API_LIST;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    if (!rpc_call(api, &cmd, 1, CMD_API_LIST, 2000, &rsp, &rsp_len)) {
        return false;
    }
    if (rsp_len < 3 || rsp[1] != 0x00) {
        free(rsp);
        return false;
    }
    uint8_t count = rsp[2];
    const uint8_t *ptr = rsp + 3;
    size_t remain = rsp_len - 3;
    out->items = calloc(count, sizeof(char *));
    out->count = 0;
    for (uint8_t i = 0; i < count && remain > 0; ++i) {
        size_t len = strnlen((const char *)ptr, remain);
        out->items[i] = dup_ascii(ptr, len);
        out->count++;
        ptr += len + 1;
        if (remain <= len + 1) {
            break;
        }
        remain -= len + 1;
    }
    free(rsp);
    return true;
}

void sase_string_list_free(SaseStringList *lst) {
    if (!lst) {
        return;
    }
    for (size_t i = 0; i < lst->count; ++i) {
        free(lst->items[i]);
    }
    free(lst->items);
    lst->items = NULL;
    lst->count = 0;
}

bool sase_api_akm_add(SaseApi *api, const char *title, const char *api_key) {
    size_t tlen = strlen(title) + 1;
    size_t klen = strlen(api_key) + 1;
    size_t req_len = 1 + tlen + klen;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_API_ADD;
    memcpy(buf + 1, title, tlen);
    memcpy(buf + 1 + tlen, api_key, klen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_API_ADD, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_akm_get(SaseApi *api, const char *title, char **out_val) {
    size_t tlen = strlen(title) + 1;
    uint8_t *buf = malloc(1 + tlen);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_API_GET;
    memcpy(buf + 1, title, tlen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, 1 + tlen, CMD_API_GET, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    if (success && out_val) {
        *out_val = dup_ascii(rsp + 2, rsp_len - 2);
    }
    free(rsp);
    return success;
}

bool sase_api_akm_delete(SaseApi *api, const char *title) {
    size_t tlen = strlen(title) + 1;
    uint8_t *buf = malloc(1 + tlen);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_API_DEL;
    memcpy(buf + 1, title, tlen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, 1 + tlen, CMD_API_DEL, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

static uint32_t utc_ts(void) {
    return (uint32_t)time(NULL);
}

bool sase_api_pm_list(SaseApi *api, SasePmList *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    uint8_t cmd = CMD_PM_LIST;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    if (!rpc_call(api, &cmd, 1, CMD_PM_LIST, 3000, &rsp, &rsp_len)) {
        return false;
    }
    if (rsp_len < 3 || rsp[1] != 0x00) {
        free(rsp);
        return false;
    }
    uint8_t count = rsp[2];
    const uint8_t *ptr = rsp + 3;
    size_t remain = rsp_len - 3;
    out->items = calloc(count, sizeof(SasePmMeta));
    size_t idx = 0;
    while (idx < count && remain > 0) {
        if (remain < 4) {
            break;
        }
        uint32_t ts = (uint32_t)ptr[0] | ((uint32_t)ptr[1] << 8) | ((uint32_t)ptr[2] << 16) | ((uint32_t)ptr[3] << 24);
        ptr += 4;
        remain -= 4;
        size_t title_len = strnlen((const char *)ptr, remain);
        if (title_len >= remain) {
            break;
        }
        memcpy(out->items[idx].title, ptr, title_len);
        ptr += title_len + 1;
        remain -= title_len + 1;
        size_t name_len = strnlen((const char *)ptr, remain);
        if (name_len >= remain) {
            break;
        }
        memcpy(out->items[idx].name, ptr, name_len);
        ptr += name_len + 1;
        remain -= name_len + 1;
        out->items[idx].ts = ts;
        idx++;
    }
    out->count = idx;
    free(rsp);
    return true;
}

void sase_pm_list_free(SasePmList *lst) {
    if (!lst) {
        return;
    }
    free(lst->items);
    lst->items = NULL;
    lst->count = 0;
}

bool sase_api_pm_add(SaseApi *api, const char *title, const char *name, const char *password, uint32_t timestamp) {
    if (timestamp == 0) {
        timestamp = utc_ts();
    }
    size_t tlen = strlen(title) + 1;
    size_t nlen = strlen(name) + 1;
    size_t plen = strlen(password) + 1;
    size_t req_len = 1 + 4 + tlen + nlen + plen;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_PM_ADD;
    buf[1] = (uint8_t)(timestamp & 0xFF);
    buf[2] = (uint8_t)((timestamp >> 8) & 0xFF);
    buf[3] = (uint8_t)((timestamp >> 16) & 0xFF);
    buf[4] = (uint8_t)((timestamp >> 24) & 0xFF);
    size_t offset = 5;
    memcpy(buf + offset, title, tlen);
    offset += tlen;
    memcpy(buf + offset, name, nlen);
    offset += nlen;
    memcpy(buf + offset, password, plen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_PM_ADD, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_pm_get(SaseApi *api, const char *title, const char *name, char **out) {
    size_t tlen = strlen(title) + 1;
    size_t nlen = strlen(name) + 1;
    size_t req_len = 1 + 4 + tlen + nlen;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    uint32_t ts = utc_ts();
    buf[0] = CMD_PM_GET;
    buf[1] = (uint8_t)(ts & 0xFF);
    buf[2] = (uint8_t)((ts >> 8) & 0xFF);
    buf[3] = (uint8_t)((ts >> 16) & 0xFF);
    buf[4] = (uint8_t)((ts >> 24) & 0xFF);
    memcpy(buf + 5, title, tlen);
    memcpy(buf + 5 + tlen, name, nlen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_PM_GET, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    if (success && out) {
        *out = dup_ascii(rsp + 2, rsp_len - 2);
    }
    free(rsp);
    return success;
}

bool sase_api_pm_delete(SaseApi *api, const char *title, const char *name) {
    size_t tlen = strlen(title) + 1;
    size_t nlen = strlen(name) + 1;
    size_t req_len = 1 + tlen + nlen;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_PM_DEL;
    memcpy(buf + 1, title, tlen);
    memcpy(buf + 1 + tlen, name, nlen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_PM_DEL, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_otp_list(SaseApi *api, SaseOtpList *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    uint8_t cmd = CMD_OTP_LIST;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    if (!rpc_call(api, &cmd, 1, CMD_OTP_LIST, 3000, &rsp, &rsp_len)) {
        return false;
    }
    if (rsp_len < 3 || rsp[1] != 0x00) {
        free(rsp);
        return false;
    }
    uint8_t count = rsp[2];
    out->items = calloc(count, sizeof(SaseOtpMeta));
    size_t idx = 0;
    const uint8_t *ptr = rsp + 3;
    size_t remain = rsp_len - 3;
    while (idx < count && remain > 0) {
        if (remain < 5) {
            break;
        }
        uint32_t ts = ptr[0] | (ptr[1] << 8) | (ptr[2] << 16) | (ptr[3] << 24);
        uint8_t typ = ptr[4];
        ptr += 5;
        remain -= 5;
        size_t title_len = strnlen((const char *)ptr, remain);
        if (title_len >= remain) {
            break;
        }
        memcpy(out->items[idx].title, ptr, title_len);
        ptr += title_len + 1;
        remain -= title_len + 1;
        size_t name_len = strnlen((const char *)ptr, remain);
        if (name_len >= remain) {
            break;
        }
        memcpy(out->items[idx].name, ptr, name_len);
        ptr += name_len + 1;
        remain -= name_len + 1;
        out->items[idx].ts = ts;
        out->items[idx].typ = typ;
        idx++;
    }
    out->count = idx;
    free(rsp);
    return true;
}

void sase_otp_list_free(SaseOtpList *lst) {
    if (!lst) {
        return;
    }
    free(lst->items);
    lst->items = NULL;
    lst->count = 0;
}

bool sase_api_otp_get(SaseApi *api, const char *title, const char *name, char **code) {
    size_t tlen = strlen(title) + 1;
    size_t nlen = strlen(name) + 1;
    size_t req_len = 1 + 4 + tlen + nlen;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    uint32_t ts = utc_ts();
    buf[0] = CMD_OTP_GET;
    buf[1] = (uint8_t)(ts & 0xFF);
    buf[2] = (uint8_t)((ts >> 8) & 0xFF);
    buf[3] = (uint8_t)((ts >> 16) & 0xFF);
    buf[4] = (uint8_t)((ts >> 24) & 0xFF);
    memcpy(buf + 5, title, tlen);
    memcpy(buf + 5 + tlen, name, nlen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_OTP_GET, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    if (success && code) {
        *code = dup_ascii(rsp + 2, rsp_len - 2);
    }
    free(rsp);
    return success;
}

bool sase_api_otp_add(SaseApi *api, uint8_t digits, uint8_t timestep, const char *title, const char *name, const uint8_t *secret, size_t secret_len) {
    if (secret_len == 0 || secret_len > 32) {
        return false;
    }
    size_t tlen = strlen(title) + 1;
    size_t nlen = strlen(name) + 1;
    size_t req_len = 1 + 4 + 2 + tlen + nlen + secret_len;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    uint32_t ts = utc_ts();
    buf[0] = CMD_OTP_ADD;
    buf[1] = (uint8_t)(ts & 0xFF);
    buf[2] = (uint8_t)((ts >> 8) & 0xFF);
    buf[3] = (uint8_t)((ts >> 16) & 0xFF);
    buf[4] = (uint8_t)((ts >> 24) & 0xFF);
    buf[5] = digits;
    buf[6] = timestep;
    size_t offset = 7;
    memcpy(buf + offset, title, tlen);
    offset += tlen;
    memcpy(buf + offset, name, nlen);
    offset += nlen;
    memcpy(buf + offset, secret, secret_len);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_OTP_ADD, 4000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len == 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_otp_delete(SaseApi *api, const char *title, const char *name) {
    size_t tlen = strlen(title) + 1;
    size_t nlen = strlen(name) + 1;
    size_t req_len = 1 + tlen + nlen;
    uint8_t *buf = malloc(req_len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_OTP_DEL;
    memcpy(buf + 1, title, tlen);
    memcpy(buf + 1 + tlen, name, nlen);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, req_len, CMD_OTP_DEL, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

static bool read_bitmap_cmd(SaseApi *api, uint8_t cmd, uint8_t *out_bitmap) {
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, cmd, 3000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 3 && rsp[1] == 0x00;
    if (success && out_bitmap) {
        *out_bitmap = rsp[2];
    }
    free(rsp);
    return success;
}

bool sase_api_byo_key_status(SaseApi *api, uint8_t *bitmap) {
    return read_bitmap_cmd(api, CMD_BYO_KEY_STATUS, bitmap);
}

bool sase_api_byo_generate_shared(SaseApi *api, uint8_t idx, const uint8_t *host_pub64, uint8_t *dongle_pub64) {
    uint8_t buf[1 + 1 + 64];
    buf[0] = CMD_BYO_GEN;
    buf[1] = idx;
    memcpy(buf + 2, host_pub64, 64);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_GEN, 3000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 66 && rsp[1] == 0x00;
    if (success && dongle_pub64) {
        memcpy(dongle_pub64, rsp + 2, 64);
    }
    free(rsp);
    return success;
}

bool sase_api_byo_delete_shared(SaseApi *api, uint8_t idx) {
    uint8_t buf[2] = {CMD_BYO_DEL, idx};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_DEL, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_byo_set_iv(SaseApi *api, const uint8_t *iv16) {
    uint8_t buf[1 + 16];
    buf[0] = CMD_BYO_SET_IV;
    memcpy(buf + 1, iv16, 16);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_SET_IV, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

static bool byo_simple_io(SaseApi *api, uint8_t cmd, uint8_t idx, const uint8_t *in, size_t len, uint8_t **out, size_t *out_len) {
    uint8_t *buf = malloc(2 + len);
    if (!buf) {
        return false;
    }
    buf[0] = cmd;
    buf[1] = idx;
    memcpy(buf + 2, in, len);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, 2 + len, cmd, 2000, &rsp, &rsp_len);
    free(buf);
    if (!ok || rsp_len < 2 || rsp[1] != 0x00) {
        free(rsp);
        return false;
    }
    size_t payload = rsp_len - 2;
    if (out && out_len) {
        *out = malloc(payload);
        if (!*out) {
            free(rsp);
            return false;
        }
        memcpy(*out, rsp + 2, payload);
        *out_len = payload;
    }
    free(rsp);
    return true;
}

bool sase_api_byo_encrypt(SaseApi *api, uint8_t idx, const uint8_t *plaintext, size_t len, uint8_t **cipher, size_t *cipher_len) {
    return byo_simple_io(api, CMD_BYO_ENC, idx, plaintext, len, cipher, cipher_len);
}

bool sase_api_byo_decrypt(SaseApi *api, uint8_t idx, const uint8_t *cipher, size_t len, uint8_t **plaintext, size_t *pt_len) {
    return byo_simple_io(api, CMD_BYO_DEC, idx, cipher, len, plaintext, pt_len);
}

bool sase_api_byo_get_key_from_seed(SaseApi *api, const uint8_t *seed32, uint8_t *out32) {
    uint8_t buf[1 + 32];
    buf[0] = CMD_BYO_GET_KEY;
    memcpy(buf + 1, seed32, 32);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_GET_KEY, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 34 && rsp[1] == 0x00;
    if (success) {
        memcpy(out32, rsp + 2, 32);
    }
    free(rsp);
    return success;
}

bool sase_api_byo_edge_encrypt(SaseApi *api, const uint8_t *pt32, uint8_t *ct32) {
    uint8_t buf[1 + 32];
    buf[0] = CMD_BYO_EDGE_ENC;
    memcpy(buf + 1, pt32, 32);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_EDGE_ENC, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 34 && rsp[1] == 0x00;
    if (success) {
        memcpy(ct32, rsp + 2, 32);
    }
    free(rsp);
    return success;
}

bool sase_api_byo_edge_decrypt(SaseApi *api, const uint8_t *ct32, uint8_t *pt32) {
    uint8_t buf[1 + 32];
    buf[0] = CMD_BYO_EDGE_DEC;
    memcpy(buf + 1, ct32, 32);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_EDGE_DEC, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 34 && rsp[1] == 0x00;
    if (success) {
        memcpy(pt32, rsp + 2, 32);
    }
    free(rsp);
    return success;
}

bool sase_api_byo_pairing_init(SaseApi *api, uint8_t *dongle_pub64) {
    uint8_t cmd = CMD_BYO_PAIR_INIT;
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, CMD_BYO_PAIR_INIT, 3000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 66 && rsp[1] == 0x00;
    if (success) {
        memcpy(dongle_pub64, rsp + 2, 64);
    }
    free(rsp);
    return success;
}

bool sase_api_byo_pairing(SaseApi *api, uint8_t idx, const uint8_t *peer_pub64) {
    uint8_t buf[1 + 1 + 64];
    buf[0] = CMD_BYO_PAIR;
    buf[1] = idx;
    memcpy(buf + 2, peer_pub64, 64);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_PAIR, 3000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_byo_secret_status(SaseApi *api, uint8_t *bitmap) {
    return read_bitmap_cmd(api, CMD_BYO_SECRET_STATUS, bitmap);
}

bool sase_api_byo_read_secret(SaseApi *api, uint8_t idx, uint8_t **data, size_t *len) {
    uint8_t buf[2] = {CMD_BYO_READ_SECRET, idx};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_READ_SECRET, 3000, &rsp, &rsp_len);
    if (!ok || rsp_len < 2 || rsp[1] != 0x00) {
        free(rsp);
        return false;
    }
    size_t payload = rsp_len - 2;
    uint8_t *out = malloc(payload);
    if (!out) {
        free(rsp);
        return false;
    }
    memcpy(out, rsp + 2, payload);
    *data = out;
    *len = payload;
    free(rsp);
    return true;
}

bool sase_api_byo_save_secret(SaseApi *api, uint8_t idx, const uint8_t *data, size_t len) {
    uint8_t *buf = malloc(2 + len);
    if (!buf) {
        return false;
    }
    buf[0] = CMD_BYO_SAVE_SECRET;
    buf[1] = idx;
    memcpy(buf + 2, data, len);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, 2 + len, CMD_BYO_SAVE_SECRET, 3000, &rsp, &rsp_len);
    free(buf);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_byo_delete_secret(SaseApi *api, uint8_t idx) {
    uint8_t buf[2] = {CMD_BYO_DEL_SECRET, idx};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_DEL_SECRET, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_byo_signkey_status(SaseApi *api, uint8_t *bitmap) {
    return read_bitmap_cmd(api, CMD_BYO_SIGNKEY_STATUS, bitmap);
}

bool sase_api_byo_generate_signkey(SaseApi *api, uint8_t idx) {
    uint8_t buf[2] = {CMD_BYO_GEN_SIGNKEY, idx};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_GEN_SIGNKEY, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len == 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_byo_delete_signkey(SaseApi *api, uint8_t idx) {
    uint8_t buf[2] = {CMD_BYO_DEL_SIGNKEY, idx};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_DEL_SIGNKEY, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len == 2 && rsp[1] == 0x00;
    free(rsp);
    return success;
}

bool sase_api_byo_sign(SaseApi *api, uint8_t idx, const uint8_t *msg32, uint8_t *sig64) {
    uint8_t buf[1 + 1 + 32];
    buf[0] = CMD_BYO_SIGN;
    buf[1] = idx;
    memcpy(buf + 2, msg32, 32);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_SIGN, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 66 && rsp[1] == 0x00;
    if (success) {
        memcpy(sig64, rsp + 2, 64);
    }
    free(rsp);
    return success;
}

bool sase_api_byo_verify(SaseApi *api, uint8_t idx, const uint8_t *msg32, const uint8_t *sig64, bool *verified) {
    uint8_t buf[1 + 1 + 32 + 64];
    buf[0] = CMD_BYO_VERIFY;
    buf[1] = idx;
    memcpy(buf + 2, msg32, 32);
    memcpy(buf + 34, sig64, 64);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_VERIFY, 3000, &rsp, &rsp_len);
    bool success = false;
    if (ok && rsp_len >= 2) {
        if (rsp[1] == 0x00) {
            success = true;
            if (verified) {
                *verified = true;
            }
        } else if (rsp[1] == 0x01) {
            success = true;
            if (verified) {
                *verified = false;
            }
        }
    }
    free(rsp);
    return success;
}

bool sase_api_byo_get_verify_key(SaseApi *api, uint8_t idx, uint8_t *pub64) {
    uint8_t buf[2] = {CMD_BYO_GET_VERIFY_KEY, idx};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, buf, sizeof(buf), CMD_BYO_GET_VERIFY_KEY, 2000, &rsp, &rsp_len);
    bool success = ok && rsp_len >= 66 && rsp[1] == 0x00;
    if (success) {
        memcpy(pub64, rsp + 2, 64);
    }
    free(rsp);
    return success;
}

static bool byo_pqc_index_command(SaseApi *api, uint8_t cmd, uint8_t idx) {
    if (!api || idx > 7) {
        return false;
    }
    uint8_t req[2] = {cmd, idx};
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, req, sizeof(req), cmd, BYO_PQC_TIMEOUT_MS, &rsp, &rsp_len);
    bool success = ok && rsp_len == 2 && rsp[0] == cmd && rsp[1] == 0x00;
    free(rsp);
    return success;
}

static bool byo_pqc_fixed_response(SaseApi *api,
                                   const uint8_t *req,
                                   size_t req_len,
                                   uint8_t cmd,
                                   uint8_t *out,
                                   size_t out_len) {
    if (!api || !req || req_len == 0 || !out || out_len > SIZE_MAX - 2) {
        return false;
    }
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call_expected(
        api, req, req_len, cmd, BYO_PQC_TIMEOUT_MS, out_len + 2, &rsp, &rsp_len);
    bool success = ok && rsp_len == out_len + 2 && rsp[0] == cmd && rsp[1] == 0x00;
    if (success) {
        memcpy(out, rsp + 2, out_len);
    }
    free(rsp);
    return success;
}

static bool byo_pqc_bitmap_command(SaseApi *api, uint8_t cmd, uint8_t *bitmap) {
    if (!api || !bitmap) {
        return false;
    }
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, &cmd, 1, cmd, 3000, &rsp, &rsp_len);
    bool success = ok && rsp_len == 3 && rsp[0] == cmd && rsp[1] == 0x00;
    if (success) {
        *bitmap = rsp[2];
    }
    free(rsp);
    return success;
}

bool sase_api_byo_mldsa_key_status(SaseApi *api, uint8_t *bitmap) {
    return byo_pqc_bitmap_command(api, CMD_BYO_MLDSA_KEY_STATUS, bitmap);
}

bool sase_api_byo_mldsa_generate_key(SaseApi *api, uint8_t idx) {
    return byo_pqc_index_command(api, CMD_BYO_MLDSA_GEN_KEY, idx);
}

bool sase_api_byo_mldsa_delete_key(SaseApi *api, uint8_t idx) {
    return byo_pqc_index_command(api, CMD_BYO_MLDSA_DEL_KEY, idx);
}

bool sase_api_byo_mldsa_sign(SaseApi *api, uint8_t idx, const uint8_t *digest32, uint8_t *signature3309) {
    if (idx > 7 || !digest32 || !signature3309) {
        return false;
    }
    uint8_t req[2 + 32];
    req[0] = CMD_BYO_MLDSA_SIGN;
    req[1] = idx;
    memcpy(req + 2, digest32, 32);
    return byo_pqc_fixed_response(api, req, sizeof(req), CMD_BYO_MLDSA_SIGN, signature3309, SASE_MLDSA65_SIGNATURE_SIZE);
}

bool sase_api_byo_mldsa_get_public_key(SaseApi *api, uint8_t idx, uint8_t *public_key1952) {
    if (idx > 7 || !public_key1952) {
        return false;
    }
    uint8_t req[2] = {CMD_BYO_MLDSA_GET_PUBLIC_KEY, idx};
    return byo_pqc_fixed_response(api, req, sizeof(req), CMD_BYO_MLDSA_GET_PUBLIC_KEY, public_key1952, SASE_MLDSA65_PUBLIC_KEY_SIZE);
}

bool sase_api_byo_mlkem_key_status(SaseApi *api, uint8_t *bitmap) {
    return byo_pqc_bitmap_command(api, CMD_BYO_MLKEM_KEY_STATUS, bitmap);
}

bool sase_api_byo_mlkem_encapsulate(SaseApi *api,
                                    uint8_t idx,
                                    const uint8_t *peer_public_key1184,
                                    uint8_t *ciphertext1088) {
    if (idx > 7 || !peer_public_key1184 || !ciphertext1088) {
        return false;
    }
    const size_t req_len = 2 + SASE_MLKEM768_PUBLIC_KEY_SIZE;
    uint8_t *req = malloc(req_len);
    if (!req) {
        return false;
    }
    req[0] = CMD_BYO_MLKEM_ENCAPSULATE;
    req[1] = idx;
    memcpy(req + 2, peer_public_key1184, SASE_MLKEM768_PUBLIC_KEY_SIZE);
    bool success = byo_pqc_fixed_response(api,
                                          req,
                                          req_len,
                                          CMD_BYO_MLKEM_ENCAPSULATE,
                                          ciphertext1088,
                                          SASE_MLKEM768_CIPHERTEXT_SIZE);
    free(req);
    return success;
}

bool sase_api_byo_mlkem_delete_key(SaseApi *api, uint8_t idx) {
    return byo_pqc_index_command(api, CMD_BYO_MLKEM_DEL_KEY, idx);
}

bool sase_api_byo_mlkem_pairing_init(SaseApi *api, uint8_t *public_key1184) {
    uint8_t cmd = CMD_BYO_MLKEM_PAIR_INIT;
    return byo_pqc_fixed_response(api,
                                  &cmd,
                                  sizeof(cmd),
                                  CMD_BYO_MLKEM_PAIR_INIT,
                                  public_key1184,
                                  SASE_MLKEM768_PUBLIC_KEY_SIZE);
}

bool sase_api_byo_mlkem_pairing_final(SaseApi *api, uint8_t idx, const uint8_t *ciphertext1088) {
    if (!api || idx > 7 || !ciphertext1088) {
        return false;
    }
    const size_t req_len = 2 + SASE_MLKEM768_CIPHERTEXT_SIZE;
    uint8_t *req = malloc(req_len);
    if (!req) {
        return false;
    }
    req[0] = CMD_BYO_MLKEM_PAIR_FINAL;
    req[1] = idx;
    memcpy(req + 2, ciphertext1088, SASE_MLKEM768_CIPHERTEXT_SIZE);
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    bool ok = rpc_call(api, req, req_len, CMD_BYO_MLKEM_PAIR_FINAL, BYO_PQC_TIMEOUT_MS, &rsp, &rsp_len);
    bool success = ok && rsp_len == 2 && rsp[0] == CMD_BYO_MLKEM_PAIR_FINAL && rsp[1] == 0x00;
    free(rsp);
    free(req);
    return success;
}
