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

#ifndef SASE_API_H
#define SASE_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "transceiver.h"

typedef struct SaseApi SaseApi;

#define SASE_MLDSA65_PUBLIC_KEY_SIZE 1952u
#define SASE_MLDSA65_SIGNATURE_SIZE 3309u
#define SASE_MLKEM768_PUBLIC_KEY_SIZE 1184u
#define SASE_MLKEM768_CIPHERTEXT_SIZE 1088u

typedef struct {
    void (*on_log)(const uint8_t *data, size_t len, bool outgoing, void *ctx);
    void (*on_pkt)(PktStatus status, const uint8_t *data, size_t len, void *ctx);
    void (*on_connected)(bool ok, void *ctx);
    void *ctx;
} SaseApiCallbacks;

typedef struct {
    char model[32];
    char name[64];
    char uid[65];
    char fw[16];
    char sesip[32];
} SaseDeviceInfo;

typedef struct {
    char **items;
    size_t count;
} SaseStringList;

typedef struct {
    uint32_t ts;
    char title[33];
    char name[33];
} SasePmMeta;

typedef struct {
    SasePmMeta *items;
    size_t count;
} SasePmList;

typedef struct {
    uint32_t ts;
    uint8_t typ;
    char title[33];
    char name[33];
} SaseOtpMeta;

typedef struct {
    SaseOtpMeta *items;
    size_t count;
} SaseOtpList;

SaseApi *sase_api_create(const SaseApiCallbacks *cb);
void sase_api_destroy(SaseApi *api);
bool sase_api_connect(SaseApi *api, const char *port, int baudrate, double timeout);
void sase_api_disconnect(SaseApi *api);
bool sase_api_connected(const SaseApi *api);
void sase_api_set_verbose(SaseApi *api, bool enabled);
void sase_api_flush_buffers(SaseApi *api);
bool sase_api_rpc_raw(SaseApi *api, const uint8_t *req, size_t len, int expect_cmd, int timeout_ms, uint8_t **rsp, size_t *rsp_len);

bool sase_api_get_device_info(SaseApi *api, SaseDeviceInfo *info);
bool sase_api_trng(SaseApi *api, uint8_t *out, size_t len);
bool sase_api_secure_channel(SaseApi *api);
bool sase_api_check_mode(SaseApi *api, uint8_t *mode_code);
bool sase_api_is_activated(SaseApi *api);
bool sase_api_change_mode(SaseApi *api, uint8_t code);
bool sase_api_deactivate(SaseApi *api);
bool sase_api_app_pin_status(SaseApi *api, bool *isset, uint8_t *retries);
bool sase_api_app_set_pin(SaseApi *api, const uint8_t *pin, size_t len);
bool sase_api_app_change_pin(SaseApi *api, const uint8_t *old_pin, size_t old_len, const uint8_t *new_pin, size_t new_len);
bool sase_api_app_reset(SaseApi *api);
bool sase_api_app_activate(SaseApi *api, const uint8_t *pin, size_t len, int *retries_left);

bool sase_api_akm_list(SaseApi *api, SaseStringList *out);
bool sase_api_akm_add(SaseApi *api, const char *title, const char *api_key);
bool sase_api_akm_get(SaseApi *api, const char *title, char **out);
bool sase_api_akm_delete(SaseApi *api, const char *title);
void sase_string_list_free(SaseStringList *lst);

bool sase_api_pm_list(SaseApi *api, SasePmList *out);
bool sase_api_pm_add(SaseApi *api, const char *title, const char *name, const char *password, uint32_t timestamp);
bool sase_api_pm_get(SaseApi *api, const char *title, const char *name, char **out);
bool sase_api_pm_delete(SaseApi *api, const char *title, const char *name);
void sase_pm_list_free(SasePmList *lst);

bool sase_api_otp_list(SaseApi *api, SaseOtpList *out);
bool sase_api_otp_get(SaseApi *api, const char *title, const char *name, char **code);
bool sase_api_otp_add(SaseApi *api, uint8_t digits, uint8_t timestep, const char *title, const char *name, const uint8_t *secret, size_t secret_len);
bool sase_api_otp_delete(SaseApi *api, const char *title, const char *name);
void sase_otp_list_free(SaseOtpList *lst);

bool sase_api_byo_key_status(SaseApi *api, uint8_t *bitmap);
bool sase_api_byo_generate_shared(SaseApi *api, uint8_t idx, const uint8_t *host_pub64, uint8_t *dongle_pub64);
bool sase_api_byo_delete_shared(SaseApi *api, uint8_t idx);
bool sase_api_byo_set_iv(SaseApi *api, const uint8_t *iv16);
bool sase_api_byo_encrypt(SaseApi *api, uint8_t idx, const uint8_t *plaintext, size_t len, uint8_t **cipher, size_t *cipher_len);
bool sase_api_byo_decrypt(SaseApi *api, uint8_t idx, const uint8_t *cipher, size_t len, uint8_t **plaintext, size_t *pt_len);
bool sase_api_byo_get_key_from_seed(SaseApi *api, const uint8_t *seed32, uint8_t *out32);
bool sase_api_byo_edge_encrypt(SaseApi *api, const uint8_t *pt32, uint8_t *ct32);
bool sase_api_byo_edge_decrypt(SaseApi *api, const uint8_t *ct32, uint8_t *pt32);
bool sase_api_byo_pairing_init(SaseApi *api, uint8_t *dongle_pub64);
bool sase_api_byo_pairing(SaseApi *api, uint8_t idx, const uint8_t *peer_pub64);
bool sase_api_byo_secret_status(SaseApi *api, uint8_t *bitmap);
bool sase_api_byo_read_secret(SaseApi *api, uint8_t idx, uint8_t **data, size_t *len);
bool sase_api_byo_save_secret(SaseApi *api, uint8_t idx, const uint8_t *data, size_t len);
bool sase_api_byo_delete_secret(SaseApi *api, uint8_t idx);
bool sase_api_byo_signkey_status(SaseApi *api, uint8_t *bitmap);
bool sase_api_byo_generate_signkey(SaseApi *api, uint8_t idx);
bool sase_api_byo_delete_signkey(SaseApi *api, uint8_t idx);
bool sase_api_byo_sign(SaseApi *api, uint8_t idx, const uint8_t *msg32, uint8_t *sig64);
bool sase_api_byo_verify(SaseApi *api, uint8_t idx, const uint8_t *msg32, const uint8_t *sig64, bool *verified);
bool sase_api_byo_get_verify_key(SaseApi *api, uint8_t idx, uint8_t *pub64);

bool sase_api_byo_mldsa_key_status(SaseApi *api, uint8_t *bitmap);
bool sase_api_byo_mldsa_generate_key(SaseApi *api, uint8_t idx);
bool sase_api_byo_mldsa_delete_key(SaseApi *api, uint8_t idx);
bool sase_api_byo_mldsa_sign(SaseApi *api, uint8_t idx, const uint8_t *digest32, uint8_t *signature3309);
bool sase_api_byo_mldsa_get_public_key(SaseApi *api, uint8_t idx, uint8_t *public_key1952);

bool sase_api_byo_mlkem_key_status(SaseApi *api, uint8_t *bitmap);
bool sase_api_byo_mlkem_encapsulate(SaseApi *api, uint8_t idx, const uint8_t *peer_public_key1184, uint8_t *ciphertext1088);
bool sase_api_byo_mlkem_delete_key(SaseApi *api, uint8_t idx);
bool sase_api_byo_mlkem_pairing_init(SaseApi *api, uint8_t *public_key1184);
bool sase_api_byo_mlkem_pairing_final(SaseApi *api, uint8_t idx, const uint8_t *ciphertext1088);

#endif  // SASE_API_H
