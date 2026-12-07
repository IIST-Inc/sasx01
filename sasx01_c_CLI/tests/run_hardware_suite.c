/* Copyright (c) 2026 IIST Inc. All rights reserved.
 * Destructive, interactive acceptance test. See tests/README.md.
 */
#include "sase_api.h"
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static SaseApi *api;
static const uint8_t data[32] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
};
static const uint8_t secret[] = "12345678901234567890";
static const char *names[] = {"API Key Manager", "Password Manager", "TOTP Manager", "BYO"};

static void cleanup(void) { if (api) sase_api_destroy(api); }
static void check(int ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s. Test data or a test PIN may remain; inspect before reuse.\n", message);
        exit(1);
    }
}
static void touch(const char *action) {
    char line[32];
    printf("%s: press Enter when ready, then approve touch if requested. ", action);
    fflush(stdout);
    check(fgets(line, sizeof(line), stdin) != NULL, "operator input ended");
}
static int pin_set(void) {
    bool set = false;
    uint8_t retries = 0;
    check(sase_api_app_pin_status(api, &set, &retries), "PIN status failed");
    return set;
}
static void activate(const char *pin) {
    int retries;
    check(sase_api_app_activate(api, (const uint8_t *)pin, strlen(pin), &retries), "activation failed (check test PIN)");
    check(sase_api_is_activated(api), "application did not activate");
}
static void reset(void) {
    touch("Reset application");
    check(sase_api_app_reset(api), "reset failed");
    check(!pin_set(), "PIN remained set after reset");
}
static void prepare(uint8_t mode, const char *pin) {
    uint8_t current = 0;
    const char *alternate = strcmp(pin, "654321") ? "654321" : "123456";
    if (sase_api_is_activated(api)) check(sase_api_deactivate(api), "deactivate failed");
    check(sase_api_check_mode(api, &current), "mode query failed");
    if (current != mode) (void)sase_api_change_mode(api, mode);
    check(sase_api_check_mode(api, &current) && current == mode, "mode selection failed");
    if (pin_set()) { activate(pin); reset(); }
    touch("Set test PIN");
    check(sase_api_app_set_pin(api, (const uint8_t *)pin, strlen(pin)), "set PIN failed");
    check(pin_set(), "PIN was not set");
    activate(pin);
    touch("Change test PIN");
    check(sase_api_app_change_pin(api, (const uint8_t *)pin, strlen(pin), (const uint8_t *)alternate, strlen(alternate)), "change PIN failed");
    check(sase_api_deactivate(api), "deactivate after PIN change failed");
    activate(alternate);
    touch("Restore test PIN");
    check(sase_api_app_change_pin(api, (const uint8_t *)alternate, strlen(alternate), (const uint8_t *)pin, strlen(pin)), "restore PIN failed");
    check(sase_api_deactivate(api), "deactivate after PIN restoration failed");
    activate(pin);
}
static void akm_list(size_t count) {
    SaseStringList list = {0};
    check(sase_api_akm_list(api, &list), "API key list failed");
    check(list.count == count && (!count || !strcmp(list.items[0], "acceptance")), "API key list mismatch");
    sase_string_list_free(&list);
}
static void akm(void) {
    char *text = NULL;
    akm_list(0);
    check(sase_api_akm_add(api, "acceptance", "test-key"), "API key add failed");
    akm_list(1);
    check(sase_api_akm_get(api, "acceptance", &text), "API key get failed");
    check(text && !strcmp(text, "test-key"), "API key mismatch"); free(text);
    check(sase_api_akm_delete(api, "acceptance"), "API key delete failed"); akm_list(0);
}
static void pm_list(size_t count) {
    SasePmList list = {0};
    check(sase_api_pm_list(api, &list), "password list failed");
    check(list.count == count && (!count || (!strcmp(list.items[0].title, "acceptance") && !strcmp(list.items[0].name, "user"))), "password list mismatch");
    sase_pm_list_free(&list);
}
static void pm(void) {
    char *text = NULL;
    pm_list(0);
    check(sase_api_pm_add(api, "acceptance", "user", "test-password", (uint32_t)time(NULL)), "password add failed");
    pm_list(1);
    check(sase_api_pm_get(api, "acceptance", "user", &text), "password get failed");
    check(text && !strcmp(text, "test-password"), "password mismatch"); free(text);
    check(sase_api_pm_delete(api, "acceptance", "user"), "password delete failed"); pm_list(0);
}
static void otp_list(size_t count) {
    SaseOtpList list = {0};
    check(sase_api_otp_list(api, &list), "TOTP list failed");
    check(list.count == count && (!count || (!strcmp(list.items[0].title, "acceptance") && !strcmp(list.items[0].name, "user"))), "TOTP list mismatch");
    sase_otp_list_free(&list);
}
static void totp(uint64_t counter, char code[7]) {
    uint8_t encoded[8], digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    for (int i = 7; i >= 0; --i) { encoded[i] = (uint8_t)counter; counter >>= 8; }
    check(HMAC(EVP_sha1(), secret, 20, encoded, 8, digest, &len) != NULL && len == 20, "host TOTP failed");
    unsigned int offset = digest[19] & 15;
    uint32_t number = ((uint32_t)(digest[offset] & 127) << 24) | ((uint32_t)digest[offset+1] << 16) | ((uint32_t)digest[offset+2] << 8) | digest[offset+3];
    snprintf(code, 7, "%06u", number % 1000000);
}
static void otp(void) {
    char *text = NULL, expected[7];
    otp_list(0);
    check(sase_api_otp_add(api, 6, 30, "acceptance", "user", secret, 20), "TOTP add failed"); otp_list(1);
    time_t before = time(NULL) / 30;
    check(sase_api_otp_get(api, "acceptance", "user", &text), "TOTP get failed");
    time_t after = time(NULL) / 30;
    int matches = 0;
    for (time_t n = before; n <= after; ++n) { totp((uint64_t)n, expected); if (text && !strcmp(text, expected)) matches = 1; }
    check(matches, "TOTP does not match host"); free(text);
    check(sase_api_otp_delete(api, "acceptance", "user"), "TOTP delete failed"); otp_list(0);
}
static void bitmap(bool (*status)(SaseApi *, uint8_t *), uint8_t expected) {
    uint8_t bits = 0;
    check(status(api, &bits) && bits == expected, "unexpected occupied slots");
}
static void aes(uint8_t slot, const uint8_t *key, uint8_t out[32]) {
    uint8_t *encrypted = NULL, *plain = NULL;
    size_t len = 0;
    check(sase_api_byo_set_iv(api, data), "set IV failed");
    check(sase_api_byo_encrypt(api, slot, data, 32, &encrypted, &len) && len == 32, "AES encryption failed");
    memcpy(out, encrypted, 32);
    if (key) {
        uint8_t expected[48]; int written = 0, final = 0;
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(); check(ctx != NULL, "AES host allocation failed");
        check(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, data) == 1 && EVP_CIPHER_CTX_set_padding(ctx, 0) == 1, "host AES init failed");
        check(EVP_EncryptUpdate(ctx, expected, &written, data, 32) == 1 && EVP_EncryptFinal_ex(ctx, expected + written, &final) == 1, "host AES failed");
        check(written + final == 32 && !memcmp(expected, encrypted, 32), "device and host AES mismatch"); EVP_CIPHER_CTX_free(ctx);
    }
    check(sase_api_byo_set_iv(api, data), "reset IV failed");
    check(sase_api_byo_decrypt(api, slot, encrypted, 32, &plain, &len) && len == 32 && !memcmp(plain, data, 32), "AES roundtrip mismatch");
    free(encrypted); free(plain);
}
static void byo(void) {
    uint8_t derived[32], repeated[32], cipher[32], plain[32], peer[64], public[64], other[32], sig[64];
    uint8_t *returned = NULL; size_t len = 0; bool verified = false;
    bitmap(sase_api_byo_key_status, 0); bitmap(sase_api_byo_secret_status, 0); bitmap(sase_api_byo_signkey_status, 0);
    check(sase_api_byo_get_key_from_seed(api, data, derived) && sase_api_byo_get_key_from_seed(api, data, repeated) && !memcmp(derived, repeated, 32), "key derivation mismatch");
    check(sase_api_byo_set_iv(api, data) && sase_api_byo_edge_encrypt(api, data, cipher), "edge encryption failed");
    check(sase_api_byo_set_iv(api, data) && sase_api_byo_edge_decrypt(api, cipher, plain) && !memcmp(data, plain, 32), "edge roundtrip mismatch");
    check(sase_api_byo_pairing_init(api, peer), "ECDH pairing init failed");
    check(sase_api_byo_generate_shared(api, 0, peer, public), "ECDH generation failed");
    check(sase_api_byo_pairing(api, 1, public), "ECDH pairing failed"); bitmap(sase_api_byo_key_status, 3);
    aes(0, NULL, cipher); aes(1, NULL, other); check(!memcmp(cipher, other, 32), "paired AES keys disagree");
    check(sase_api_byo_delete_shared(api, 0) && sase_api_byo_delete_shared(api, 1), "shared key delete failed"); bitmap(sase_api_byo_key_status, 0);
    check(sase_api_byo_save_secret(api, 0, data, 32), "save secret failed"); bitmap(sase_api_byo_secret_status, 1);
    check(sase_api_byo_read_secret(api, 0, &returned, &len) && len == 32 && !memcmp(returned, data, 32), "secret mismatch"); free(returned);
    check(sase_api_byo_delete_secret(api, 0), "delete secret failed"); bitmap(sase_api_byo_secret_status, 0);
    check(sase_api_byo_generate_signkey(api, 0), "generate P-256 key failed"); bitmap(sase_api_byo_signkey_status, 1);
    check(sase_api_byo_get_verify_key(api, 0, public) && sase_api_byo_sign(api, 0, data, sig), "P-256 signing failed");
    check(sase_api_byo_verify(api, 0, data, sig, &verified) && verified, "device P-256 verification failed");
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    uint8_t encoded[65] = {4}; memcpy(encoded + 1, public, 64);
    check(key && EC_KEY_oct2key(key, encoded, 65, NULL) == 1, "host P-256 import failed");
    ECDSA_SIG *signature = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(sig, 32, NULL), *s = BN_bin2bn(sig + 32, 32, NULL);
    check(signature && r && s && ECDSA_SIG_set0(signature, r, s) == 1, "host signature import failed");
    check(ECDSA_do_verify(data, 32, signature, key) == 1, "host P-256 verification failed");
    ECDSA_SIG_free(signature); EC_KEY_free(key);
    check(sase_api_byo_delete_signkey(api, 0), "delete P-256 key failed"); bitmap(sase_api_byo_signkey_status, 0);
}
static void pqc_preflight(void) {
    EVP_PKEY_CTX *sign = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    EVP_PKEY_CTX *kem = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    check(sign && kem, "PQC validation requires OpenSSL 3.5+ with ML-DSA/ML-KEM; no reset performed");
    EVP_PKEY_CTX_free(sign); EVP_PKEY_CTX_free(kem);
}
static void pqc(void) {
    uint8_t public[1952], signature[3309], ciphertext[1088], shared[32], output[32];
    bitmap(sase_api_byo_mldsa_key_status, 0); bitmap(sase_api_byo_mlkem_key_status, 0);
    check(sase_api_byo_mldsa_generate_key(api, 0), "ML-DSA generation failed"); bitmap(sase_api_byo_mldsa_key_status, 1);
    check(sase_api_byo_mldsa_get_public_key(api, 0, public) && sase_api_byo_mldsa_sign(api, 0, data, signature), "ML-DSA signing failed");
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-65", NULL, public, 1952);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    check(key && md && EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) == 1, "host ML-DSA init failed");
    check(EVP_DigestVerify(md, signature, 3309, data, 32) == 1, "host ML-DSA verification failed");
    EVP_MD_CTX_free(md); EVP_PKEY_free(key);
    check(sase_api_byo_mldsa_delete_key(api, 0), "ML-DSA deletion failed"); bitmap(sase_api_byo_mldsa_key_status, 0);

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    key = NULL;
    check(ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_generate(ctx, &key) == 1, "host ML-KEM generation failed");
    EVP_PKEY_CTX_free(ctx);
    size_t plen = 1184, clen = 1088, slen = 32;
    check(EVP_PKEY_get_raw_public_key(key, public, &plen) == 1 && plen == 1184, "host ML-KEM export failed");
    check(sase_api_byo_mlkem_encapsulate(api, 0, public, ciphertext), "ML-KEM encapsulation failed"); bitmap(sase_api_byo_mlkem_key_status, 1);
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    check(ctx && EVP_PKEY_decapsulate_init(ctx, NULL) == 1 && EVP_PKEY_decapsulate(ctx, shared, &slen, ciphertext, 1088) == 1 && slen == 32, "host ML-KEM decapsulation failed");
    aes(0, shared, output); EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key);
    check(sase_api_byo_mlkem_delete_key(api, 0), "ML-KEM deletion failed"); bitmap(sase_api_byo_mlkem_key_status, 0);

    check(sase_api_byo_mlkem_pairing_init(api, public), "ML-KEM pairing init failed");
    key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, public, 1184);
    check(key != NULL, "host ML-KEM public import failed");
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL); slen = 32;
    check(ctx && EVP_PKEY_encapsulate_init(ctx, NULL) == 1 && EVP_PKEY_encapsulate(ctx, ciphertext, &clen, shared, &slen) == 1 && clen == 1088 && slen == 32, "host ML-KEM encapsulation failed");
    check(sase_api_byo_mlkem_pairing_final(api, 0, ciphertext), "ML-KEM pairing final failed"); bitmap(sase_api_byo_mlkem_key_status, 1);
    aes(0, shared, output); EVP_PKEY_CTX_free(ctx); EVP_PKEY_free(key);
    check(sase_api_byo_mlkem_delete_key(api, 0), "ML-KEM pairing deletion failed"); bitmap(sase_api_byo_mlkem_key_status, 0);
}
int main(int argc, char **argv) {
    const char *port = NULL, *pin = "123456"; int force = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--help")) {
            puts("Usage: run_hardware_suite --port PORT --force [--pin TEST_PIN]\nErases all four CLI applications; disposable key only. Default test PIN: 123456.\nFIDO2 and power-cycle endurance are excluded. Requires interactive touch approval."); return 0;
        } else if (!strcmp(argv[i], "--force")) force = 1;
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) port = argv[++i];
        else if (!strcmp(argv[i], "--pin") && i + 1 < argc) pin = argv[++i];
        else { fprintf(stderr, "Unknown or incomplete argument. Use --help.\n"); return 2; }
    }
    if (!force || !port || !*port || !*pin || strlen(pin) > 32) {
        fprintf(stderr, "Require --port PORT --force and a 1..32 byte ASCII test PIN. Use --help.\n"); return 2;
    }
    for (const unsigned char *p = (const unsigned char *)pin; *p; ++p) if (*p > 127) return 2;
    puts("WARNING: erasing all four CLI applications on this disposable key.");
    atexit(cleanup); api = sase_api_create(NULL); check(api != NULL, "API allocation failed");
    check(sase_api_connect(api, port, 921600, 0.5), "connection failed");
    SaseDeviceInfo info, secure_info; unsigned int major, minor, patch; char tail;
    check(sase_api_get_device_info(api, &info) && sscanf(info.fw, "%u.%u.%u%c", &major, &minor, &patch, &tail) == 3, "firmware unknown; no reset performed");
    int enabled = minor >= 17;
    if (enabled) pqc_preflight();
    else puts("SKIP PQC: firmware x.17.0 or later required; no PQC requests will be sent.");
    uint8_t random[16]; check(sase_api_trng(api, random, sizeof(random)), "TRNG failed");
    void (*tests[])(void) = {akm, pm, otp, byo};
    for (uint8_t mode = 1; mode <= 4; ++mode) {
        printf("Testing %s\n", names[mode-1]); prepare(mode, pin); tests[mode-1]();
        if (mode == 4 && enabled) pqc();
        reset(); printf("PASS %s\n", names[mode-1]);
    }
    check(sase_api_secure_channel(api), "secure channel failed");
    check(sase_api_get_device_info(api, &secure_info) && !strcmp(info.uid, secure_info.uid), "secure device identity mismatch");
    check(sase_api_trng(api, random, sizeof(random)), "secure TRNG failed");
    puts("PASS acceptance: all four applications reset; FIDO2 excluded."); return 0;
}
