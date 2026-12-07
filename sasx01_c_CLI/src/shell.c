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

#define _GNU_SOURCE
#include "shell.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "lockfile.h"
#include "sase_api.h"
#include "util.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

typedef struct {
    const char *name;
    uint8_t code;
} ModeEntry;

static const ModeEntry kModes[] = {
    {"API Key Manager", 0x01},
    {"Password Manager", 0x02},
    {"OTP Manager", 0x03},
    {"BYO App", 0x04},
};

typedef struct {
    const char *alias;
    const char *target;
} ModeAlias;

static const ModeAlias kModeAliases[] = {
    {"akm", "API Key Manager"},
    {"api", "API Key Manager"},
    {"pm", "Password Manager"},
    {"password", "Password Manager"},
    {"otp", "OTP Manager"},
    {"byo", "BYO App"},
};

struct SaseShell {
    SaseApi *api;
    bool verbose;
    PortLock *lock;
    char *port_name;
    int baudrate;
    double timeout;
    char *last_ciphertext;
    char *last_plaintext;
    char *last_signature;
};

SaseShell *sase_shell_create(SaseApi *api, bool verbose) {
    if (!api) {
        return NULL;
    }
    SaseShell *shell = calloc(1, sizeof(*shell));
    if (!shell) {
        return NULL;
    }
    shell->api = api;
    shell->verbose = verbose;
    shell->baudrate = 921600;
    shell->timeout = 0.5;
    sase_shell_set_verbose(shell, verbose);
    return shell;
}

static void release_lock(SaseShell *shell) {
    if (shell->lock) {
        port_lock_release(shell->lock);
        port_lock_destroy(shell->lock);
        shell->lock = NULL;
    }
}

static bool parse_hex_buffer(const char *text, uint8_t **out, size_t *len) {
    size_t cap = strlen(text) / 2 + 1;
    uint8_t *buf = malloc(cap);
    if (!buf) {
        return false;
    }
    size_t produced = 0;
    if (!parse_hex_string(text, buf, &produced, cap)) {
        free(buf);
        return false;
    }
    *out = buf;
    *len = produced;
    return true;
}

static const char *find_option(char **argv, size_t argc, const char *opt1, const char *opt2) {
    for (size_t i = 2; i + 1 < argc; ++i) {
        if ((opt1 && strcmp(argv[i], opt1) == 0) || (opt2 && strcmp(argv[i], opt2) == 0)) {
            return argv[i + 1];
        }
    }
    return NULL;
}

static const char *find_path_option(char **argv, size_t argc, const char *opt1, const char *opt2) {
    const char *value = find_option(argv, argc, opt1, opt2);
    if (!value || value[0] == '-') {
        return NULL;
    }
    return value;
}

static char *collect_option_values(char **argv, size_t argc, const char *opt1, const char *opt2) {
    for (size_t i = 2; i < argc; ++i) {
        if ((opt1 && strcmp(argv[i], opt1) == 0) || (opt2 && strcmp(argv[i], opt2) == 0)) {
            size_t start = i + 1;
            if (start >= argc) {
                return NULL;
            }
            size_t len = 0;
            size_t end = start;
            while (end < argc && argv[end][0] != '-') {
                len += strlen(argv[end]) + 1;
                ++end;
            }
            if (end == start) {
                return NULL;
            }
            char *buf = malloc(len);
            if (!buf) {
                return NULL;
            }
            size_t pos = 0;
            for (size_t j = start; j < end; ++j) {
                size_t part = strlen(argv[j]);
                memcpy(buf + pos, argv[j], part);
                pos += part;
                if (j + 1 < end) {
                    buf[pos++] = ' ';
                }
            }
            buf[pos] = '\0';
            return buf;
        }
    }
    return NULL;
}

static bool parse_u8(const char *s, uint8_t *out, uint8_t min_v, uint8_t max_v) {
    if (!s) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    long val = strtol(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || val < min_v || val > max_v) {
        return false;
    }
    *out = (uint8_t)val;
    return true;
}

static bool has_flag(char **argv, size_t argc, const char *flag) {
    for (size_t i = 2; i < argc; ++i) {
        if (strcmp(argv[i], flag) == 0) {
            return true;
        }
    }
    return false;
}

static bool read_exact_file(const char *path, uint8_t *out, size_t expected_len) {
    if (!path || !out || expected_len == 0) {
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "Unable to open '%s': %s\n", path, strerror(errno));
        return false;
    }
    size_t got = fread(out, 1, expected_len, fp);
    int extra = fgetc(fp);
    bool ok = got == expected_len && extra == EOF && !ferror(fp);
    if (fclose(fp) != 0) {
        ok = false;
    }
    if (!ok) {
        fprintf(stderr, "'%s' must contain exactly %zu bytes.\n", path, expected_len);
    }
    return ok;
}

static bool write_output_file(const char *path, const uint8_t *data, size_t len, bool force) {
    if (!path || !data || len == 0) {
        return false;
    }
    int flags = O_WRONLY | O_CREAT | (force ? O_TRUNC : O_EXCL);
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(path, flags, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        if (!force && errno == EEXIST) {
            fprintf(stderr, "Output exists: '%s' (use --force to overwrite it).\n", path);
        } else {
            fprintf(stderr, "Unable to open output '%s': %s\n", path, strerror(errno));
        }
        return false;
    }
    FILE *fp = fdopen(fd, "wb");
    if (!fp) {
        fprintf(stderr, "Unable to prepare output '%s': %s\n", path, strerror(errno));
        close(fd);
        return false;
    }
    bool ok = fwrite(data, 1, len, fp) == len;
    if (fflush(fp) != 0) {
        ok = false;
    }
    if (fclose(fp) != 0) {
        ok = false;
    }
    if (!ok) {
        fprintf(stderr, "Unable to write complete output '%s'.\n", path);
        return false;
    }
    printf("Wrote %zu bytes to %s.\n", len, path);
    return true;
}

static bool output_path_available(const char *path, bool force) {
    if (!path) {
        return false;
    }
    struct stat info;
    if (lstat(path, &info) == 0) {
        if (S_ISLNK(info.st_mode)) {
            fprintf(stderr, "Refusing symbolic-link output: '%s'.\n", path);
            return false;
        }
        if (!force) {
            fprintf(stderr, "Output exists: '%s' (use --force to overwrite it).\n", path);
            return false;
        }
        if (!S_ISREG(info.st_mode)) {
            fprintf(stderr, "Output is not a regular file: '%s'.\n", path);
            return false;
        }
        return true;
    }
    if (errno != ENOENT) {
        fprintf(stderr, "Unable to inspect output '%s': %s\n", path, strerror(errno));
        return false;
    }
    return true;
}

static void remember_hex(char **slot, const uint8_t *data, size_t len) {
    char *hex = bytes_to_hex(data, len, true);
    if (!hex) {
        return;
    }
    free(*slot);
    *slot = hex;
}

static char *replace_literal(const char *input, const char *needle, const char *replacement) {
    if (!input || !needle || !replacement) {
        return NULL;
    }
    size_t input_len = strlen(input);
    size_t needle_len = strlen(needle);
    size_t repl_len = strlen(replacement);
    size_t count = 0;
    const char *cur = input;
    while ((cur = strstr(cur, needle)) != NULL) {
        ++count;
        cur += needle_len;
    }
    if (count == 0) {
        return safe_strdup(input);
    }

    size_t out_len = input_len + count * repl_len - count * needle_len;
    char *out = malloc(out_len + 1);
    if (!out) {
        return NULL;
    }

    const char *src = input;
    char *dst = out;
    while ((cur = strstr(src, needle)) != NULL) {
        size_t prefix = (size_t)(cur - src);
        memcpy(dst, src, prefix);
        dst += prefix;
        memcpy(dst, replacement, repl_len);
        dst += repl_len;
        src = cur + needle_len;
    }
    strcpy(dst, src);
    return out;
}

static char *expand_script_tokens(const SaseShell *shell, const char *line) {
    if (!shell || !line) {
        return NULL;
    }
    if (strstr(line, "{{LAST_CIPHERTEXT}}") && !shell->last_ciphertext) {
        fprintf(stderr, "LAST_CIPHERTEXT is not available yet.\n");
        return NULL;
    }
    if (strstr(line, "{{LAST_PLAINTEXT}}") && !shell->last_plaintext) {
        fprintf(stderr, "LAST_PLAINTEXT is not available yet.\n");
        return NULL;
    }
    if (strstr(line, "{{LAST_SIGNATURE}}") && !shell->last_signature) {
        fprintf(stderr, "LAST_SIGNATURE is not available yet.\n");
        return NULL;
    }

    char *expanded = safe_strdup(line);
    if (!expanded) {
        return NULL;
    }

    char *tmp = replace_literal(expanded, "{{LAST_CIPHERTEXT}}", shell->last_ciphertext ? shell->last_ciphertext : "");
    free(expanded);
    expanded = tmp;
    if (!expanded) {
        return NULL;
    }

    tmp = replace_literal(expanded, "{{LAST_PLAINTEXT}}", shell->last_plaintext ? shell->last_plaintext : "");
    free(expanded);
    expanded = tmp;
    if (!expanded) {
        return NULL;
    }

    tmp = replace_literal(expanded, "{{LAST_SIGNATURE}}", shell->last_signature ? shell->last_signature : "");
    free(expanded);
    return tmp;
}

void sase_shell_destroy(SaseShell *shell) {
    if (!shell) {
        return;
    }
    sase_api_disconnect(shell->api);
    release_lock(shell);
    free(shell->port_name);
    free(shell->last_ciphertext);
    free(shell->last_plaintext);
    free(shell->last_signature);
    free(shell);
}

void sase_shell_set_verbose(SaseShell *shell, bool enabled) {
    if (!shell) {
        return;
    }
    shell->verbose = enabled;
    sase_api_set_verbose(shell->api, enabled);
}

bool sase_shell_is_verbose(const SaseShell *shell) {
    return shell ? shell->verbose : false;
}

static const ModeEntry *find_mode_by_name(const char *name) {
    for (size_t i = 0; i < sizeof(kModes) / sizeof(kModes[0]); ++i) {
        if (strcasecmp(name, kModes[i].name) == 0) {
            return &kModes[i];
        }
    }
    return NULL;
}

static const ModeEntry *normalize_mode(const char *name) {
    const ModeEntry *entry = find_mode_by_name(name);
    if (entry) {
        return entry;
    }
    char lower[64];
    snprintf(lower, sizeof(lower), "%s", name);
    for (char *p = lower; *p; ++p) {
        if (*p == '-' || *p == '_') {
            *p = ' ';
        } else {
            *p = (char)tolower((unsigned char)*p);
        }
    }
    for (size_t i = 0; i < sizeof(kModeAliases) / sizeof(kModeAliases[0]); ++i) {
        if (strcmp(lower, kModeAliases[i].alias) == 0) {
            return find_mode_by_name(kModeAliases[i].target);
        }
    }
    for (size_t i = 0; i < sizeof(kModes) / sizeof(kModes[0]); ++i) {
        if (strncasecmp(lower, kModes[i].name, strlen(lower)) == 0) {
            return &kModes[i];
        }
    }
    return NULL;
}

static bool open_port(SaseShell *shell, const char *port, int baudrate, double timeout, bool force, bool disable_lock) {
    if (!shell || !port) {
        return false;
    }
    release_lock(shell);
    PortLock *lock = port_lock_create(port);
    if (!lock) {
        fprintf(stderr, "Failed to create port lock\n");
        return false;
    }
    if (!port_lock_acquire(lock, force, disable_lock)) {
        fprintf(stderr, "⚠ Port %s appears to be in use.\n", port);
        port_lock_destroy(lock);
        return false;
    }
    if (!sase_api_connect(shell->api, port, baudrate, timeout)) {
        fprintf(stderr, "Failed to open %s\n", port);
        port_lock_release(lock);
        port_lock_destroy(lock);
        return false;
    }
    if (disable_lock) {
        port_lock_destroy(lock);
        shell->lock = NULL;
    } else {
        shell->lock = lock;
    }
    free(shell->port_name);
    shell->port_name = safe_strdup(port);
    shell->baudrate = baudrate;
    shell->timeout = timeout;
    printf("🔌 Connected to %s\n", port);
    return true;
}

bool sase_shell_auto_connect(SaseShell *shell, const char *port, int baudrate, double timeout) {
    if (!port) {
        return false;
    }
    return open_port(shell, port, baudrate, timeout, true, false);
}

static void list_ports(void) {
    DIR *dir = opendir("/dev");
    if (!dir) {
        perror("opendir");
        return;
    }
    struct dirent *ent;
    int idx = 1;
    while ((ent = readdir(dir)) != NULL) {
        if (strncmp(ent->d_name, "ttyACM", 6) == 0 || strncmp(ent->d_name, "ttyUSB", 6) == 0) {
            char path[PATH_MAX];
            int written = snprintf(path, sizeof(path), "/dev/%s", ent->d_name);
            if (written < 0 || (size_t)written >= sizeof(path)) {
                continue;
            }
            printf("%2d) %-12s USB Serial Device\n", idx++, path);
        }
    }
    closedir(dir);
    if (idx == 1) {
        printf("(no ports)\n");
    }
}

void sase_shell_print_help(void) {
    printf("Type 'help' to see available commands.\n");
}

static bool handle_command(SaseShell *shell, char **argv, size_t argc);

bool sase_shell_run_line(SaseShell *shell, const char *line) {
    if (!line) {
        return true;
    }
    size_t argc = 0;
    char **argv = split_arguments(line, &argc);
    if (!argv || argc == 0) {
        free_arguments(argv, argc);
        return true;
    }
    char *cmd = argv[0];
    for (char *p = cmd; *p; ++p) {
        *p = (char)tolower((unsigned char)*p);
    }
    bool cont = true;
    if (strcmp(cmd, "quit") == 0 || strcmp(cmd, "exit") == 0) {
        cont = false;
    } else {
        cont = handle_command(shell, argv, argc);
    }
    free_arguments(argv, argc);
    return cont;
}

bool sase_shell_run_command_file(SaseShell *shell, const char *path) {
    if (!shell || !path) {
        return false;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror(path);
        return false;
    }

    bool ok = true;
    char *line = NULL;
    size_t cap = 0;
    ssize_t read = 0;

    while ((read = getline(&line, &cap, fp)) >= 0) {
        (void)read;
        char *trimmed = str_trim(line);
        if (!trimmed || trimmed[0] == '\0' || trimmed[0] == '#') {
            continue;
        }

        char *expanded = expand_script_tokens(shell, trimmed);
        if (!expanded) {
            ok = false;
            break;
        }

        printf(">>> %s\n", expanded);
        if (!sase_shell_run_line(shell, expanded)) {
            free(expanded);
            break;
        }
        free(expanded);
    }

    if (ferror(fp)) {
        perror(path);
        ok = false;
    }

    free(line);
    fclose(fp);
    return ok;
}

static bool require_connection(SaseShell *shell) {
    if (!sase_api_connected(shell->api)) {
        printf("Device not connected. Use 'open <PORT>'.\n");
        return false;
    }
    return true;
}

static bool cmd_open(SaseShell *shell, char **argv, size_t argc) {
    bool force = false;
    bool disable_lock = false;
    size_t argi = 1;

    while (argi < argc && strncmp(argv[argi], "--", 2) == 0) {
        if (strcmp(argv[argi], "--force") == 0) {
            force = true;
        } else if (strcmp(argv[argi], "--no-lock") == 0) {
            disable_lock = true;
        } else {
            printf("Usage: open [--force] [--no-lock] <PORT> [BAUD]\n");
            return true;
        }
        ++argi;
    }

    if (argi >= argc) {
        printf("Usage: open [--force] [--no-lock] <PORT> [BAUD]\n");
        return true;
    }

    const char *port = argv[argi++];
    int baud = (argi < argc) ? atoi(argv[argi]) : 921600;
    open_port(shell, port, baud, shell->timeout, force, disable_lock);
    return true;
}

static bool cmd_ports(SaseShell *shell, char **argv, size_t argc) {
    (void)shell;
    (void)argv;
    (void)argc;
    list_ports();
    return true;
}

static bool cmd_info(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    SaseDeviceInfo info;
    if (sase_api_get_device_info(shell->api, &info)) {
        printf("Model: %s\n", info.model);
        printf("Name : %s\n", info.name);
        printf("UID  : %s\n", info.uid);
        printf("FW   : %s\n", info.fw);
        printf("SESIP: %s\n", info.sesip);
    } else {
        printf("Failed to read device info.\n");
    }
    return true;
}

static bool cmd_secure(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    if (sase_api_secure_channel(shell->api)) {
        printf("Secure channel established.\\n");
    } else {
        printf("Failed to establish secure channel.\\n");
    }
    return true;
}

static bool cmd_check_mode(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    uint8_t code = 0;
    if (sase_api_check_mode(shell->api, &code)) {
        for (size_t i = 0; i < sizeof(kModes) / sizeof(kModes[0]); ++i) {
            if (kModes[i].code == code) {
                printf("Current mode: %s\\n", kModes[i].name);
                return true;
            }
        }
        printf("Current mode: 0x%02X\\n", code);
    } else {
        printf("Failed to read current mode.\\n");
    }
    return true;
}

static bool cmd_change_mode(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        printf("Usage: change-mode <MODE>\\n");
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    const ModeEntry *entry = normalize_mode(argv[1]);
    if (!entry) {
        printf("Unknown mode: %s\\n", argv[1]);
        return true;
    }
    if (sase_api_change_mode(shell->api, entry->code)) {
        printf("Entered %s\\n", entry->name);
    } else {
        /* Some firmware revisions return a non-zero status when the requested
         * mode is already selected. Confirm the resulting state before
         * reporting a failure. */
        uint8_t current = 0;
        if (sase_api_check_mode(shell->api, &current) && current == entry->code) {
            printf("Current mode is already %s\\n", entry->name);
        } else {
            printf("Failed to change mode.\\n");
        }
    }
    return true;
}

static bool cmd_pin_status(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    bool isset = false;
    uint8_t retries = 0;
    if (sase_api_app_pin_status(shell->api, &isset, &retries) && isset) {
        printf("PIN is set, retries left: %u\\n", retries);
    } else if (isset) {
        printf("PIN status unavailable.\\n");
    } else {
        printf("PIN is NOT set.\\n");
    }
    return true;
}

static bool cmd_set_pin(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        printf("Usage: set-pin <NEWPIN>\\n");
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    const char *pin = argv[1];
    if (strlen(pin) == 0 || strlen(pin) > 32) {
        printf("PIN length must be 1..32.\\n");
        return true;
    }
    if (sase_api_app_set_pin(shell->api, (const uint8_t *)pin, strlen(pin))) {
        printf("PIN set successfully.\\n");
    } else {
        printf("Failed to set PIN.\\n");
    }
    return true;
}

static bool cmd_change_pin_cmd(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 3) {
        printf("Usage: change-pin <OLDPIN> <NEWPIN>\\n");
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    const char *old_pin = argv[1];
    const char *new_pin = argv[2];
    if (sase_api_app_change_pin(shell->api, (const uint8_t *)old_pin, strlen(old_pin), (const uint8_t *)new_pin, strlen(new_pin))) {
        printf("PIN changed. Please activate again.\\n");
    } else {
        printf("Failed to change PIN.\\n");
    }
    return true;
}

static bool cmd_activate(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        printf("Usage: activate <PIN>\\n");
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    int retries = 0;
    if (sase_api_app_activate(shell->api, (const uint8_t *)argv[1], strlen(argv[1]), &retries)) {
        printf("Activated.\\n");
    } else if (retries >= 0) {
        printf("Activate failed, retries left: %d\\n", retries);
    } else {
        printf("Activate failed, PIN not set.\\n");
    }
    return true;
}

static bool cmd_is_activated(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    if (sase_api_is_activated(shell->api)) {
        printf("Current mode is activated.\n");
    } else {
        printf("Current mode is not activated.\n");
    }
    return true;
}

static bool cmd_deactivate(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    if (sase_api_deactivate(shell->api)) {
        printf("Deactivated.\\n");
    } else {
        printf("Failed to deactivate.\\n");
    }
    return true;
}

static bool cmd_reset_app(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    if (sase_api_app_reset(shell->api)) {
        printf("App reset completed.\\n");
    } else {
        printf("Failed to reset app.\\n");
    }
    return true;
}

static bool cmd_reset_all(SaseShell *shell, char **argv, size_t argc) {
    if (!require_connection(shell)) {
        return true;
    }

    bool skip_modes[sizeof(kModes) / sizeof(kModes[0])] = {false};
    for (size_t i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--skip") != 0 || i + 1 >= argc) {
            printf("Usage: reset-all [--skip <MODE> ...]\n");
            return true;
        }
        const ModeEntry *skip_entry = normalize_mode(argv[++i]);
        if (!skip_entry) {
            printf("Unknown mode in --skip: %s\n", argv[i]);
            continue;
        }
        for (size_t j = 0; j < sizeof(kModes) / sizeof(kModes[0]); ++j) {
            if (kModes[j].code == skip_entry->code) {
                skip_modes[j] = true;
                break;
            }
        }
    }

    (void)sase_api_deactivate(shell->api);
    printf("Resetting each application mode in sequence. Touch when prompted by the device.\n");

    for (size_t i = 0; i < sizeof(kModes) / sizeof(kModes[0]); ++i) {
        if (skip_modes[i]) {
            printf("Skipping %s\n", kModes[i].name);
            continue;
        }
        printf("Switching to %s...\n", kModes[i].name);
        if (!sase_api_change_mode(shell->api, kModes[i].code)) {
            printf("Failed to change mode, skipping %s.\n", kModes[i].name);
            continue;
        }
        printf("Resetting %s...\n", kModes[i].name);
        if (sase_api_app_reset(shell->api)) {
            printf("%s reset completed.\n", kModes[i].name);
        } else {
            printf("%s reset failed.\n", kModes[i].name);
        }
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 500000000L};
        nanosleep(&pause, NULL);
    }
    return true;
}

static bool cmd_raw(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        printf("Usage: raw <HEX...>\n");
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    char joined[1024] = {0};
    size_t offset = 0;
    for (size_t i = 1; i < argc; ++i) {
        const char *part = argv[i];
        size_t len = strlen(part);
        if (offset + len + 2 >= sizeof(joined)) {
            break;
        }
        if (i > 1) {
            joined[offset++] = ' ';
        }
        memcpy(joined + offset, part, len);
        offset += len;
    }
    uint8_t *data = NULL;
    size_t data_len = 0;
    if (!parse_hex_buffer(joined, &data, &data_len)) {
        printf("raw: invalid hex.\n");
        free(data);
        return true;
    }
    uint8_t *rsp = NULL;
    size_t rsp_len = 0;
    if (sase_api_rpc_raw(shell->api, data, data_len, data[0], 3000, &rsp, &rsp_len)) {
        char *hex = bytes_to_hex(rsp, rsp_len, true);
        printf("Response: %s\n", hex ? hex : "");
        free(hex);
    } else {
        printf("Raw RPC failed.\n");
    }
    free(rsp);
    free(data);
    return true;
}

static bool cmd_verbose(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        printf("Usage: verbose on|off\n");
        return true;
    }
    bool enable = (strcasecmp(argv[1], "on") == 0);
    shell->verbose = enable;
    sase_api_set_verbose(shell->api, enable);
    printf("verbose = %s\n", enable ? "on" : "off");
    return true;
}

static bool cmd_clear(SaseShell *shell, char **argv, size_t argc) {
    (void)shell;
    (void)argv;
    (void)argc;
    printf("\033[2J\033[H");
    fflush(stdout);
    return true;
}

static void print_usage_akm(void) {
    printf("AKM commands:\n");
    printf("  akm list\n");
    printf("  akm add -t <Title> --key <API key>\n");
    printf("  akm get -t <Title>\n");
    printf("  akm del -t <Title>\n");
}

static bool cmd_akm(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        print_usage_akm();
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    const char *sub = argv[1];
    if (strcmp(sub, "list") == 0) {
        SaseStringList list;
        if (sase_api_akm_list(shell->api, &list)) {
            if (list.count == 0) {
                printf("(empty)\n");
            }
            for (size_t i = 0; i < list.count; ++i) {
                printf("%s\n", list.items[i]);
            }
            sase_string_list_free(&list);
        } else {
            printf("Failed to list AKM titles.\n");
        }
    } else if (strcmp(sub, "add") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        const char *key = find_option(argv, argc, "--key", "-k");
        if (!title || !key) {
            printf("akm add requires -t <Title> and --key <API key>.\n");
            return true;
        }
        if (sase_api_akm_add(shell->api, title, key)) {
            printf("Added.\n");
        } else {
            printf("Add failed.\n");
        }
    } else if (strcmp(sub, "get") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        if (!title) {
            printf("akm get requires -t <Title>.\n");
            return true;
        }
        char *value = NULL;
        if (sase_api_akm_get(shell->api, title, &value) && value) {
            printf("API Key:\n%s\n", value);
            free(value);
        } else {
            printf("Get failed.\n");
        }
    } else if (strcmp(sub, "del") == 0 || strcmp(sub, "delete") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        if (!title) {
            printf("akm del requires -t <Title>.\n");
            return true;
        }
        if (sase_api_akm_delete(shell->api, title)) {
            printf("Deleted.\n");
        } else {
            printf("Delete failed.\n");
        }
    } else {
        print_usage_akm();
    }
    return true;
}

static void print_usage_pm(void) {
    printf("PM commands:\n");
    printf("  pm list\n");
    printf("  pm add -t <Title> -n <Name> -p <Password>\n");
    printf("  pm get -t <Title> -n <Name>\n");
    printf("  pm del -t <Title> -n <Name>\n");
}

static bool cmd_pm(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        print_usage_pm();
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    const char *sub = argv[1];
    if (strcmp(sub, "list") == 0) {
        SasePmList list;
        if (sase_api_pm_list(shell->api, &list)) {
            printf("Last Access Time / Title / Name\n");
            for (size_t i = 0; i < list.count; ++i) {
                time_t ts = list.items[i].ts;
                char buf[64];
                struct tm tmv;
                localtime_r(&ts, &tmv);
                strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
                printf("%s / %s / %s\n", buf, list.items[i].title, list.items[i].name);
            }
            sase_pm_list_free(&list);
        } else {
            printf("Failed to list passwords.\n");
        }
    } else if (strcmp(sub, "add") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        const char *name = find_option(argv, argc, "-n", "--name");
        const char *password = find_option(argv, argc, "-p", "--password");
        if (!title || !name || !password) {
            printf("pm add requires -t <Title> -n <Name> -p <Password>.\n");
            return true;
        }
        if (sase_api_pm_add(shell->api, title, name, password, 0)) {
            printf("Password added.\n");
        } else {
            printf("Add failed.\n");
        }
    } else if (strcmp(sub, "get") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        const char *name = find_option(argv, argc, "-n", "--name");
        if (!title || !name) {
            printf("pm get requires -t <Title> -n <Name>.\n");
            return true;
        }
        char *pwd = NULL;
        if (sase_api_pm_get(shell->api, title, name, &pwd) && pwd) {
            printf("Password:\n%s\n", pwd);
            free(pwd);
        } else {
            printf("Get failed.\n");
        }
    } else if (strcmp(sub, "del") == 0 || strcmp(sub, "delete") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        const char *name = find_option(argv, argc, "-n", "--name");
        if (!title || !name) {
            printf("pm del requires -t <Title> -n <Name>.\n");
            return true;
        }
        if (sase_api_pm_delete(shell->api, title, name)) {
            printf("Deleted.\n");
        } else {
            printf("Delete failed.\n");
        }
    } else {
        print_usage_pm();
    }
    return true;
}

static void print_usage_otp(void) {
    printf("OTP commands:\n");
    printf("  otp list\n");
    printf("  otp get -t <Title> -n <Name>\n");
    printf("  otp add --len <6..8> --ts <5..90> -t <Title> -n <Name> --secret \"AA BB ...\"\n");
    printf("  otp del -t <Title> -n <Name>\n");
}

static bool cmd_otp(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        print_usage_otp();
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    const char *sub = argv[1];
    if (strcmp(sub, "list") == 0) {
        SaseOtpList list;
        if (sase_api_otp_list(shell->api, &list)) {
            printf("Last Access Time / Type / Title / Name\n");
            for (size_t i = 0; i < list.count; ++i) {
                time_t ts = list.items[i].ts;
                char buf[64];
                struct tm tmv;
                localtime_r(&ts, &tmv);
                strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
                const char *typ = (list.items[i].typ == 0x01) ? "TOTP" : "UNSUPPORTED";
                printf("%s / %s / %s / %s\n", buf, typ, list.items[i].title, list.items[i].name);
            }
            sase_otp_list_free(&list);
        } else {
            printf("Failed to list OTP entries.\n");
        }
    } else if (strcmp(sub, "get") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        const char *name = find_option(argv, argc, "-n", "--name");
        if (!title || !name) {
            printf("otp get requires -t <Title> -n <Name>.\n");
            return true;
        }
        char *code = NULL;
        if (sase_api_otp_get(shell->api, title, name, &code) && code) {
            printf("TOTP:\n%s\n", code);
            free(code);
        } else {
            printf("Get failed.\n");
        }
    } else if (strcmp(sub, "add") == 0) {
        const char *len_opt = find_option(argv, argc, "--len", NULL);
        const char *ts_opt = find_option(argv, argc, "--ts", "--timestep");
        const char *title = find_option(argv, argc, "-t", "--title");
        const char *name = find_option(argv, argc, "-n", "--name");
        const char *secret = find_option(argv, argc, "--secret", "-s");
        if (!len_opt || !ts_opt || !title || !name || !secret) {
            printf("otp add requires --len, --ts, -t, -n, --secret.\n");
            return true;
        }
        uint8_t digits = (uint8_t)atoi(len_opt);
        uint8_t step = (uint8_t)atoi(ts_opt);
        uint8_t *secret_buf = NULL;
        size_t secret_len = 0;
        if (!parse_hex_buffer(secret, &secret_buf, &secret_len)) {
            printf("Invalid secret hex.\n");
            return true;
        }
        bool ok = sase_api_otp_add(shell->api, digits, step, title, name, secret_buf, secret_len);
        free(secret_buf);
        printf(ok ? "Added.\n" : "Add failed.\n");
    } else if (strcmp(sub, "del") == 0 || strcmp(sub, "delete") == 0) {
        const char *title = find_option(argv, argc, "-t", "--title");
        const char *name = find_option(argv, argc, "-n", "--name");
        if (!title || !name) {
            printf("otp del requires -t <Title> -n <Name>.\n");
            return true;
        }
        printf(sase_api_otp_delete(shell->api, title, name) ? "Deleted.\n" : "Delete failed.\n");
    } else {
        print_usage_otp();
    }
    return true;
}

static void print_usage_byo(void) {
    printf("BYO commands:\n");
    printf("  byo status\n  byo gen --idx <0..7> --pub <Hex64>\n  byo del --idx <0..7>\n");
    printf("  byo set-iv --iv <Hex16>\n  byo enc --idx <0..7> --pt <Hex32>\n");
    printf("  byo dec --idx <0..7> --ct <Hex32>\n  byo get-key --seed <ASCII>\n");
    printf("  byo edge-enc --pt <Hex32>\n  byo edge-dec --ct <Hex32>\n");
    printf("  byo secret-status\n  byo save --idx <0..3> --data <Hex>\n  byo read --idx <0..3>\n  byo del-secret --idx <0..3>\n");
    printf("  byo pair-init\n  byo pair --idx <0..7> --peer <Hex64>\n");
    printf("  byo sign-status\n  byo sign-gen --idx <0..7>\n  byo sign-del --idx <0..7>\n");
    printf("  byo sign --idx <0..7> --msg <Hex32>\n  byo verify --idx <0..7> --msg <Hex32> --sig <Hex64>\n");
    printf("  byo get-verify-key --idx <0..7>\n");
    printf("  byo mldsa-status\n  byo mldsa-gen --idx <0..7>\n  byo mldsa-del --idx <0..7>\n");
    printf("  byo mldsa-sign --idx <0..7> (--digest <Hex32>|--digest-file <FILE>) --out <FILE> [--force]\n");
    printf("  byo mldsa-public --idx <0..7> --out <FILE> [--force]\n");
    printf("  byo mlkem-status\n  byo mlkem-encap --idx <0..7> --peer-public <FILE> --out <FILE> [--force]\n");
    printf("  byo mlkem-del --idx <0..7>\n  byo mlkem-pair-init --out <FILE> [--force]\n");
    printf("  byo mlkem-pair-final --idx <0..7> --ciphertext <FILE>\n");
}

static void print_bitmap(uint8_t bits, int count) {
    for (int i = 0; i < count; ++i) {
        printf("%d:%c ", i, (bits & (1u << i)) ? 'Y' : '-');
    }
    printf("\n");
}

static bool cmd_byo(SaseShell *shell, char **argv, size_t argc) {
    if (argc < 2) {
        print_usage_byo();
        return true;
    }
    if (!require_connection(shell)) {
        return true;
    }
    const char *sub = argv[1];
    if (strcmp(sub, "status") == 0) {
        uint8_t bitmap = 0;
        if (sase_api_byo_key_status(shell->api, &bitmap)) {
            print_bitmap(bitmap, 8);
        } else {
            printf("Failed to read status.\n");
        }
    } else if (strcmp(sub, "gen") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        char *pub_opt = collect_option_values(argv, argc, "--pub", "-H");
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !pub_opt) {
            printf("Usage: byo gen --idx <0..7> --pub <Hex64>\n");
            free(pub_opt);
            return true;
        }
        uint8_t *host = NULL;
        size_t host_len = 0;
        if (!parse_hex_buffer(pub_opt, &host, &host_len) || host_len != 64) {
            printf("Host pub key must be 64 bytes hex.\n");
            free(host);
            free(pub_opt);
            return true;
        }
        free(pub_opt);
        uint8_t dongle[64];
        bool ok = sase_api_byo_generate_shared(shell->api, idx, host, dongle);
        free(host);
        if (ok) {
            char *hex = bytes_to_hex(dongle, 64, true);
            printf("Dongle pub key:\n%s\n", hex ? hex : "");
            free(hex);
        } else {
            printf("Generate shared key failed.\n");
        }
    } else if (strcmp(sub, "del") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7)) {
            printf("Usage: byo del --idx <0..7>\n");
            return true;
        }
        printf(sase_api_byo_delete_shared(shell->api, idx) ? "Deleted.\n" : "Delete failed.\n");
    } else if (strcmp(sub, "set-iv") == 0) {
        char *iv_opt = collect_option_values(argv, argc, "--iv", NULL);
        uint8_t *iv = NULL;
        size_t iv_len = 0;
        if (!iv_opt || !parse_hex_buffer(iv_opt, &iv, &iv_len) || iv_len != 16) {
            printf("byo set-iv requires --iv <Hex16>.\n");
            free(iv);
            free(iv_opt);
            return true;
        }
        printf(sase_api_byo_set_iv(shell->api, iv) ? "IV set.\n" : "Set IV failed.\n");
        free(iv);
        free(iv_opt);
    } else if (strcmp(sub, "enc") == 0 || strcmp(sub, "dec") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        char *val_opt = NULL;
        bool decrypt = (strcmp(sub, "dec") == 0);
        val_opt = decrypt ? collect_option_values(argv, argc, "--ct", "--ciphertext")
                          : collect_option_values(argv, argc, "--pt", "--plaintext");
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !val_opt) {
            printf("Usage: byo %s --idx <0..7> --%s <Hex32>\n", sub, decrypt ? "ct" : "pt");
            free(val_opt);
            return true;
        }
        uint8_t *buf = NULL;
        size_t buf_len = 0;
        if (!parse_hex_buffer(val_opt, &buf, &buf_len) || buf_len != 32) {
            printf("Input must be 32 bytes hex.\n");
            free(buf);
            free(val_opt);
            return true;
        }
        free(val_opt);
        uint8_t *out = NULL;
        size_t out_len = 0;
        bool ok = decrypt ? sase_api_byo_decrypt(shell->api, idx, buf, buf_len, &out, &out_len)
                          : sase_api_byo_encrypt(shell->api, idx, buf, buf_len, &out, &out_len);
        free(buf);
        if (ok) {
            remember_hex(decrypt ? &shell->last_plaintext : &shell->last_ciphertext, out, out_len);
            char *hex = bytes_to_hex(out, out_len, true);
            printf("%s:\n%s\n", decrypt ? "Plaintext" : "Ciphertext", hex ? hex : "");
            free(hex);
        } else {
            printf("%s failed.\n", decrypt ? "Decrypt" : "Encrypt");
        }
        free(out);
    } else if (strcmp(sub, "get-key") == 0) {
        const char *seed = find_option(argv, argc, "--seed", NULL);
        if (!seed) {
            printf("Usage: byo get-key --seed <ASCII>\n");
            return true;
        }
        uint8_t seed_buf[32];
        memset(seed_buf, 0, sizeof(seed_buf));
        size_t len = strlen(seed);
        memcpy(seed_buf, seed, len > 32 ? 32 : len);
        uint8_t key[32];
        if (sase_api_byo_get_key_from_seed(shell->api, seed_buf, key)) {
            char *hex = bytes_to_hex(key, 32, true);
            printf("Key:\n%s\n", hex ? hex : "");
            free(hex);
        } else {
            printf("Get key failed.\n");
        }
    } else if (strcmp(sub, "edge-enc") == 0 || strcmp(sub, "edge-dec") == 0) {
        char *val_opt = NULL;
        bool decrypt = (strcmp(sub, "edge-dec") == 0);
        val_opt = decrypt ? collect_option_values(argv, argc, "--ct", "--ciphertext")
                          : collect_option_values(argv, argc, "--pt", "--plaintext");
        uint8_t *buf = NULL;
        size_t buf_len = 0;
        if (!val_opt || !parse_hex_buffer(val_opt, &buf, &buf_len) || buf_len != 32) {
            printf("Input must be 32 bytes hex.\n");
            free(buf);
            free(val_opt);
            return true;
        }
        free(val_opt);
        uint8_t out[32];
        bool ok = decrypt ? sase_api_byo_edge_decrypt(shell->api, buf, out) : sase_api_byo_edge_encrypt(shell->api, buf, out);
        free(buf);
        if (ok) {
            remember_hex(decrypt ? &shell->last_plaintext : &shell->last_ciphertext, out, sizeof(out));
            char *hex = bytes_to_hex(out, 32, true);
            printf("%s:\n%s\n", decrypt ? "Plaintext" : "Ciphertext", hex ? hex : "");
            free(hex);
        } else {
            printf("%s failed.\n", decrypt ? "Edge decrypt" : "Edge encrypt");
        }
    } else if (strcmp(sub, "secret-status") == 0) {
        uint8_t bitmap = 0;
        if (sase_api_byo_secret_status(shell->api, &bitmap)) {
            print_bitmap(bitmap, 4);
        } else {
            printf("Failed to read secret status.\n");
        }
    } else if (strcmp(sub, "save") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        char *data_opt = collect_option_values(argv, argc, "--data", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 3) || !data_opt) {
            printf("Usage: byo save --idx <0..3> --data <Hex>\n");
            free(data_opt);
            return true;
        }
        uint8_t *buf = NULL;
        size_t buf_len = 0;
        if (!parse_hex_buffer(data_opt, &buf, &buf_len) || buf_len == 0 || buf_len > 250) {
            printf("Data must be 1..250 bytes hex.\n");
            free(buf);
            free(data_opt);
            return true;
        }
        free(data_opt);
        printf(sase_api_byo_save_secret(shell->api, idx, buf, buf_len) ? "Saved.\n" : "Save failed.\n");
        free(buf);
    } else if (strcmp(sub, "read") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 3)) {
            printf("Usage: byo read --idx <0..3>\n");
            return true;
        }
        uint8_t *data = NULL;
        size_t len = 0;
        if (sase_api_byo_read_secret(shell->api, idx, &data, &len)) {
            char *hex = bytes_to_hex(data, len, true);
            printf("Secret:\n%s\n", hex ? hex : "");
            free(hex);
        } else {
            printf("Read failed.\n");
        }
        free(data);
    } else if (strcmp(sub, "del-secret") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 3)) {
            printf("Usage: byo del-secret --idx <0..3>\n");
            return true;
        }
        printf(sase_api_byo_delete_secret(shell->api, idx) ? "Deleted.\n" : "Delete failed.\n");
    } else if (strcmp(sub, "pair-init") == 0) {
        uint8_t pub[64];
        if (sase_api_byo_pairing_init(shell->api, pub)) {
            char *hex = bytes_to_hex(pub, 64, true);
            printf("Dongle pub key:\n%s\n", hex ? hex : "");
            free(hex);
        } else {
            printf("Pair init failed.\n");
        }
    } else if (strcmp(sub, "pair") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        char *peer_opt = collect_option_values(argv, argc, "--peer", NULL);
        uint8_t idx = 0;
        uint8_t *peer = NULL;
        size_t peer_len = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !peer_opt || !parse_hex_buffer(peer_opt, &peer, &peer_len) || peer_len != 64) {
            printf("Usage: byo pair --idx <0..7> --peer <Hex64>\n");
            free(peer);
            free(peer_opt);
            return true;
        }
        free(peer_opt);
        printf(sase_api_byo_pairing(shell->api, idx, peer) ? "Paired.\n" : "Pair failed.\n");
        free(peer);
    } else if (strcmp(sub, "sign-status") == 0) {
        uint8_t bitmap = 0;
        if (sase_api_byo_signkey_status(shell->api, &bitmap)) {
            print_bitmap(bitmap, 8);
        } else {
            printf("Failed to read sign status.\n");
        }
    } else if (strcmp(sub, "sign-gen") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7)) {
            printf("Usage: byo sign-gen --idx <0..7>\n");
            return true;
        }
        printf(sase_api_byo_generate_signkey(shell->api, idx) ? "Signing key generated.\n" : "Generate failed.\n");
    } else if (strcmp(sub, "sign-del") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7)) {
            printf("Usage: byo sign-del --idx <0..7>\n");
            return true;
        }
        printf(sase_api_byo_delete_signkey(shell->api, idx) ? "Signing key deleted.\n" : "Delete failed.\n");
    } else if (strcmp(sub, "sign") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        char *msg_opt = collect_option_values(argv, argc, "--msg", "--message");
        uint8_t idx = 0;
        uint8_t *msg = NULL;
        size_t msg_len = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !msg_opt || !parse_hex_buffer(msg_opt, &msg, &msg_len) || msg_len != 32) {
            printf("Usage: byo sign --idx <0..7> --msg <Hex32>\n");
            free(msg);
            free(msg_opt);
            return true;
        }
        free(msg_opt);
        uint8_t sig[64];
        bool ok = sase_api_byo_sign(shell->api, idx, msg, sig);
        free(msg);
        if (ok) {
            remember_hex(&shell->last_signature, sig, sizeof(sig));
            char *hex = bytes_to_hex(sig, 64, true);
            printf("Signature:\n%s\n", hex ? hex : "");
            free(hex);
        } else {
            printf("Sign failed.\n");
        }
    } else if (strcmp(sub, "verify") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        char *msg_opt = collect_option_values(argv, argc, "--msg", "--message");
        char *sig_opt = collect_option_values(argv, argc, "--sig", "--signature");
        uint8_t idx = 0;
        uint8_t *msg = NULL;
        uint8_t *sig = NULL;
        size_t msg_len = 0, sig_len = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !msg_opt || !sig_opt || !parse_hex_buffer(msg_opt, &msg, &msg_len) || msg_len != 32 ||
            !parse_hex_buffer(sig_opt, &sig, &sig_len) || sig_len != 64) {
            printf("Usage: byo verify --idx <0..7> --msg <Hex32> --sig <Hex64>\n");
            free(msg);
            free(sig);
            free(msg_opt);
            free(sig_opt);
            return true;
        }
        free(msg_opt);
        free(sig_opt);
        bool verified = false;
        bool ok = sase_api_byo_verify(shell->api, idx, msg, sig, &verified);
        free(msg);
        free(sig);
        if (ok) {
            printf(verified ? "Verify PASS.\n" : "Verify FAIL.\n");
        } else {
            printf("Verify failed.\n");
        }
    } else if (strcmp(sub, "get-verify-key") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7)) {
            printf("Usage: byo get-verify-key --idx <0..7>\n");
            return true;
        }
        uint8_t pub[64];
        if (sase_api_byo_get_verify_key(shell->api, idx, pub)) {
            char *hex = bytes_to_hex(pub, 64, true);
            printf("Verify key:\n%s\n", hex ? hex : "");
            free(hex);
        } else {
            printf("Get verify key failed.\n");
        }
    } else if (strcmp(sub, "mldsa-status") == 0) {
        uint8_t bitmap = 0;
        if (sase_api_byo_mldsa_key_status(shell->api, &bitmap)) {
            print_bitmap(bitmap, 8);
        } else {
            printf("Failed to read ML-DSA key status.\n");
        }
    } else if (strcmp(sub, "mldsa-gen") == 0 || strcmp(sub, "mldsa-del") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7)) {
            printf("Usage: byo %s --idx <0..7>\n", sub);
            return true;
        }
        bool generating = strcmp(sub, "mldsa-gen") == 0;
        bool ok = generating ? sase_api_byo_mldsa_generate_key(shell->api, idx)
                             : sase_api_byo_mldsa_delete_key(shell->api, idx);
        fputs(ok ? (generating ? "ML-DSA-65 key generated.\n" : "ML-DSA-65 key deleted.\n")
                 : (generating ? "ML-DSA-65 key generation failed.\n" : "ML-DSA-65 key deletion failed.\n"),
              stdout);
    } else if (strcmp(sub, "mldsa-sign") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        const char *digest_file = find_path_option(argv, argc, "--digest-file", NULL);
        const char *out_path = find_path_option(argv, argc, "--out", "-o");
        char *digest_opt = collect_option_values(argv, argc, "--digest", "--msg");
        uint8_t idx = 0;
        uint8_t digest[32];
        uint8_t *parsed = NULL;
        size_t parsed_len = 0;
        bool digest_ok = false;
        if (digest_file && !digest_opt) {
            digest_ok = read_exact_file(digest_file, digest, sizeof(digest));
        } else if (digest_opt && !digest_file && parse_hex_buffer(digest_opt, &parsed, &parsed_len) && parsed_len == sizeof(digest)) {
            memcpy(digest, parsed, sizeof(digest));
            digest_ok = true;
        }
        free(parsed);
        free(digest_opt);
        if (!parse_u8(idx_opt, &idx, 0, 7) || !digest_ok || !out_path) {
            printf("Usage: byo mldsa-sign --idx <0..7> (--digest <Hex32>|--digest-file <FILE>) --out <FILE> [--force]\n");
            return true;
        }
        bool force = has_flag(argv, argc, "--force");
        if (!output_path_available(out_path, force)) {
            return true;
        }
        uint8_t *signature = malloc(SASE_MLDSA65_SIGNATURE_SIZE);
        if (!signature) {
            printf("Unable to allocate signature buffer.\n");
            return true;
        }
        bool ok = sase_api_byo_mldsa_sign(shell->api, idx, digest, signature);
        if (ok) {
            ok = write_output_file(out_path, signature, SASE_MLDSA65_SIGNATURE_SIZE, force);
        }
        free(signature);
        if (!ok) {
            printf("ML-DSA-65 signing failed.\n");
        }
    } else if (strcmp(sub, "mldsa-public") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        const char *out_path = find_path_option(argv, argc, "--out", "-o");
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !out_path) {
            printf("Usage: byo mldsa-public --idx <0..7> --out <FILE> [--force]\n");
            return true;
        }
        bool force = has_flag(argv, argc, "--force");
        if (!output_path_available(out_path, force)) {
            return true;
        }
        uint8_t *public_key = malloc(SASE_MLDSA65_PUBLIC_KEY_SIZE);
        if (!public_key) {
            printf("Unable to allocate public-key buffer.\n");
            return true;
        }
        bool ok = sase_api_byo_mldsa_get_public_key(shell->api, idx, public_key);
        if (ok) {
            ok = write_output_file(out_path, public_key, SASE_MLDSA65_PUBLIC_KEY_SIZE, force);
        }
        free(public_key);
        if (!ok) {
            printf("ML-DSA-65 public-key export failed.\n");
        }
    } else if (strcmp(sub, "mlkem-status") == 0) {
        uint8_t bitmap = 0;
        if (sase_api_byo_mlkem_key_status(shell->api, &bitmap)) {
            print_bitmap(bitmap, 8);
        } else {
            printf("Failed to read ML-KEM key status.\n");
        }
    } else if (strcmp(sub, "mlkem-encap") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        const char *peer_path = find_path_option(argv, argc, "--peer-public", NULL);
        const char *out_path = find_path_option(argv, argc, "--out", "-o");
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !peer_path || !out_path) {
            printf("Usage: byo mlkem-encap --idx <0..7> --peer-public <FILE> --out <FILE> [--force]\n");
            return true;
        }
        bool force = has_flag(argv, argc, "--force");
        if (!output_path_available(out_path, force)) {
            return true;
        }
        uint8_t *peer_key = malloc(SASE_MLKEM768_PUBLIC_KEY_SIZE);
        uint8_t *ciphertext = malloc(SASE_MLKEM768_CIPHERTEXT_SIZE);
        if (!peer_key || !ciphertext) {
            printf("Unable to allocate ML-KEM buffers.\n");
            free(peer_key);
            free(ciphertext);
            return true;
        }
        bool ok = read_exact_file(peer_path, peer_key, SASE_MLKEM768_PUBLIC_KEY_SIZE) &&
                  sase_api_byo_mlkem_encapsulate(shell->api, idx, peer_key, ciphertext);
        if (ok) {
            ok = write_output_file(out_path, ciphertext, SASE_MLKEM768_CIPHERTEXT_SIZE, force);
        }
        free(peer_key);
        free(ciphertext);
        if (!ok) {
            printf("ML-KEM-768 encapsulation failed.\n");
        }
    } else if (strcmp(sub, "mlkem-del") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7)) {
            printf("Usage: byo mlkem-del --idx <0..7>\n");
            return true;
        }
        fputs(sase_api_byo_mlkem_delete_key(shell->api, idx) ? "ML-KEM shared key deleted.\n"
                                                             : "ML-KEM shared-key deletion failed.\n",
              stdout);
    } else if (strcmp(sub, "mlkem-pair-init") == 0) {
        const char *out_path = find_path_option(argv, argc, "--out", "-o");
        if (!out_path) {
            printf("Usage: byo mlkem-pair-init --out <FILE> [--force]\n");
            return true;
        }
        bool force = has_flag(argv, argc, "--force");
        if (!output_path_available(out_path, force)) {
            return true;
        }
        uint8_t *public_key = malloc(SASE_MLKEM768_PUBLIC_KEY_SIZE);
        if (!public_key) {
            printf("Unable to allocate ML-KEM public-key buffer.\n");
            return true;
        }
        bool ok = sase_api_byo_mlkem_pairing_init(shell->api, public_key);
        if (ok) {
            ok = write_output_file(out_path, public_key, SASE_MLKEM768_PUBLIC_KEY_SIZE, force);
        }
        free(public_key);
        if (ok) {
            printf("Pairing state is live; run mlkem-pair-final in this same activated session.\n");
        } else {
            printf("ML-KEM-768 pairing initialization failed.\n");
        }
    } else if (strcmp(sub, "mlkem-pair-final") == 0) {
        const char *idx_opt = find_option(argv, argc, "--idx", NULL);
        const char *cipher_path = find_path_option(argv, argc, "--ciphertext", NULL);
        uint8_t idx = 0;
        if (!parse_u8(idx_opt, &idx, 0, 7) || !cipher_path) {
            printf("Usage: byo mlkem-pair-final --idx <0..7> --ciphertext <FILE>\n");
            return true;
        }
        uint8_t *ciphertext = malloc(SASE_MLKEM768_CIPHERTEXT_SIZE);
        if (!ciphertext) {
            printf("Unable to allocate ML-KEM ciphertext buffer.\n");
            return true;
        }
        bool ok = read_exact_file(cipher_path, ciphertext, SASE_MLKEM768_CIPHERTEXT_SIZE) &&
                  sase_api_byo_mlkem_pairing_final(shell->api, idx, ciphertext);
        free(ciphertext);
        fputs(ok ? "ML-KEM-768 pairing complete.\n" : "ML-KEM-768 pairing finalization failed.\n", stdout);
    } else {
        print_usage_byo();
    }
    return true;
}

static bool cmd_trng(SaseShell *shell, char **argv, size_t argc) {
    (void)argv;
    (void)argc;
    if (!require_connection(shell)) {
        return true;
    }
    uint8_t buf[32];
    if (sase_api_trng(shell->api, buf, sizeof(buf))) {
        char *hex = bytes_to_hex(buf, sizeof(buf), true);
        printf("32 Bytes TRNG:\n%s\n", hex ? hex : "");
        free(hex);
    } else {
        printf("Failed to generate TRNG.\n");
    }
    return true;
}

static bool cmd_help(SaseShell *shell, char **argv, size_t argc) {
    (void)shell;
    (void)argv;
    (void)argc;
    printf("Commands:\n");
    printf("  ports | open [--force] [--no-lock] <PORT> [BAUD] | info | trng | raw <HEX> | secure\n");
    printf("  check-mode | change-mode <MODE> | is-activated\n");
    printf("  pin-status | set-pin <PIN> | change-pin <OLD> <NEW> | activate <PIN> | deactivate\n");
    printf("  reset-app | reset-all [--skip <MODE> ...] | verbose on|off | clear\n");
    printf("  akm ... | pm ... | otp ... | byo ...\n");
    printf("  help | quit\n");
    printf("Modes: API Key Manager | Password Manager | OTP Manager | BYO App | akm | pm | otp | byo\n");
    return true;
}

static bool handle_command(SaseShell *shell, char **argv, size_t argc) {
    if (argc == 0) {
        return true;
    }
    const char *cmd = argv[0];
    if (strcmp(cmd, "open") == 0) {
        return cmd_open(shell, argv, argc);
    } else if (strcmp(cmd, "ports") == 0) {
        return cmd_ports(shell, argv, argc);
    } else if (strcmp(cmd, "info") == 0) {
        return cmd_info(shell, argv, argc);
    } else if (strcmp(cmd, "trng") == 0) {
        return cmd_trng(shell, argv, argc);
    } else if (strcmp(cmd, "secure") == 0) {
        return cmd_secure(shell, argv, argc);
    } else if (strcmp(cmd, "check-mode") == 0 || strcmp(cmd, "checkmode") == 0) {
        return cmd_check_mode(shell, argv, argc);
    } else if (strcmp(cmd, "change-mode") == 0 || strcmp(cmd, "changemode") == 0 || strcmp(cmd, "mode") == 0) {
        return cmd_change_mode(shell, argv, argc);
    } else if (strcmp(cmd, "pin-status") == 0) {
        return cmd_pin_status(shell, argv, argc);
    } else if (strcmp(cmd, "set-pin") == 0) {
        return cmd_set_pin(shell, argv, argc);
    } else if (strcmp(cmd, "change-pin") == 0 || strcmp(cmd, "changepin") == 0) {
        return cmd_change_pin_cmd(shell, argv, argc);
    } else if (strcmp(cmd, "is-activated") == 0) {
        return cmd_is_activated(shell, argv, argc);
    } else if (strcmp(cmd, "activate") == 0) {
        return cmd_activate(shell, argv, argc);
    } else if (strcmp(cmd, "deactivate") == 0) {
        return cmd_deactivate(shell, argv, argc);
    } else if (strcmp(cmd, "reset-app") == 0 || strcmp(cmd, "reset") == 0) {
        return cmd_reset_app(shell, argv, argc);
    } else if (strcmp(cmd, "reset-all") == 0) {
        return cmd_reset_all(shell, argv, argc);
    } else if (strcmp(cmd, "raw") == 0) {
        return cmd_raw(shell, argv, argc);
    } else if (strcmp(cmd, "verbose") == 0) {
        return cmd_verbose(shell, argv, argc);
    } else if (strcmp(cmd, "clear") == 0 || strcmp(cmd, "cls") == 0) {
        return cmd_clear(shell, argv, argc);
    } else if (strcmp(cmd, "akm") == 0) {
        return cmd_akm(shell, argv, argc);
    } else if (strcmp(cmd, "pm") == 0) {
        return cmd_pm(shell, argv, argc);
    } else if (strcmp(cmd, "otp") == 0) {
        return cmd_otp(shell, argv, argc);
    } else if (strcmp(cmd, "byo") == 0) {
        return cmd_byo(shell, argv, argc);
    } else if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        return cmd_help(shell, argv, argc);
    }
    printf("Unknown command. Type 'help'.\n");
    return true;
}
