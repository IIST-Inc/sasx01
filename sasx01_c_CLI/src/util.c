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
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

char *str_trim(char *s) {
    if (!s) {
        return NULL;
    }
    while (isspace((unsigned char)*s)) {
        ++s;
    }
    if (*s == '\0') {
        return s;
    }
    char *end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) {
        *end-- = '\0';
    }
    return s;
}

char *safe_strdup(const char *s) {
    if (!s) {
        return NULL;
    }
    size_t len = strlen(s);
    char *dup = malloc(len + 1);
    if (!dup) {
        return NULL;
    }
    memcpy(dup, s, len + 1);
    return dup;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

bool parse_hex_string(const char *text, uint8_t *out, size_t *out_len, size_t max_len) {
    if (!text || !out) {
        return false;
    }
    size_t produced = 0;
    const char *p = text;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            ++p;
        }
        if (!*p) {
            break;
        }
        int hi = hex_value(*p++);
        if (hi < 0 || !*p) {
            return false;
        }
        int lo = hex_value(*p++);
        if (lo < 0) {
            return false;
        }
        if (produced >= max_len) {
            return false;
        }
        out[produced++] = (uint8_t)((hi << 4) | lo);
        while (*p && !isspace((unsigned char)*p)) {
            ++p;
        }
    }
    if (out_len) {
        *out_len = produced;
    }
    return produced > 0;
}

char *bytes_to_hex(const uint8_t *data, size_t len, bool spaced) {
    if (!data || !len) {
        return safe_strdup("");
    }
    size_t extra = spaced ? (len - 1) : 0;
    size_t needed = len * 2 + extra + 1;
    char *buf = malloc(needed);
    if (!buf) {
        return NULL;
    }
    char *p = buf;
    for (size_t i = 0; i < len; ++i) {
        if (i && spaced) {
            *p++ = ' ';
        }
        sprintf(p, "%02X", data[i]);
        p += 2;
    }
    *p = '\0';
    return buf;
}

char **split_arguments(const char *line, size_t *argc) {
    size_t count = 0;
    if (argc) {
        *argc = 0;
    }
    if (!line) {
        return NULL;
    }
    size_t capacity = 8;
    char **argv = calloc(capacity, sizeof(char *));
    if (!argv) {
        return NULL;
    }
    const char *p = line;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            ++p;
        }
        if (!*p) {
            break;
        }
        char quote = 0;
        if (*p == '"' || *p == '\'') {
            quote = *p++;
        }
        const char *start = p;
        size_t len = 0;
        while (*p) {
            if (quote) {
                if (*p == quote) {
                    break;
                }
            } else if (isspace((unsigned char)*p)) {
                break;
            }
            ++p;
            ++len;
        }
        char *token = malloc(len + 1);
        if (!token) {
            free_arguments(argv, count);
            return NULL;
        }
        memcpy(token, start, len);
        token[len] = '\0';
        if (*p && quote) {
            ++p;
        }
        if (count >= capacity) {
            capacity *= 2;
            char **tmp = realloc(argv, capacity * sizeof(char *));
            if (!tmp) {
                free(token);
                free_arguments(argv, count);
                return NULL;
            }
            argv = tmp;
        }
        argv[count++] = token;
    }
    if (argc) {
        *argc = count;
    }
    return argv;
}

void free_arguments(char **argv, size_t argc) {
    if (!argv) {
        return;
    }
    for (size_t i = 0; i < argc; ++i) {
        free(argv[i]);
    }
    free(argv);
}

uint64_t now_millis(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

char *join_path(const char *dir, const char *leaf) {
    if (!dir || !leaf) {
        return NULL;
    }
    size_t len1 = strlen(dir);
    size_t len2 = strlen(leaf);
    size_t need = len1 + len2 + 2;
    char *buf = malloc(need);
    if (!buf) {
        return NULL;
    }
    snprintf(buf, need, "%s/%s", dir, leaf);
    return buf;
}
