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

#ifndef SASE_UTIL_H
#define SASE_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

char *str_trim(char *s);
char *safe_strdup(const char *s);
bool parse_hex_string(const char *text, uint8_t *out, size_t *out_len, size_t max_len);
char *bytes_to_hex(const uint8_t *data, size_t len, bool spaced);
char **split_arguments(const char *line, size_t *argc);
void free_arguments(char **argv, size_t argc);
uint64_t now_millis(void);
char *join_path(const char *dir, const char *leaf);

#endif  // SASE_UTIL_H
