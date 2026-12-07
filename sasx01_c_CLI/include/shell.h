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

#ifndef SASE_SHELL_H
#define SASE_SHELL_H

#include <stdbool.h>

#include "sase_api.h"

typedef struct SaseShell SaseShell;

SaseShell *sase_shell_create(SaseApi *api, bool verbose);
void sase_shell_destroy(SaseShell *shell);
void sase_shell_print_help(void);
bool sase_shell_run_line(SaseShell *shell, const char *line);
bool sase_shell_run_command_file(SaseShell *shell, const char *path);
bool sase_shell_auto_connect(SaseShell *shell, const char *port, int baudrate, double timeout);
void sase_shell_set_verbose(SaseShell *shell, bool enabled);
bool sase_shell_is_verbose(const SaseShell *shell);

#endif  // SASE_SHELL_H
