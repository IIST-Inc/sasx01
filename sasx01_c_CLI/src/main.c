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
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sase_api.h"
#include "shell.h"
#include "util.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

struct CliCallbacks {
    SaseShell *shell;
};

static void log_callback(const uint8_t *data, size_t len, bool outgoing, void *ctx) {
    struct CliCallbacks *cb = ctx;
    bool verbose = cb && cb->shell ? sase_shell_is_verbose(cb->shell) : false;
    if (!verbose || !outgoing || len == 0) {
        return;
    }
    char *hex = bytes_to_hex(data, len, true);
    if (hex) {
        printf(">> %s\n", hex);
        free(hex);
    }
}

static void pkt_callback(PktStatus status, const uint8_t *data, size_t len, void *ctx) {
    struct CliCallbacks *cb = ctx;
    bool verbose = cb && cb->shell ? sase_shell_is_verbose(cb->shell) : false;
    if (!verbose) {
        return;
    }
    const char *label = NULL;
    switch (status) {
        case PKT_STATUS_PKT_IN:
            label = "PKT IN";
            break;
        case PKT_STATUS_PKT_OUT:
            label = "PKT OUT";
            break;
        case PKT_STATUS_PKT_IN_ACK:
            label = "PKT ACK";
            break;
        case PKT_STATUS_PKT_IN_NACK:
            label = "PKT NACK";
            break;
        case PKT_STATUS_ERROR:
            label = "ERROR";
            break;
        case PKT_STATUS_TIMEOUT:
            label = "TIMEOUT";
            break;
        default:
            break;
    }
    if (label) {
        char *hex = bytes_to_hex(data, len, true);
        printf("%s | %s\n", label, hex ? hex : "");
        free(hex);
    }
}

static char *find_first_port(void) {
    DIR *dir = opendir("/dev");
    if (!dir) {
        return NULL;
    }
    struct dirent *ent;
    char *result = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strncmp(ent->d_name, "ttyACM", 6) == 0 || strncmp(ent->d_name, "ttyUSB", 6) == 0) {
            char path[PATH_MAX];
            int written = snprintf(path, sizeof(path), "/dev/%s", ent->d_name);
            if (written < 0 || (size_t)written >= sizeof(path)) {
                continue;
            }
            result = safe_strdup(path);
            break;
        }
    }
    closedir(dir);
    return result;
}

static void usage(const char *prog) {
    printf("Usage: %s [--port PORT] [--baud BAUD] [--timeout SEC] [-v] [--cmd \"command\"] [--cmd-file FILE] [--no-auto]\n", prog);
}

int main(int argc, char **argv) {
    const char *port = NULL;
    int baud = 921600;
    double timeout = 0.5;
    bool verbose = false;
    bool no_auto = false;
    const char *cmd = NULL;
    const char *cmd_file = NULL;

    static const struct option opts[] = {
        {"port", required_argument, NULL, 'p'},
        {"baud", required_argument, NULL, 'b'},
        {"timeout", required_argument, NULL, 't'},
        {"verbose", no_argument, NULL, 'v'},
        {"cmd", required_argument, NULL, 'c'},
        {"cmd-file", required_argument, NULL, 'f'},
        {"no-auto", no_argument, NULL, 'n'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "p:b:t:vc:f:nh", opts, NULL)) != -1) {
        switch (opt) {
            case 'p':
                port = optarg;
                break;
            case 'b':
                baud = atoi(optarg);
                break;
            case 't':
                timeout = atof(optarg);
                break;
            case 'v':
                verbose = true;
                break;
            case 'c':
                cmd = optarg;
                break;
            case 'f':
                cmd_file = optarg;
                break;
            case 'n':
                no_auto = true;
                break;
            case 'h':
                usage(argv[0]);
                return 0;
            default:
                usage(argv[0]);
                return 1;
        }
    }

    if (cmd && cmd_file) {
        fprintf(stderr, "Use either --cmd or --cmd-file, not both.\n");
        return 1;
    }

    struct CliCallbacks cb_ctx = {.shell = NULL};
    SaseApiCallbacks api_cb = {.on_log = log_callback, .on_pkt = pkt_callback, .on_connected = NULL, .ctx = &cb_ctx};
    SaseApi *api = sase_api_create(&api_cb);
    if (!api) {
        fprintf(stderr, "Failed to initialize API.\n");
        return 1;
    }
    SaseShell *shell = sase_shell_create(api, verbose);
    if (!shell) {
        fprintf(stderr, "Failed to create shell.\n");
        sase_api_destroy(api);
        return 1;
    }
    cb_ctx.shell = shell;

    if (port) {
        sase_shell_auto_connect(shell, port, baud, timeout);
    } else if (!no_auto) {
        char *auto_port = find_first_port();
        if (auto_port) {
            printf("(auto) using %s\n", auto_port);
            sase_shell_auto_connect(shell, auto_port, baud, timeout);
            free(auto_port);
        } else {
            printf("(no ports) — use 'open <PORT>'.\n");
        }
    } else {
        printf("(no auto-open) use 'open <PORT>'.\n");
    }

    int rc = 0;
    if (cmd) {
        sase_shell_run_line(shell, cmd);
    } else if (cmd_file) {
        if (!sase_shell_run_command_file(shell, cmd_file)) {
            rc = 1;
        }
    } else {
        sase_shell_print_help();
        char *line = NULL;
        size_t cap = 0;
        while (1) {
            printf("> ");
            fflush(stdout);
            ssize_t read = getline(&line, &cap, stdin);
            if (read < 0) {
                printf("\n");
                break;
            }
            if (read > 0 && line[read - 1] == '\n') {
                line[read - 1] = '\0';
            }
            if (!sase_shell_run_line(shell, line)) {
                break;
            }
        }
        free(line);
    }

    sase_shell_destroy(shell);
    sase_api_destroy(api);
    return rc;
}
