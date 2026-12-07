# Copyright (c) 2026 IIST Inc. All rights reserved.
#
# This software is the proprietary intellectual property of IIST Inc.
#
# Access to this source code is granted only to authorized recipients under
# explicit agreement with IIST Inc.
#
# You may:
# - Use this software internally for evaluation and integration with IIST
#   products
#
# You may NOT:
# - Copy, distribute, publish, or disclose this software to any third party
# - Use this software for commercial purposes without a valid commercial
#   license from IIST Inc.
# - Modify or adapt this software for the purpose of creating competing
#   products or services
# - Use this software with non-IIST hardware or platforms
#
# Any unauthorized use is strictly prohibited.
#
# This software is provided "as is", without warranty of any kind.
#
# Contact IIST Inc. for licensing and commercial use.

HOST_OS_TAG ?= $(shell sh -c 'if [ -r /etc/os-release ]; then . /etc/os-release; printf "%s-%s" "$${ID:-linux}" "$${VERSION_ID:-unknown}"; else printf "linux"; fi' | tr -cs 'A-Za-z0-9._-' '_')
HOST_KERNEL_TAG ?= $(shell uname -r 2>/dev/null | tr -cs 'A-Za-z0-9._-' '_')
HOST_NODE_TAG ?= $(shell uname -n 2>/dev/null | tr -cs 'A-Za-z0-9._-' '_')
BUILD_TAG ?= $(HOST_OS_TAG)__$(HOST_KERNEL_TAG)__$(HOST_NODE_TAG)
BDIR ?= $(CURDIR)/build/$(BUILD_TAG)
CURRENT_LINK ?= $(CURDIR)/build/current
STAGING_DIR ?=
KDIR ?=
BUILD_DIR ?= $(BDIR)

CC ?= gcc
CPPFLAGS ?=
CFLAGS ?= -O2 -Wall -Wextra -pedantic -D_POSIX_C_SOURCE=200809L
LDFLAGS ?=
HOST_LDLIBS ?= -pthread -lcrypto -lm
TARGET_LDLIBS ?= -pthread -lcrypto -latomic -lm

PORT ?=
BAUD ?= 921600
TIMEOUT ?= 0.5
CMD_FILE ?= cmds_list.txt
CMD ?= info
EXTRA_ARGS ?=

TOP := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
PROJECT_INC := -I$(TOP)/include -I$(TOP)/src
.DEFAULT_GOAL := all

SRCS := \
	src/main.c \
	src/util.c \
	src/lockfile.c \
	src/serial_port.c \
	src/transceiver.c \
	src/api.c \
	src/shell.c

SRC_PATHS := $(addprefix $(TOP)/,$(SRCS))

HOST_BUILD_DIR ?= $(BDIR)/host
HOST_OBJDIR := $(HOST_BUILD_DIR)/obj
HOST_BINDIR := $(HOST_BUILD_DIR)/bin
HOST_TARGET := $(HOST_BINDIR)/sasx01_c_cli
HOST_OBJS := $(patsubst $(TOP)/src/%.c,$(HOST_OBJDIR)/%.o,$(SRC_PATHS))

TARGET_BUILD_DIR ?= $(BDIR)/cross
TARGET_OBJDIR := $(TARGET_BUILD_DIR)/obj
TARGET_BINDIR := $(TARGET_BUILD_DIR)/bin
TARGET_TARGET := $(TARGET_BINDIR)/sasx01_c_cli
TARGET_OBJS := $(patsubst $(TOP)/src/%.c,$(TARGET_OBJDIR)/%.o,$(SRC_PATHS))

TIEROS_TOOLCHAIN_DIR ?=
TIEROS_TARGET_DIR ?=
TIEROS_GCC ?=
TIEROS_SYSROOT ?=
TARGET_TOOLCHAIN_DIR ?= $(TIEROS_TOOLCHAIN_DIR)
TARGET_SYSROOT_DIR ?= $(TIEROS_TARGET_DIR)
TARGET_GCC ?= $(TIEROS_GCC)
TARGET_CC ?=
TARGET_SYSROOT ?= $(TIEROS_SYSROOT)
SYSROOT_FLAGS :=

ifneq ($(strip $(STAGING_DIR)),)
STAGING_INPUT := $(patsubst %/,%,$(abspath $(STAGING_DIR)))
RESOLVED_STAGING_DIR := $(STAGING_INPUT)

ifneq ($(filter toolchain-% target-%,$(notdir $(STAGING_INPUT))),)
RESOLVED_STAGING_DIR := $(patsubst %/,%,$(dir $(STAGING_INPUT)))
endif
ifneq ($(wildcard $(RESOLVED_STAGING_DIR)/toolchain-*),)
else ifneq ($(wildcard $(STAGING_INPUT)/staging_dir/toolchain-*),)
RESOLVED_STAGING_DIR := $(STAGING_INPUT)/staging_dir
endif

ifeq ($(strip $(TARGET_TOOLCHAIN_DIR)),)
TARGET_TOOLCHAIN_DIR := $(firstword $(sort $(wildcard $(RESOLVED_STAGING_DIR)/toolchain-*)))
endif
ifeq ($(strip $(TARGET_SYSROOT_DIR)),)
TARGET_SYSROOT_DIR := $(firstword $(sort $(wildcard $(RESOLVED_STAGING_DIR)/target-*)))
endif

ifeq ($(strip $(TARGET_TOOLCHAIN_DIR)),)
$(error STAGING_DIR=$(STAGING_DIR) did not resolve to a staging dir with toolchain-* under $(RESOLVED_STAGING_DIR))
endif
ifeq ($(strip $(TARGET_SYSROOT_DIR)),)
$(error STAGING_DIR=$(STAGING_DIR) did not resolve to a staging dir with target-* under $(RESOLVED_STAGING_DIR))
endif

ifeq ($(strip $(TARGET_GCC)),)
TARGET_GCC := $(firstword $(sort $(wildcard $(TARGET_TOOLCHAIN_DIR)/bin/*-gcc)))
endif
ifeq ($(strip $(TARGET_GCC)),)
$(error could not find a *-gcc cross compiler under $(TARGET_TOOLCHAIN_DIR)/bin)
endif

ifeq ($(strip $(TARGET_CC)),)
TARGET_CC := $(TARGET_GCC)
endif
ifeq ($(strip $(TARGET_SYSROOT)),)
TARGET_SYSROOT := $(TARGET_SYSROOT_DIR)
endif
SYSROOT_FLAGS := --sysroot=$(TARGET_SYSROOT)
endif

TIEROS_TOOLCHAIN_DIR := $(TARGET_TOOLCHAIN_DIR)
TIEROS_TARGET_DIR := $(TARGET_SYSROOT_DIR)
TIEROS_GCC := $(TARGET_GCC)
TIEROS_SYSROOT := $(TARGET_SYSROOT)

.PHONY: all host cross both run run-all cmd test-all print-host-config print-cross-config \
	print-summary refresh-current-link require-staging-dir show-config clean

all: host
	@$(MAKE) --no-print-directory print-summary

host: $(HOST_TARGET)
	@$(MAKE) --no-print-directory refresh-current-link

cross: require-staging-dir $(TARGET_TARGET)
	@$(MAKE) --no-print-directory refresh-current-link

both: host cross
	@$(MAKE) --no-print-directory print-summary

run: host
	$(TOP)/sasx01_c_cli $(if $(PORT),--port $(PORT),) --baud $(BAUD) --timeout $(TIMEOUT) $(EXTRA_ARGS)

run-all: host
	"$(HOST_TARGET)" $(if $(PORT),--port "$(PORT)",) --baud $(BAUD) --timeout $(TIMEOUT) --cmd-file "$(CMD_FILE)" $(EXTRA_ARGS)

cmd: host
	$(TOP)/sasx01_c_cli $(if $(PORT),--port $(PORT),) --baud $(BAUD) --timeout $(TIMEOUT) --cmd "$(CMD)" $(EXTRA_ARGS)

test-all: hardware-suite
	"$(HOST_BINDIR)/run_hardware_suite" $(if $(PORT),--port "$(PORT)",) $(EXTRA_ARGS)

print-host-config:
	@echo "BDIR=$(BDIR)"
	@echo "BUILD_DIR=$(BUILD_DIR)"
	@echo "CURRENT_LINK=$(CURRENT_LINK)"
	@echo "KDIR=$(KDIR)"
	@echo "Host artifacts:"
	@echo "  bin: $(HOST_TARGET)"

print-cross-config: require-staging-dir
	@echo "STAGING_DIR=$(STAGING_DIR)"
	@echo "BDIR=$(BDIR)"
	@echo "BUILD_DIR=$(BUILD_DIR)"
	@echo "CURRENT_LINK=$(CURRENT_LINK)"
	@echo "KDIR=$(KDIR)"
	@echo "TARGET_TOOLCHAIN_DIR=$(TARGET_TOOLCHAIN_DIR)"
	@echo "TARGET_SYSROOT=$(TARGET_SYSROOT)"
	@echo "TARGET_CC=$(TARGET_CC)"
	@echo "TIEROS_TOOLCHAIN_DIR=$(TIEROS_TOOLCHAIN_DIR)"
	@echo "TIEROS_TARGET_DIR=$(TIEROS_TARGET_DIR)"
	@echo "TIEROS_GCC=$(TIEROS_GCC)"
	@echo "TIEROS_SYSROOT=$(TIEROS_SYSROOT)"
	@echo "Cross artifacts:"
	@echo "  bin: $(TARGET_TARGET)"
	@echo "Note: KDIR is accepted for package-root compatibility; this CLI Makefile only builds user-space binaries."

show-config:
	@if [ -n "$(STAGING_DIR)" ]; then \
		$(MAKE) --no-print-directory print-cross-config; \
	else \
		$(MAKE) --no-print-directory print-host-config; \
	fi

print-summary:
	@echo ""
	@echo "sasx01_c_CLI build complete."
	@echo "Artifacts under BDIR=$(BDIR):"
	@echo "  current link: $(CURRENT_LINK) -> $(abspath $(BDIR))"
	@echo "  host bin:  $(HOST_TARGET)"
	@echo "  cross bin: $(TARGET_TARGET)"
	@echo "  launcher:  $(TOP)/sasx01_c_cli"

refresh-current-link:
	@mkdir -p $(dir $(CURRENT_LINK))
	@rm -rf $(CURRENT_LINK)
	@ln -sfn $(abspath $(BDIR)) $(CURRENT_LINK)

require-staging-dir:
	@if [ -z "$(STAGING_DIR)" ]; then \
		echo "Cross build requires STAGING_DIR=/absolute/path/to/staging_dir"; \
		exit 1; \
	fi

$(HOST_BINDIR) $(TARGET_BINDIR):
	@mkdir -p $@

$(HOST_OBJDIR)/%.o: $(TOP)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PROJECT_INC) -c $< -o $@

$(TARGET_OBJDIR)/%.o: $(TOP)/src/%.c
	@mkdir -p $(dir $@)
	$(TARGET_CC) $(CPPFLAGS) $(CFLAGS) $(PROJECT_INC) $(SYSROOT_FLAGS) \
		-I$(TARGET_SYSROOT)/usr/include -c $< -o $@

$(HOST_TARGET): $(HOST_OBJS) | $(HOST_BINDIR)
	$(CC) $^ -o $@ $(LDFLAGS) $(HOST_LDLIBS)

$(TARGET_TARGET): $(TARGET_OBJS) | $(TARGET_BINDIR)
	$(TARGET_CC) $^ -o $@ $(SYSROOT_FLAGS) $(LDFLAGS) \
		-L$(TARGET_SYSROOT)/usr/lib -L$(TARGET_SYSROOT)/lib $(TARGET_LDLIBS)

clean:
	rm -rf $(BDIR)
	rm -f $(CURRENT_LINK)

# Build only. Erasure requires explicitly launching the binary with --force.
.PHONY: hardware-suite
hardware-suite: $(HOST_BINDIR)/run_hardware_suite
	@$(MAKE) --no-print-directory refresh-current-link

$(HOST_BINDIR)/run_hardware_suite: $(TOP)/tests/run_hardware_suite.c $(filter-out $(HOST_OBJDIR)/main.o $(HOST_OBJDIR)/shell.o,$(HOST_OBJS)) | $(HOST_BINDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wno-deprecated-declarations $(PROJECT_INC) $^ -o $@ $(LDFLAGS) $(HOST_LDLIBS)
