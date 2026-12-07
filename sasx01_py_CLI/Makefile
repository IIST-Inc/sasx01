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

PYTHON ?= python3
VENV_DIR ?= .venv
PIP := $(VENV_DIR)/bin/pip
RUN_PYTHON ?= $(if $(wildcard $(VENV_DIR)/bin/python),$(VENV_DIR)/bin/python,$(PYTHON))
PORT ?=
BAUD ?= 921600
TIMEOUT ?= 0.5
CMD_FILE ?= cmds_list.txt
CMD ?= info
EXTRA_ARGS ?=

.PHONY: venv install bootstrap run run-all cmd test-all clean

venv:
	$(PYTHON) -m venv $(VENV_DIR)

install: venv
	$(PIP) install -r requirements.txt

bootstrap: install

run:
	./sasx01_py_cli $(if $(PORT),--port $(PORT),) --baud $(BAUD) --timeout $(TIMEOUT)

run-all:
	"$(RUN_PYTHON)" cli_cmd.py $(if $(PORT),--port "$(PORT)",) --baud $(BAUD) --timeout $(TIMEOUT) --cmd-file "$(CMD_FILE)" $(EXTRA_ARGS)

cmd:
	./sasx01_py_cli $(if $(PORT),--port $(PORT),) --baud $(BAUD) --timeout $(TIMEOUT) --cmd "$(CMD)"

test-all:
	"$(RUN_PYTHON)" tests/run_hardware_suite.py $(if $(PORT),--port "$(PORT)",) $(EXTRA_ARGS)

clean:
	rm -rf $(VENV_DIR) __pycache__ swsec_qtlike/__pycache__ swsec_qtlike/interface/__pycache__
