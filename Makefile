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
DOCS_ROOT := $(CURDIR)/docs/mkdocs

.PHONY: docs serve-docs build-c-cli setup-python-cli

docs:
	$(DOCS_ROOT)/build.sh

serve-docs:
	$(DOCS_ROOT)/serve.sh

build-c-cli:
	./sasx01_c_CLI/build_c_cli.sh

setup-python-cli:
	./sasx01_py_CLI/setup_python_cli.sh
