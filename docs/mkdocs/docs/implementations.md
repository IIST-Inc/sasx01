<!--
Copyright (c) 2026 IIST Inc. All rights reserved.

This software is the proprietary intellectual property of IIST Inc.

Access to this source code is granted only to authorized recipients under explicit agreement with IIST Inc.

You may:
- Use this software internally for evaluation and integration with IIST products

You may NOT:
- Copy, distribute, publish, or disclose this software to any third party
- Use this software for commercial purposes without a valid commercial license from IIST Inc.
- Modify or adapt this software for the purpose of creating competing products or services
- Use this software with non-IIST hardware or platforms

Any unauthorized use is strictly prohibited.

This software is provided "as is", without warranty of any kind.

Contact IIST Inc. for licensing and commercial use.
-->

# Choosing a CLI

Both implementations provide the same interactive command names and command-file syntax. Choose the runtime that fits your environment.

## C CLI

Use the C CLI when you need a native executable or prefer a runtime without Python.

- Run `sasx01_c_CLI/build_c_cli.sh`, or `make host` inside the C package.
- Build with a host compiler and OpenSSL development libraries.
- Launch with `sasx01_c_cli`; the launcher resolves the binary under `build/current/host/bin`.

## Python CLI

Use the Python CLI for Python-based scripts and integrations.

- Run `sasx01_py_CLI/setup_python_cli.sh` to create its environment and install dependencies.
- Dependencies are listed in `requirements.txt`.
- Launch with `sasx01_py_cli`, or run `python cli_cmd.py` with the prepared interpreter.

Each setup operates independently. See [Getting Started](getting-started.md) for connection examples.
