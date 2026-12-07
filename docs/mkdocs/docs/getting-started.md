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

# Getting Started

## Package Layout

- `sasx01_c_CLI/`: standalone C CLI package
- `sasx01_py_CLI/`: standalone Python CLI package
- `docs/mkdocs/`: shared documentation site

## One-Line Launchers

Both current packages ship with a root-level launcher so they can be called from another script without first changing directory.

### C

```bash
/absolute/path/to/sasx01_c_CLI/sasx01_c_cli --port /dev/ttyACM0 --cmd "info"
```

### Python

```bash
/absolute/path/to/sasx01_py_CLI/sasx01_py_cli --port /dev/ttyACM0 --cmd "info"
```

## Default Serial Settings

The current C and Python CLIs both default to:

- baud rate: `921600`
- timeout: `0.5` seconds

## First Interactive Session

!!! warning "Public secure channel"

    **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

If you are starting from a fresh shell and only want to prove the device is
reachable, this is the recommended first sequence:

```text
ports
open /dev/ttyACM0
info
secure
check-mode
```

What this gives you:

- `ports` helps you confirm the port name
- `open` proves the host can reach the device
- `info` proves the device is the expected SASX01 unit
- `secure` proves the encrypted transport can be established
- `check-mode` tells you which secure application you are about to use

After that, move into the application you need:

- `change-mode akm` for API-key storage
- `change-mode pm` for password storage
- `change-mode otp` for TOTP generation
- `change-mode byo` for shared-key, local encryption, secret storage, or signing flows

## Building The C CLI

```bash
cd sasx01_c_CLI
make host
```

Cross build:

```bash
make cross STAGING_DIR=/path/to/staging_dir BDIR=$PWD/build/target KDIR=/path/to/kernel/build
```

Notes:

- `BDIR` controls where artifacts go
- `build/current` points at the active `BDIR`
- the root launcher stays stable even if the actual built binary lives under `build/current/host/bin`

## Installing The Python CLI Dependencies

```bash
cd sasx01_py_CLI
make install
```

The Python launcher prefers `.venv/bin/python` when it exists and otherwise falls back to `python3`.

## Acceptance Tests

Each language includes its own acceptance runner and instructions under `tests/`:

- `sasx01_c_CLI/tests/README.md`
- `sasx01_py_CLI/tests/README.md`

**These suites erase all four CLI applications. Use a disposable test key.**
Follow the README for your chosen language, including dependencies, explicit
`--force` consent, and touch prompts.
