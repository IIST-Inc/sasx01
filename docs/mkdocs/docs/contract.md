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

# Command Usage

## C and Python

The C and Python CLIs use the same interactive command syntax.

## Interactive commands

The following commands are available:

- `ports`
- `open [--force] [--no-lock] <PORT> [BAUD]`
- `info`
- `trng`
- `secure`
- `check-mode`
- `change-mode <MODE>`
- `is-activated`
- `pin-status`
- `set-pin <PIN>`
- `change-pin <OLD> <NEW>`
- `activate <PIN>`
- `deactivate`
- `reset-app`
- `reset-all [--skip <MODE> ...]`
- `raw <HEX...>`
- `verbose on|off`
- `clear`
- `akm ...`
- `pm ...`
- `otp ...`
- `byo ...`

## Command files

Use the same command-file syntax with either implementation.

Shared placeholders:

- `{{LAST_CIPHERTEXT}}`
- `{{LAST_PLAINTEXT}}`
- `{{LAST_SIGNATURE}}`

## Runtime requirements

- Build the C CLI before use.
- Install Python and the packages in `requirements.txt` for the Python CLI.

See [Choosing a CLI](implementations.md) for setup options.
