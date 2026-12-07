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

# Behavior Contract

## Short Answer

The C and Python CLIs should expose the same interactive command syntax.

If one implementation gains or changes a command, the other implementations should be updated unless the runtime makes that impossible.

## Shared Interactive Contract

These commands are part of the common contract:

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

## Shared Automation Contract

The same command files should run on both current implementations.

Shared placeholders:

- `{{LAST_CIPHERTEXT}}`
- `{{LAST_PLAINTEXT}}`
- `{{LAST_SIGNATURE}}`

## Runtime-Specific Differences That Are Acceptable

These are acceptable implementation differences because they are packaging constraints, not command-language differences:

- C CLI must be compiled before use
- Python CLI depends on a Python runtime and packages from `requirements.txt`
- a future WebSerial CLI cannot be called directly from a terminal in the same way as C or Python

## Runtime-Specific Differences That Are Not Acceptable

These should be treated as bugs or incomplete parity:

- a shared command exists in one CLI but not the other
- a shared command uses different flag names
- a shared command file works in one CLI but not the other without a clear documented limitation
