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

# Implementation Notes

## C CLI

Strengths:

- compiled native executable
- easy to drop into system scripts after build
- suitable where Python is not desired

Packaging notes:

- build first with `make host`
- root launcher stays stable at `sasx01_c_cli`
- actual host binary is built under `build/current/host/bin`

## Python CLI

Strengths:

- easier to inspect and extend quickly
- useful for debugging and rapid protocol iteration

Packaging notes:

- requires `requirements.txt`
- does not compile into a native binary by itself
- root launcher stays stable at `sasx01_py_cli`

## Planned WebSerial CLI

Expected constraint:

- it will not be callable directly from a terminal the way the C and Python launchers are

Expected parity rule:

- the browser UI and command entry model should still use the same command names and subcommand flags wherever WebSerial permits

Examples:

- `change-mode byo`
- `byo sign --idx 3 --msg ...`
- `otp add --len 6 --ts 30 -t Example -n alice --secret "..."`
