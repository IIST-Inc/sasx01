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

# SASX01 CLI Family

This documentation covers the standalone SASX01 CLI deliverables as one product family.

Current release: `1.0.2`.

Current implementations:

- C CLI: native build for environments that need a compiled executable
- Python CLI: source-based distribution for environments where Python is acceptable
- Planned WebSerial CLI: browser-based implementation for environments where local serial access happens through WebSerial instead of a terminal

The main design rule is that the interactive command syntax must be shared across implementations whenever the runtime allows it.

That means:

- `info`, `secure`, `check-mode`, `change-mode`, `akm ...`, `pm ...`, `otp ...`, and `byo ...` keep the same names
- subcommand flags such as `--idx`, `--msg`, `--sig`, `--title`, `--name`, `--password`, and `--secret` keep the same names
- automation through command files uses the same command text and the same placeholders

This site is the common source of truth for:

- what each command does
- when you should use a command
- how customers can run a full acceptance pass without typing every command manually
- where implementations may differ because of packaging or platform limits

Recommended reading order:

- start with [Getting Started](getting-started.md) for first contact with the package
- read [Command Reference](command-reference.md) for the complete shared command language
- read [BYO Usage Guide](byo-guide.md) if your workflow involves pairing, local encryption, or signing

See [Firmware Compatibility](firmware-compatibility.md) for the supported firmware generations.
