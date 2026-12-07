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

# sasx01_c_CLI

Standalone C CLI for SASx01 devices.

This package supports:

- Interactive terminal use
- One-shot commands with `--cmd`
- Full end-to-end automation with `--cmd-file`
- Secure-channel operation through the built-in `secure` command
- Host and cross builds with SDK-style `STAGING_DIR` plus package-root `BDIR` and `KDIR`

`--cmd-file` keeps one live session open, so secure-session state and command-to-command placeholders are preserved.

## Public secure channel

> **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

## Contents

- `src/`, `include/`: native CLI implementation
- `Makefile`: package-root build and run helper
- `build_c_cli.sh`: one-command local host build
- `sasx01_c_cli`: stable launcher script
- `cmds_list.txt`: positive-path acceptance script
- `../docs/mkdocs/`: shared command reference and usage guide

## Build

Requirements:

- GCC or Clang with C11 support for host builds
- OpenSSL development headers and libraries
- A staging directory with `toolchain-*` and `target-*` for cross builds

Host build:

```bash
./build_c_cli.sh
```

Cross build:

```bash
make cross STAGING_DIR=/path/to/staging_dir BDIR=$PWD/build/target KDIR=/path/to/kernel/build
```

SDK-style explicit cross-toolchain overrides are accepted too:

```bash
make cross \
  STAGING_DIR=/path/to/staging_dir \
  TIEROS_TOOLCHAIN_DIR=/path/to/staging_dir/toolchain-... \
  TIEROS_TARGET_DIR=/path/to/staging_dir/target-... \
  TIEROS_GCC=/path/to/staging_dir/toolchain-.../bin/<triple>-gcc \
  TIEROS_SYSROOT=/path/to/staging_dir/target-...
```

Notes:

- `BDIR` controls where artifacts are written.
- `build/current` is refreshed to point at the active `BDIR`.
- `KDIR` is not required for this user-space CLI.
- `show-config` prints the resolved host or cross settings.

## One-Line Launch

The root launcher path is stable and does not depend on the current shell directory:

```bash
/absolute/path/to/sasx01_c_CLI/sasx01_c_cli --port /dev/ttyACM0 --cmd "info"
```

The launcher always resolves the latest host build through `build/current`.

Shared family documentation for C and Python CLIs lives under:

```bash
../docs/mkdocs/
```

The shared MkDocs tree is the single maintained command reference for this
package.

## Run

Interactive REPL:

```bash
./sasx01_c_cli --port /dev/ttyACM0
```

Persistent batch mode:

```bash
./sasx01_c_cli --port /dev/ttyACM0 --cmd-file cmds_list.txt
```

Hardware acceptance is implemented in this language under `tests/`.
See [tests/README.md](tests/README.md) for build/run commands and prerequisites.
**The suite erases all four CLI applications; use a disposable key.**

Makefile shortcuts:

```bash
make run PORT=/dev/ttyACM0
make run-all PORT=/dev/ttyACM0 CMD_FILE=cmds_list.txt
make cmd PORT=/dev/ttyACM0 CMD='info'
make show-config
```

If you omit `--port`, the CLI auto-picks the first `/dev/ttyACM*` or `/dev/ttyUSB*` port unless `--no-auto` is provided.

## Batch Placeholders

`--cmd-file` supports placeholders resolved from earlier command output in the same session:

- `{{LAST_CIPHERTEXT}}`
- `{{LAST_PLAINTEXT}}`
- `{{LAST_SIGNATURE}}`

## Secure Mode

Run `secure` after connecting to establish the secure channel. Terminal output remains readable because the CLI decrypts responses locally, while a packet capture still shows encrypted traffic.

## BYO PQC Extension

Firmware with the BYO PQC extension is supported through `byo mldsa-*` and
`byo mlkem-*` commands. ML-DSA-65 public keys/signatures and ML-KEM-768 public
keys/ciphertexts use binary files; run `byo --help` for exact syntax. The
two-step `mlkem-pair-init` / `mlkem-pair-final` flow must stay in one activated
persistent session.

## Firmware compatibility

> **PQC requires firmware `x.17.0` or later.** On `x.16.x`, PQC requests are
> blocked locally with a compatibility warning; existing non-PQC commands remain available.
> **Firmware `x.16.x` holds the current official FIDO certifications.** Those
> certifications must not be assumed to cover firmware `x.17.x` or later.
