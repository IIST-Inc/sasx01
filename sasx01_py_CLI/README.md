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

# sasx01_py_CLI

Standalone Python CLI for SASx01 devices. This export is self-contained and supports:

- Interactive terminal use
- One-shot commands with `--cmd`
- Full device automation with `--cmd-file`
- Secure-channel operation via the built-in `secure` command
- A root-level launcher that can be called directly from other scripts

`--cmd-file` keeps one persistent connection open for the whole run, so secure-session state and placeholder substitutions work across commands.

## Public secure channel

> **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

## Contents

- `cli_cmd.py`: main interactive and batch CLI
- `sasx01_py_cli`: cwd-independent launcher
- `setup_python_cli.sh`: one-command local virtualenv setup
- `api.py`, `swsec_qtlike/`: transport and protocol stack
- `requirements.txt`: Python dependencies
- `Makefile`: local virtualenv/install/run helpers
- `cmds_list.txt`: positive-path acceptance script

## Setup

Create a local virtual environment and install dependencies:

```bash
./setup_python_cli.sh
```

Or manually:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

The launcher prefers `.venv/bin/python` when it exists, otherwise it falls back to `python3`.

Shared family documentation for C and Python CLIs lives under:

```bash
../docs/mkdocs/
```

The shared MkDocs tree is the single maintained command reference for this
package.

## Run

Stable one-line launcher path:

```bash
/absolute/path/to/sasx01_py_CLI/sasx01_py_cli --port /dev/ttyACM0 --cmd "info"
```

Interactive REPL:

```bash
./sasx01_py_cli --port /dev/ttyACM0
```

One-shot command:

```bash
./sasx01_py_cli --port /dev/ttyACM0 --cmd "info"
```

Persistent batch mode:

```bash
./sasx01_py_cli --port /dev/ttyACM0 --cmd-file cmds_list.txt
```

Hardware acceptance is implemented in this language under `tests/`.
See [tests/README.md](tests/README.md) for build/run commands and prerequisites.
**The suite erases all four CLI applications; use a disposable key.**

Makefile shortcuts:

```bash
make run PORT=/dev/ttyACM0
make run-all PORT=/dev/ttyACM0 CMD_FILE=cmds_list.txt
make cmd PORT=/dev/ttyACM0 CMD='info'
make bootstrap
```

The default Python CLI baud rate is `921600`, matching the C CLI. Override it with `--baud` if your target configuration needs a different speed.

If no port is provided, the CLI will auto-open the first detected serial port unless `--no-auto` is set.

## Batch Placeholders

Command files support:

- `{{LAST_CIPHERTEXT}}`
- `{{LAST_PLAINTEXT}}`
- `{{LAST_SIGNATURE}}`

The provided `cmds_list.txt` uses these placeholders for BYO encrypt/decrypt and sign/verify flows.

## Secure Mode

After opening the device, run `secure` to establish the secure channel. The terminal still shows decrypted responses because the CLI decrypts them locally, while a packet sniffer will see the encrypted session traffic.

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
