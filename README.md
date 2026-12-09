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

# SASX01 CLI and Examples

C and Python command-line interfaces for SASX01 devices, with application examples.

## Product overview

<img src="docs/mkdocs/docs/assets/images/ankhor-key1.png" alt="IIST SASE USB KEY 1 (Ankhor Key) with a silver enclosure and USB-A connector" width="480">

The SASX01 C and Python CLIs are compatible with:

- **SASE USB KEY 1**, also referred to as **Ankhor Key** or **Ankhor Key1**
  (pictured above): a USB security key combining FIDO2 authentication with
  credential storage and cryptographic operations. The CLIs connect over USB CDC.
- **SASE embedded security modules:** connect to the host over UART for
  embedded integration.

For modules for **Raspberry Pi** or **NVIDIA Jetson**, please
[contact IIST](mailto:service@iist.com.tw) to discuss availability and integration
requirements. See the [IIST product range](https://www.iist-site.com/en/products/)
for more information about the hardware.

Use the CLIs to configure and access these device applications:

- **API Key Manager:** store and retrieve API keys.
- **Password Manager:** store and manage passwords.
- **OTP:** manage entries and generate time-based one-time passwords (TOTP).
- **BYO:** provision shared keys, encrypt and decrypt data, store secrets, and sign data.

Available cryptographic features depend on the device firmware; see
[firmware compatibility](docs/mkdocs/docs/firmware-compatibility.md).

## Repository contents

- `sasx01_c_CLI/`: native C CLI
- `sasx01_py_CLI/`: Python CLI
- `examples/`: application examples, including the Secure Docker proof of concept
- `docs/mkdocs/`: usage, command reference, and firmware compatibility

Current release: `1.0.2`.

## Public secure channel

> **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

## Quick start

Choose the implementation you need. Each setup command operates independently.

### Python CLI

```sh
./sasx01_py_CLI/setup_python_cli.sh
./sasx01_py_CLI/sasx01_py_cli --port /dev/ttyACM0 --cmd "info"
```

Creates a Python virtual environment and installs the Python dependencies.
It does not build or install the C CLI.

### C CLI

```sh
./sasx01_c_CLI/build_c_cli.sh
./sasx01_c_CLI/sasx01_c_cli --port /dev/ttyACM0 --cmd "info"
```

Builds the native C CLI using the host compiler and OpenSSL development libraries.
It does not set up Python.

On Windows, run `python sasx01_py_CLI/cli_cmd.py --port COM1 --cmd "info"`.

## Firmware compatibility

> **PQC requires firmware `x.17.0` or later.** On `x.16.x`, PQC requests are
> blocked locally with a compatibility warning; existing non-PQC commands remain available.
> **Firmware `x.16.x` holds the current official FIDO certifications.** Those
> certifications must not be assumed to cover firmware `x.17.x` or later.

| Firmware | Existing commands | ML-DSA-65 / ML-KEM-768 |
| --- | --- | --- |
| `x.16.x` | Supported | Blocked locally with a warning |
| `x.17.0` or later | Supported | Enabled |
| Unknown version | Available | Blocked until version discovery succeeds |

On `x.16.x`, both CLIs warn and send no PQC command. Run `info` to check
the connected device's firmware.
See [firmware compatibility](docs/mkdocs/docs/firmware-compatibility.md).

## Hardware acceptance and documentation

Choose the suite for the language you use:

- [C acceptance suite](sasx01_c_CLI/tests/README.md)
- [Python acceptance suite](sasx01_py_CLI/tests/README.md)

**Both suites erase all four CLI applications. Use a disposable test key.**
They require explicit `--force` consent and pause before touch operations.
PQC runs only on firmware x.17.0 or later; firmware x.16.x runs existing functions.
Each suite uses only its language's dependencies and prints concise results.

For Windows PowerShell, from `docs/mkdocs` with your Python environment active:

```powershell
python -m pip install -r requirements.txt
.\serve.ps1
```

Open <http://127.0.0.1:8000> and press Ctrl+C to stop the server. The PowerShell
scripts use `docs/mkdocs/.venv` when present, otherwise the current Python.
Use `.\build.ps1` to build the static documentation. On Linux/macOS, use
`./serve.sh` in that directory or `make docs` at the repository root to build.

[Command reference](docs/mkdocs/docs/command-reference.md) |
[BYO guide](docs/mkdocs/docs/byo-guide.md) |
[Examples](examples/README.md)

## Optional helpers

| Script | Purpose |
| --- | --- |
| `sasx01_c_CLI/build_c_cli.sh` | Builds only the C CLI. |
| `sasx01_py_CLI/setup_python_cli.sh` | Sets up only the Python CLI environment and dependencies. |

Each setup helper is independent. Hardware checks are launched separately using the implementation you need.

Existing [license terms](LICENSE) apply; examples include their own license notices.
