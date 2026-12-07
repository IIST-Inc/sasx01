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

# Automation and hardware acceptance

## Hardware acceptance

Each implementation has its own suite in `tests/`, with no shell test wrapper.
**Use a disposable key: the suites erase all four CLI applications, including
PINs, records, and keys.** FIDO2 is excluded. Read the language's `tests/README.md`
for dependencies, touch prompts, failure handling, and coverage.

From `sasx01_c_CLI`, build and run the C suite:

```text
make hardware-suite
./build/current/host/bin/run_hardware_suite --port /dev/ttyACM0 --force
```

From `sasx01_py_CLI`, run with the interpreter containing your CLI dependencies:

```text
python tests/run_hardware_suite.py --port COM1 --force
```

Select the serial port for your machine. Python does not require C installation.
The C suite uses the C CLI's platform support. PQC requires firmware x.17.0 or
later and host verification libraries; missing PQC support stops before reset.
Firmware x.16.x skips PQC and continues testing existing operations.

## Command files

For your own command sequences, use the CLI's `--cmd-file` option. It keeps one
session with secure-channel state and output placeholders. `cmds_list.txt` is
a destructive example sequence, not an assertion-based acceptance test.

- Keep one command per line; lines starting with `#` are ignored.
- Use `secure` to establish a secure channel.
- Reuse `{{LAST_CIPHERTEXT}}`, `{{LAST_PLAINTEXT}}`, and `{{LAST_SIGNATURE}}`.

`make run-all PORT=...` runs a command file in the chosen language directory.
Set `CMD_FILE` for another file and `RUN_PYTHON` for a specific Python interpreter.
