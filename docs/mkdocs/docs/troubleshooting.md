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

# Troubleshooting

## The Device Does Not Open

Try:

- `ports`
- `open --force /dev/ttyACM0`
- `open --no-lock /dev/ttyACM0` only if you intentionally manage access outside the CLI

## Secure Channel Does Not Seem Obvious In The Terminal

That is expected.

The CLI decrypts responses locally, so the terminal remains readable.

!!! warning "Public secure channel"

    **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

## The C Launcher Cannot Find The Built Binary

Build it first:

```bash
cd sasx01_c_CLI
make host
```

The launcher resolves the active host build through `build/current`.

## The Python Launcher Fails With Missing Modules

Install the dependencies:

```bash
cd sasx01_py_CLI
make install
```

## A Command File Fails On A Placeholder

That usually means a previous command did not produce the required output yet.

Examples:

- `{{LAST_CIPHERTEXT}}` requires a successful encrypt step earlier in the same run
- `{{LAST_SIGNATURE}}` requires a successful sign step earlier in the same run
