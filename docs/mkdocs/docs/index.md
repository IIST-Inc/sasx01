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

Use the C or Python CLI to manage API keys, passwords, OTP entries, and BYO cryptographic operations on SASX01 devices.

## Product overview

<img src="assets/images/ankhor-key1.png" alt="IIST SASE USB KEY 1 (Ankhor Key) with a silver enclosure and USB-A connector" width="480">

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
[firmware compatibility](firmware-compatibility.md).

## CLI tools

Current release: `1.0.2`.

- **C CLI:** a native executable built with your host compiler.
- **Python CLI:** Python source with its own dependencies.

Choose the implementation you need; each has independent setup instructions.

!!! warning "Public secure channel"

    **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

## Start here

- [Getting Started](getting-started.md): install and connect to your device.
- [Command Reference](command-reference.md): commands, options, and examples.
- [BYO Usage Guide](byo-guide.md): pairing, encryption, and signing.
- [Firmware Compatibility](firmware-compatibility.md): supported firmware and PQC requirements.
- [Automation And Test](automation.md): command files and acceptance checks.
