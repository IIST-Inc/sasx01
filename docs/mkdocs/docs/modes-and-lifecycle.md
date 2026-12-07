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

# Modes And Lifecycle

## Application Modes

The SASX01 app-facing CLI is organized into four modes:

- `akm`: API Key Manager
- `pm`: Password Manager
- `otp`: OTP Manager
- `byo`: Bring Your Own cryptographic application space

## Typical Lifecycle

A normal flow looks like this:

1. `open /dev/ttyACM0`
2. `info`
3. `secure`
4. `check-mode`
5. `change-mode <MODE>`
6. `pin-status`
7. `set-pin <PIN>` if needed
8. `activate <PIN>`
9. run the mode-specific commands
10. `deactivate`

## Reset Commands

### `reset-app`

Use `reset-app` when you only want to wipe the currently selected mode.

### `reset-all`

Use `reset-all` when you want to prepare a device for a clean customer acceptance pass or a known baseline across all modes.

Example:

```bash
reset-all --skip byo
```

That is useful when the BYO slots intentionally contain customer material that should not be erased during a routine check.
