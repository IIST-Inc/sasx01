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

# Command Reference

This page describes the shared command language used by the current C and
Python CLIs.

The most important rule is practical:

- connection commands help you reach the device
- mode commands decide which secure application you are talking to
- PIN and activation commands control whether that application is usable
- manager commands then perform the actual business function

If you are new to the device, the usual first sequence is:

```text
ports
open /dev/ttyACM0
info
secure
check-mode
change-mode <akm|pm|otp|byo>
set-pin / activate as needed
```

## Connection And Session Commands

!!! warning "Public secure channel"

    **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `ports` | Lists serial ports that look like SASX01 devices. | First discovery step when you do not know which port the key is on. | Helpful before `open` and useful in operator instructions or support logs. |
| `open [--force] [--no-lock] <PORT> [BAUD]` | Opens a serial connection to the device. | Any time the CLI is not already connected, or when you want to switch ports manually. | `--force` clears a stale lock from a previous crashed session. `--no-lock` is only for controlled environments where you intentionally manage exclusivity elsewhere. |
| `info` | Reads model, product name, UID, firmware, and SESIP strings. | Device identification, provisioning, and customer support. | Good first read after opening a port because it proves you are talking to the expected device. |
| `trng` | Reads 32 bytes of hardware random data. | RNG smoke tests, entropy-source demonstrations, integration verification. | This is not key management by itself; it is a direct random-data read. |
| `secure` | Establishes an encrypted transport channel. | Encrypting CLI traffic between the host and device. | The public channel is unsigned. Signed secure channels and customized security functions are paid offerings available through the IIST business service team. Terminal responses are decrypted locally for display. |
| `raw <HEX...>` | Sends raw protocol bytes directly. | Advanced diagnostics using documented command bytes. | Not a normal customer workflow. Use it only when you understand the underlying protocol framing and semantics. |
| `verbose on|off` | Enables or disables framed packet logging. | Troubleshooting and customer support. | Logs may contain sensitive data; review them before sharing. |
| `clear` | Clears the terminal screen. | Cosmetic cleanup during long interactive sessions or demos. | Has no device-side effect. |
| `help` | Prints the command summary for the current CLI. | Fast reminder during interactive use or operator handoff. | Use it to review available commands. |
| `quit` / `exit` | Ends the CLI session. | Cleanly leaving interactive mode. | Has no device-side effect beyond closing the host session. |

## Mode And Application Control

These commands decide which secure application is active and whether that
application is usable.

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `check-mode` | Shows the currently selected app mode. | Before a mode-specific command, during troubleshooting, or when resuming a device of unknown state. | Important because AKM, PM, OTP, and BYO expose different command sets behind the same transport. |
| `change-mode <MODE>` | Switches into `akm`, `pm`, `otp`, or `byo`. | Any time you want to work with a different secure application. | The full names and short aliases should be treated as part of the shared CLI contract. |
| `is-activated` | Reports whether the current mode is activated. | Before attempting reads or writes that require activation, or when diagnosing unexpected refusals. | Useful after PIN changes, resets, or operator uncertainty about current state. |
| `pin-status` | Shows whether the current mode PIN exists and how many retries remain. | Before setting or changing policy, during support, and after failed PIN attempts. | This is the safest way to inspect PIN state without changing it. |
| `set-pin <PIN>` | Creates the PIN for the current mode. | First-time provisioning of a mode or re-initialization after reset. | Use only after selecting the target mode. Each app mode manages its own activation state. |
| `change-pin <OLD> <NEW>` | Replaces the current mode PIN. | Credential rotation, controlled operator handoff, periodic security refresh. | After a successful change, activation typically needs to be performed again. |
| `activate <PIN>` | Activates the current mode with its PIN. | Before using a protected application after setup, after deactivation, or after a reset/change cycle. | Think of this as unlocking the current app context. |
| `deactivate` | Deactivates the current mode. | End of a protected operation, operator handoff, demo cleanup, or explicit session closure. | Good hygiene when you want to leave the device in a locked app state. |
| `reset-app` | Resets only the current application mode. | Re-provisioning one mode without disturbing the others. | This is the normal cleanup command when you are iterating on one manager at a time. |
| `reset-all [--skip <MODE> ...]` | Walks all modes and resets them in sequence. | Erasing applications before re-provisioning. | Use `--skip` when one mode must be preserved while the others are cleared. |

## API Key Manager

Use AKM when the device should store opaque API tokens or service keys for
later retrieval by title.

Typical fit:

- cloud service tokens
- partner API secrets
- deployment keys that should not live in plain files on the host

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `akm list` | Lists stored API-key titles. | Inventory, validation after provisioning, or operator lookup before retrieval. | It shows what records exist without revealing the secret values themselves. |
| `akm add -t <Title> --key <API Key>` | Stores an API key under a title. | Provisioning a token, rotating a service secret, or loading a key during manufacturing/integration. | The title is the operator-facing lookup handle; the key value is the stored secret. |
| `akm get -t <Title>` | Reads back the API key stored under a title. | Controlled retrieval when a host application needs the secret value. | Use only on trusted operator paths because the decrypted value is shown in the terminal. |
| `akm del -t <Title>` | Deletes the stored API key for a title. | Secret retirement, reprovisioning, environment cleanup. | Use before replacing an entry when you want explicit removal semantics. |

## Password Manager

Use PM when the device should store credentials indexed by a title plus a
secondary identity such as a username or account name.

Typical fit:

- website or service passwords
- device admin credentials
- shared lab credentials keyed by project and user

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `pm list` | Lists password records. | Inventory and sanity checking after add/delete operations. | The listing shows metadata, not just secret material, so it is useful for operator review. |
| `pm add -t <Title> -n <Name> --password <Password>` | Stores a password entry. | Adding a credential for a service/account pair. | `Title` is the service or grouping label, and `Name` is the account identifier within that title. |
| `pm get -t <Title> -n <Name>` | Reads back a stored password entry. | Controlled retrieval for login flows, migration, or support. | Use in a trusted session because the password is displayed in the terminal after local decryption. |
| `pm del -t <Title> -n <Name>` | Deletes a password entry. | Credential rotation, cleanup, or re-provisioning. | Use when an account credential should no longer be recoverable from the device. |

## OTP Manager

Use OTP mode when the device should hold the TOTP secret and generate
time-based codes on demand rather than storing a reusable static password.

Typical fit:

- MFA enrollment secrets
- service or admin logins that rely on TOTP
- demonstrations of on-device OTP generation

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `otp list` | Lists OTP entries and their metadata. | Inventory, provisioning confirmation, or troubleshooting. | Useful after import or deletion because it confirms the secret record exists without dumping the secret itself. |
| `otp add --len <6..8> --ts <5..90> -t <Title> -n <Name> --secret "AA BB ..."` | Stores a TOTP secret with output length and timestep parameters. | Enrollment or provisioning of an OTP profile. | `--secret` is hex input. `--len` and `--ts` control the generated code format and timing behavior. |
| `otp get -t <Title> -n <Name>` | Generates the current OTP value for the entry. | Login-time code retrieval or end-to-end validation of an enrolled secret. | This is a generation operation, not a raw secret readback. |
| `otp del -t <Title> -n <Name>` | Deletes the OTP profile. | Enrollment cleanup, profile replacement, or decommissioning. | Use before reprovisioning a changed MFA secret. |

## BYO App Overview

BYO is the most capability-rich mode. It covers four broad families:

- peer-shared encryption with shared-key slots
- device-local encryption with the edge key
- local secret storage
- signing and verification

The detailed rationale page is [BYO Usage Guide](byo-guide.md). This reference
page focuses on what each command is for in day-to-day use.

## BYO Shared-Key Slots

Use these when you want the device to hold a peer-derived shared secret for
later encrypt/decrypt operations.

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `byo status` | Shows which shared-key slots are populated. | Before provisioning, before deletion, and when choosing a free slot. | A good first step in any BYO shared-key workflow. |
| `byo gen --idx <0..7> --pub <Hex64>` | Creates or refreshes a shared-key slot from a peer public key and returns the device public key. | One-step ECDH provisioning when the peer public key is already available. | Best for scripted or manufacturing flows that do not need a two-stage exchange. |
| `byo del --idx <0..7>` | Deletes a shared-key slot. | Slot cleanup, reprovisioning, or removing trust in a peer relationship. | Use before reusing a slot for another peer. |
| `byo pair-init` | Returns the device public key for a two-step pairing flow. | When the peer side needs the device public key first before finalizing the shared secret. | Useful for staged enrollment or partner-controlled pairing workflows. |
| `byo pair --idx <0..7> --peer <Hex64>` | Finalizes pairing into a slot using the peer public key. | Second stage of a two-step pairing flow after `pair-init`. | Use when the workflow explicitly separates “read device public key” and “commit peer key.” |

## BYO Encryption With Shared Slots

Use these when the key is meant to be shared with another device or system.

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `byo set-iv --iv <Hex16>` | Sets the IV used by the BYO symmetric helpers. | Before slot-based encrypt/decrypt or edge-key encrypt/decrypt. | The IV is part of the active helper state, so set it explicitly in scripts for reproducibility. |
| `byo enc --idx <0..7> --pt <Hex32>` | Encrypts a 32-byte plaintext using the shared key in the slot. | Protected exchange with a peer that holds the matching shared secret. | Use after `gen` or `pair` has populated the slot. |
| `byo dec --idx <0..7> --ct <Hex32>` | Decrypts a 32-byte ciphertext using the shared key in the slot. | Receiving or validating peer-protected data. | The counterpart to `byo enc`; use the same slot and matching IV context. |
| `byo get-key --seed <ASCII>` | Derives a deterministic key from a seed value. | Deterministic local derivation, integration testing, or app-specific repeatable derivation. | This is not peer pairing. It is useful when the application wants predictable key material from its own seed input. |

## BYO Edge-Key Encryption

Use these when the data should stay local to this device and never depend on a
peer-shared slot.

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `byo edge-enc --pt <Hex32>` | Encrypts with the device-local edge key. | Local sealing of data that will later be reopened by the same device. | Best for device-local protection, not shared interchange with another system. |
| `byo edge-dec --ct <Hex32>` | Decrypts with the device-local edge key. | Reopening data previously protected with `edge-enc`. | Use when the ciphertext is meant to remain meaningful only within the same device boundary. |

## BYO Local Secret Storage

Use these when you want the device to hold opaque secret blobs in small local
slots.

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `byo secret-status` | Shows which local secret slots are populated. | Before save/delete/read operations or while auditing device state. | Similar role to `byo status`, but for secret-storage slots rather than shared-key slots. |
| `byo save --idx <0..3> --data <Hex>` | Stores a local secret blob in a slot. | App-specific secret storage, provisioning, recovery-material placement. | Use with an explicit IV if your workflow depends on deterministic test behavior. |
| `byo read --idx <0..3>` | Reads back a stored secret blob. | Controlled recovery of local secret material. | Intended for trusted retrieval paths; the CLI prints the locally decrypted result. |
| `byo del-secret --idx <0..3>` | Deletes a local secret slot. | Secret retirement or cleanup before reprovisioning. | Use when local-only stored material should no longer be recoverable. |

## BYO Signing And Verification

Use these when the device should hold a signing identity and perform signing
operations without exporting the private key.

| Command | What It Does | When You Use It | Notes |
| --- | --- | --- | --- |
| `byo sign-status` | Shows which signing-key slots exist. | Before key generation, deletion, or audit. | This is the signing analogue of `byo status`. |
| `byo sign-gen --idx <0..7>` | Generates a signing key in a slot. | Creating a device-held signing identity. | Use when the device should become the private-key holder for that slot. |
| `byo sign-del --idx <0..7>` | Deletes a signing key slot. | Key retirement, replacement, or cleanup. | Use before reprovisioning a slot with a new signing identity. |
| `byo sign --idx <0..7> --msg <Hex32>` | Signs a 32-byte message digest. | Challenge-response, detached signatures, application signature verification. | The CLI expects a digest-sized input, so prepare the message hashing in the host application if needed. |
| `byo verify --idx <0..7> --msg <Hex32> --sig <Hex64>` | Verifies a signature against the slot’s verification key. | Local proof that sign/verify behavior is correct or that a received signature matches the expected public key. | Good for self-test and controlled validation flows. |
| `byo get-verify-key --idx <0..7>` | Reads the verification public key for a signing slot. | Registering the public key with an external verifier or backend. | Use when a remote system needs to trust signatures created by `byo sign`. |

## BYO Post-Quantum Cryptography

These commands require firmware `x.17.0` or later with the BYO PQC extension.
On `x.16.x`, both CLIs warn and send no PQC request. Large binary
values are read from or written to files instead of being printed as hex.

| Command | What It Does | Output / Notes |
| --- | --- | --- |
| `byo mldsa-status` | Reads the signing-slot bitmap shared with classical P-256 keys. | Indices are `0..7`; keep an external record of the algorithm in each occupied slot. |
| `byo mldsa-gen --idx <0..7>` | Generates an ML-DSA-65 signing seed in the selected slot. | The device reconstructs the expanded key only for operations. |
| `byo mldsa-del --idx <0..7>` | Deletes the selected signing slot. | The slot namespace is shared with classical signing keys. |
| `byo mldsa-sign --idx <0..7> (--digest <Hex32> | --digest-file <FILE>) --out <FILE> [--force]` | Signs exactly 32 digest bytes using pure ML-DSA-65 with an empty context. | Writes a 3,309-byte signature. Hash arbitrary messages on the host first. |
| `byo mldsa-public --idx <0..7> --out <FILE> [--force]` | Exports the ML-DSA-65 public key. | Writes exactly 1,952 bytes. There is no device-side ML-DSA verification command. |
| `byo mlkem-status` | Reads the AES/shared-key bitmap. | ML-KEM and classical ECDH use the same `0..7` AES slots. |
| `byo mlkem-encap --idx <0..7> --peer-public <FILE> --out <FILE> [--force]` | Encapsulates to a peer's 1,184-byte ML-KEM-768 public key and stores the resulting secret in the AES slot. | Writes the 1,088-byte ciphertext for the peer to decapsulate. |
| `byo mlkem-del --idx <0..7>` | Deletes the selected AES/shared-key slot. | This is command `0x72`, operating on the shared AES bitmap. |
| `byo mlkem-pair-init --out <FILE> [--force]` | Starts device-decapsulator pairing and exports its public key. | Writes 1,184 bytes and retains volatile pairing state. |
| `byo mlkem-pair-final --idx <0..7> --ciphertext <FILE>` | Imports a peer's 1,088-byte ciphertext, decapsulates it, and stores the result in the AES slot. | Must run in the same activated, persistent BYO session as `mlkem-pair-init`. |

PQC device operations use a 120-second RPC timeout. Output files are not
overwritten unless `--force` is supplied, and symbolic-link outputs are
rejected.
