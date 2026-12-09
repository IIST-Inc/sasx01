# Secure Docker example

**DEMO ONLY. DO NOT USE IN PRODUCTION.**

Short command guides: [Windows manufacturer](QUICKSTART-MANUFACTURER-WINDOWS.md), [Linux manufacturer](QUICKSTART-MANUFACTURER-LINUX.md), [Windows customer](QUICKSTART-CUSTOMER-WINDOWS.md), [Linux customer](QUICKSTART-CUSTOMER-LINUX.md). Each guide uses one command and a short description per line, including recovery.

For a fresh developer test or forgotten BYO PIN, use [Reset commands](QUICKSTART-RESET.md). Local deletion does not reset a hardware PIN. The optional BYO erase requires explicit confirmation and physical touch, destroys every BYO key and secret, and leaves FIDO2 and OTP untouched. Private records are backed up in a sibling folder ending in `reset-backups`. Source and the Python environment remain installed. If OTP recovery is already configured, restore only the saved manufacturer record from the backup and follow [Recovery](docs/RECOVERY.md) for its original UID; a new UID cannot overwrite the existing OTP configuration.

This example has two separate parts. The manufacturer starts with a plaintext program and builds an encrypted customer image bound to one Ankhor signing identity. The customer receives that image, a local bridge and instructions. The customer does not receive the manufacturer private keys or plaintext program.

Start with [Manufacturer setup](docs/MANUFACTURER-SETUP.md). Give the customer [Customer setup](docs/CUSTOMER-SETUP.md). Keep [Recovery instructions](docs/RECOVERY.md) with the manufacturer records.

## What is included

1. A plaintext manufacturer toolbox image, `ankhor-manufacturer:demo`.
2. A customer image, `ankhor-delivery:licensed`, with a unique image UID, encrypted workload and signed license.
3. One authorized hardware signing identity per image. Fresh signatures are required at login and before every calculation.
4. ML DSA 65 signatures for firmware `x.17.0` and later, classical signatures for older firmware. Unknown versions stop packaging.
5. Optional host MAC binding, evaluated by the host bridge rather than Docker networking.
6. Stored BYO encryption keys intended to survive authorized PIN changes. BYO reset invalidates the licensed material.
7. Separate per image manufacturer recovery records and a hardware TOTP configuration activated with the image UID.
8. A browser experience using the existing BYO PIN and standard FIDO2 registration and authentication.

The sample calculation is `input * input + 7`. Enter `3` to get `16`.

## FIDO2 boundary

The example never resets FIDO2, sets or changes its PIN, deletes authenticator credentials, or performs a full device reset. Any FIDO2 PIN prompt belongs to the browser or operating system. BYO management targets only BYO. Recovery targets the separate OTP application and refuses to overwrite an existing OTP activation configuration.

New registrations default to requesting a security key touch without requiring FIDO2 user verification. The unchecked **Require FIDO2 PIN or biometrics** option can enable that additional requirement for registration and future sign ins. The server saves and enforces the selected policy. Existing enrollments keep their prior requirement. A browser or authenticator may still require verification under its own policy. See [WebAuthn user verification](https://www.w3.org/TR/webauthn-3/#enum-userVerificationRequirement).

## Supported evaluation setup

Windows uses Python 3.12 and Docker Desktop with Linux containers. Native Linux x86_64 uses Python 3.12 and Docker Engine; see [Linux setup](docs/LINUX-SETUP.md). Windows serial ports are supplied explicitly, such as `COM4`; Linux defaults to `/dev/ttyUSB0`. Manufacturer preparation requires network access. The exported customer folder includes Windows and Linux dependency wheels and the image for offline installation.

The first image build needs the physical key and an interactive BYO PIN prompt. Never send the PIN in chat, command arguments, Docker build arguments or environment variables.

## Protection scope

Copying the unmodified customer image does not supply its licensed hardware identity. Manufacturer recovery can create a replacement binding. This example does not enforce concurrent instance limits, prevent relaying access to a key, prevent host administrators from patching checks, or hide plaintext during execution. MAC addresses can be spoofed. Expiry uses the host clock.

Firmware PIN migration and USB behavior still require acceptance testing on each supported device and firmware combination. Automated tests exercise cryptography and protocol behavior with device doubles; they do not replace physical device testing.

## Previous local demo

`Start-Demo.ps1` now starts customer mode. It does not create signing keys or issue licenses. `-Build` is rejected with instructions to use the manufacturer builder. Existing local credentials are retained when reused in the same folder. The original simulation tools and compose files remain available for development, but they are outside the customer handoff workflow.

The public release provides an unsigned secure channel. Signed secure channels and customized security functions are separate commercial offerings. Package and license signatures do not change the transport's security properties.

New example code is MIT licensed. Bundled assets retain their licenses; see [Third party notices](THIRD-PARTY.md).
