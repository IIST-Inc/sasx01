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

# BYO Usage Guide

The BYO mode is the most capability-rich part of the CLI family. This page explains not just the syntax, but why you would use each operation.

## Two Different Encryption Families

### `byo edge-enc` and `byo edge-dec`

Use `edge-enc` and `edge-dec` when the encryption key material is meant to stay local to the device boundary.

Typical purpose:

- encrypt data for local storage
- protect material that is never meant to be shared with another device
- build a local “sealed data” flow where the same device later decrypts it

Think of this as device-local protection.

### `byo enc` and `byo dec`

Use `enc` and `dec` when you already have a shared key slot established with another device or host.

Typical purpose:

- exchange protected data with a peer
- encrypt data that another party holding the matching shared secret can decrypt
- validate that pairing or shared-secret generation worked correctly

Think of this as peer-shared protection.

## Shared-Key Provisioning

### `byo gen --idx ... --pub ...`

Use `gen` when your peer public key is already available and you want to create or refresh a shared key slot in one direct step.

Typical purpose:

- host-driven provisioning flows
- scripted integration tests
- one-step ECDH slot generation during manufacturing or validation

### `byo pair-init`

Use `pair-init` when you first need the device public key before the peer side can finish its ECDH preparation.

Typical purpose:

- staged pairing with an external system
- pairing flows where the peer is not already pre-provisioned with the device public key

### `byo pair --idx ... --peer ...`

Use `pair` after the peer public key is ready and you want to commit the pairing result into a slot.

Typical purpose:

- two-step pairing workflows
- provisioning systems that explicitly separate “read device public key” from “finalize pairing”

## Seed-Derived Key

### `byo get-key --seed ...`

Use this when you need a deterministic key derived from a seed value instead of a peer pairing flow.

Typical purpose:

- device-local derivation
- repeatable derivation from application-controlled input
- validation of derivation behavior

## Stored Secrets

### `byo save`, `byo read`, `byo del-secret`

Use these commands to manage opaque local secret blobs indexed by slot.

Typical purpose:

- store application-specific secret material
- retrieve protected local secrets later
- wipe a secret slot during re-provisioning

## Signing And Verification

### `byo sign-gen`

Generate a signing key when the device should become the signing authority for a slot.

Typical purpose:

- create a device-held signing identity
- prove possession of a private key that never leaves the device

### `byo sign`

Use `sign` when you need the device to sign a 32-byte message digest.

Typical purpose:

- challenge-response
- detached signatures
- proof that the device still owns the private key

### `byo verify`

Use `verify` when you want the device to check whether a signature matches the verification key stored for that slot.

Typical purpose:

- validation inside the same device context
- regression testing for sign/verify flows

### `byo get-verify-key`

Use this when an external verifier needs the public key.

Typical purpose:

- distribute the verification key to another system
- register the public key with a backend or application

## Post-Quantum Signing With ML-DSA-65

The `mldsa-*` commands use the same eight signing slots as the classical
P-256 signing commands. The occupancy bitmap does not encode the algorithm, so
record which algorithm was provisioned at each slot.

```text
byo mldsa-status
byo mldsa-gen --idx 0
byo mldsa-public --idx 0 --out mldsa65-public.bin
byo mldsa-sign --idx 0 --digest-file digest.bin --out digest.mldsa65.sig
```

`digest.bin` must contain exactly 32 bytes. The exported public key is 1,952
bytes and the signature is 3,309 bytes. Use `--digest <Hex32>` when the digest
is already available as hexadecimal. Arbitrary messages must be hashed on the
host before signing.

## Post-Quantum Key Establishment With ML-KEM-768

For peer-decapsulator operation, give the device the peer's exact 1,184-byte
public key:

```text
byo mlkem-encap --idx 2 --peer-public peer-public.bin --out device-ciphertext.bin
```

The device stores the derived 32-byte secret in AES slot 2 and writes a
1,088-byte ciphertext for the peer. Exercise that slot with the existing
`byo set-iv`, `byo enc`, and `byo dec` commands.

For device-decapsulator pairing, use one persistent interactive or
`--cmd-file` session:

```text
byo mlkem-pair-init --out device-public.bin
# Have the peer encapsulate to device-public.bin.
byo mlkem-pair-final --idx 3 --ciphertext peer-ciphertext.bin
```

Do not exit, deactivate BYO, reset the device, or run an unrelated normal BYO
command between those two steps. Any of those events can invalidate the
volatile pairing state. The public-key file must contain exactly 1,184 bytes
and the ciphertext file exactly 1,088 bytes.

ML-KEM and classical ECDH share the same AES slot bitmap. Use `byo
mlkem-status` to inspect it and `byo mlkem-del --idx ...` to delete a slot.
