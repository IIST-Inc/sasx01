# Architecture

This document describes the original development flow using transient wrapping. For the current manufactured image workflow, persistent BYO slots, firmware selected signatures and recovery, see [Licensed demo design](LICENSED-DEMO.md). Follow [Manufacturer setup](MANUFACTURER-SETUP.md) and [Customer setup](CUSTOMER-SETUP.md) for current commands.

```mermaid
flowchart LR
  subgraph V[Trusted vendor machine]
    C[Private C library] --> B[Open-source builder]
    K[Vendor signing key] --> B
    A1[Target Ankhor at packaging] --> B
  end
  B --> I[Delivery image: ciphertext + signed manifest + public key]
  L[Separate signed entitlement] --> A
  subgraph H[Trusted deployment host]
    I --> A[Agent]
    A -->|plaintext library| S[SDK + workload]
    G[WebAuthn gateway] --> S
  end
  U[Standard FIDO2 authenticator] --> G
  A2[Provisioned Ankhor key] -->|proof + plaintext data key| A
```

## Packaging

1. Compile the library on the trusted vendor machine. The sample build is intentionally separate from the runtime/delivery image.
2. Generate a fresh random 256-bit data-encryption key, 128-bit wrap IV and 96-bit GCM nonce per release.
3. Read the selected device's signing public key under trusted provisioning custody. Reset the device IV, then edge-encrypt the 32-byte data key.
4. Encrypt the library with AES-256-GCM. Associated data contains schema, release, deployment, device public key, simulation flag, algorithm identifiers, IV, wrapped key and nonce.
5. Sign the manifest, including metadata and ciphertext SHA-256, with the vendor Ed25519 key. The data key itself is not retained in the delivery bundle.
6. Issue a separate Ed25519-signed entitlement binding the manifest hash, release, deployment, device identity, feature list, not-before and expiry. It can be renewed without rebuilding the encrypted payload.

## Each protected request

The gateway authenticates a user via a standard WebAuthn assertion and a short-lived opaque server session. The SDK then calls the agent. The agent validates the signed release and separate entitlement against an externally provisioned vendor public key; checks ciphertext integrity and bindings; generates a fresh domain-separated random challenge; verifies the selected device's P-256 signature; resets IV and unwraps the data key; authenticates/decrypts the payload with GCM; and returns the library to the SDK. The SDK loads the Linux library through `memfd_create`, calls its function and closes the loader handle.

The device must remain connected for subsequent requests. The gateway supports one administrator and the agent serves one configured payload. Run the example according to the [deployment requirements](THREAT-MODEL.md).

## Implementation references

WebAuthn verification uses [Yubico's Fido2Server](https://developers.yubico.com/python-fido2/API_Documentation/autoapi/fido2/server/index.html); cryptographic primitives use [cryptography's AEAD API](https://cryptography.io/en/latest/hazmat/primitives/aead/). The gateway accepts compatible standard authenticators rather than restricting login to an Ankhor brand or attestation certificate. No FIDO certification claim is made.
