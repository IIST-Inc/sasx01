# Minimal design

```mermaid
flowchart LR
  subgraph V[Trusted vendor machine]
    C[Private C library] --> B[Open-source builder]
    K[Vendor signing key] --> B
    A1[Target Ankhor at packaging] --> B
  end
  B --> I[Delivery image: ciphertext + signed manifest + public key]
  L[Separate signed entitlement] --> A
  subgraph H[Customer root controls this entire host]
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

All signed records use the package's documented Python JSON encoding: sorted keys, ASCII escapes, compact separators, no NaN; field values here are strings, booleans, lists and integers. This is a versioned POC format, not a claim to implement RFC 8785. Cross-language SDKs should adopt a published canonical serialization with golden vectors before interoperability commitments.

## Each protected request

The gateway authenticates a user via a standard WebAuthn assertion and a short-lived opaque server session. The SDK then calls the agent. The agent validates the signed release and separate entitlement against an externally provisioned vendor public key; checks ciphertext integrity and bindings; generates a fresh domain-separated random challenge; verifies the selected device's P-256 signature; resets IV and unwraps the data key; authenticates/decrypts the payload with GCM; and returns the library to the SDK. The SDK loads the Linux library through `memfd_create`, calls its function and closes the loader handle.

Checks run per operation and there is no intentional DEK cache. Removing a device makes the unmodified path fail on its next request, subject to transport timeout. Already authorized or in-flight work is not revoked. Python and dynamic loaders do not promise complete memory erasure. Root can capture the key or library and skip every later check.

The current agent API exposes one configured payload, not caller-selected unwrap/sign commands. Tokens reduce accidental access across application boundaries; they do not resist root. The gateway is a single-user example and not a complete identity provider or generic proxy.

## Path to stronger guarantees

For meaningful licensing under hostile root, an indispensable operation must remain inside the key or a separately trusted remote service, and that trusted component must itself check vendor policy. Fresh signatures checked only by host software do not meet that requirement. Offline expiration further needs a trustworthy clock or bounded policy design; anti-rollback needs protected monotonic state. Remote leases alone remain bypassable if root already captured everything needed to compute locally.

For proprietary-code confidentiality, move the protected computation into a suitable hardware isolation boundary (for example an attested confidential VM/enclave) or remote trusted service. Release keys only to a verified measurement and bind that release to an ephemeral public key generated within the measured boundary. Check attestation trust roots, measurement policy, freshness, debug state, TCB version and channel binding. Do not release the same secret simultaneously to the ordinary host agent. Ankhor can participate in authorization, but a USB unwrapping device alone does not hide CPU/RAM execution.

This is an architectural direction, not an implemented TEE integration. Availability, allowed output leakage and platform-specific side channels require separate treatment.

## Implementation references

WebAuthn verification uses [Yubico's Fido2Server](https://developers.yubico.com/python-fido2/API_Documentation/autoapi/fido2/server/index.html); cryptographic primitives use [cryptography's AEAD API](https://cryptography.io/en/latest/hazmat/primitives/aead/). The gateway accepts compatible standard authenticators rather than restricting login to an Ankhor brand or attestation certificate. No FIDO certification claim is made.
