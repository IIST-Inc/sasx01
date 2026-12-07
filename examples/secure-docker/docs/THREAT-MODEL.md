# Deployment requirements

This example demonstrates encrypted delivery and hardware-dependent unlocking on a trusted host. Use it for local evaluation and integration.

- Trust the host administrators and keep the operating system and dependencies maintained.
- Decrypted workloads execute in host memory. The example does not provide confidential execution against host administrators.
- Keep vendor signing keys and plaintext build outputs on the trusted packaging machine. Deliver only the encrypted bundle and public verification key.
- Keep runtime credentials private and restrict access to persistent storage.
- Use the supplied loopback configuration for local evaluation. Any non-local deployment requires HTTPS and an exact WebAuthn origin and RP ID configured for that deployment.
- Use hardware mode for device-backed operations. Simulation mode is for software demonstrations.
- Follow device PIN retry limits and use a dedicated key for setup and acceptance testing.

## Secure-channel options

**The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

Package signatures, software licenses, and FIDO2 user authentication serve separate purposes from secure-channel signing.
