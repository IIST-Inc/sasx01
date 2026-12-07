# Secure Docker example

The only application example currently included is
[Secure Docker](secure-docker/README.md), an experimental demonstration of encrypted
container delivery, hardware-dependent unlocking, and FIDO2 authentication.

It includes its own device protocol adapter and does not require a separate SDK.
See its README for setup, tests, limitations, licenses, and teardown instructions.
A hostile host administrator can still capture running plaintext.
