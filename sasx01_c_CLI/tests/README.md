# C hardware acceptance

**Destructive: use a disposable key.** This suite resets all four CLI
applications, erasing their PINs, records, and keys. FIDO2 is excluded.

From `sasx01_c_CLI`, build with `make hardware-suite`, then run:

```text
./build/current/host/bin/run_hardware_suite --port /dev/ttyACM0 --force
```

Only the C compiler and C dependencies are required. This uses the same platform
support as the C CLI. Existing applications must use the test PIN (`123456` by
default); use `--pin` to supply another disposable test PIN. Do not use a production
PIN. Before each PIN or reset operation, press Enter when ready and approve touch
if requested by the device. A timeout fails the test; it does not retry PINs.

The suite checks application lifecycle and PIN changes; API key, password and
TOTP add/list/read/delete; BYO key derivation, edge encryption, ECDH pairing,
AES roundtrips, secret storage and P-256 signing; and secure-channel information
and random-data reads. Signatures and TOTP are checked on the host.

On firmware **x.17.0 and later**, it also checks all ten PQC operations,
host verification of ML-DSA-65, and both ML-KEM-768 directions against host AES.
These host checks require OpenSSL 3.5+ with ML-DSA and ML-KEM enabled. Missing PQC
support stops the suite before the first reset. The CLI itself does not need
these host algorithms just to send PQC commands.
See [OpenSSL ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
and [ML-KEM](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/).

Firmware **x.16.x skips PQC with a warning and sends no PQC requests**. Existing
functions are still tested. Firmware x.16.x holds the current official FIDO
certifications; this suite does not test or confer certification.

Exit status is 0 on success, 1 for a failed check and 2 for invalid arguments.
Success leaves all four application PINs and records empty. On failure, test
data or the temporary PIN (`654321`, or `123456` if that was the supplied PIN)
may remain. The suite prints concise results and writes no logs or evidence files.
Power-cycle persistence, stress, fault injection, and exhaustive boundary tests
are outside this customer acceptance suite.
