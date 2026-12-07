# Firmware protocol notes

The adapter uses the documented CDC command interface. See the
[command reference](https://github.com/IIST-Inc/ankhor-tools/blob/47c93e2567e22165c9a1e3ff2958ad376bcd90c2/command-reference/index.html)
and [scenario cookbook](https://github.com/IIST-Inc/ankhor-tools/blob/47c93e2567e22165c9a1e3ff2958ad376bcd90c2/scenarios/index.html).

## Commands used by the adapter

| Command | Opcode | Observed contract |
|---|---|---|
| GET_INFO | `00` | Model NUL string; name 32 bytes; UID 32 bytes; version 3 bytes; trailing text |
| Secure channel | `02` | Host P-256 public key X||Y 64 bytes; device public key returned; raw ECDH shared secret used for AES-CTR |
| Check/change mode | `03` / `04` | BYO mode is `04`; switching is refused while another app is active |
| Activated/activate/release | `13` / `14` / `15` | PIN is 1–32 bytes; activated status byte is zero when active |
| Set IV | `33` | 16-byte IV; resets cached CBC context index |
| Edge encrypt/decrypt | `37` / `38` | Exactly 32-byte input and 32-byte output |
| Signing slot status | `40` | Bitmask of eight slots |
| Sign digest | `41` | Slot plus SHA-256 digest; P-256 ECDSA signature r||s, 64 bytes |
| Generate signing slot | `42` | Explicit provisioning; occupied slots rejected in inspected firmware |
| Public signing key | `45` | Slot; P-256 X||Y, 64 bytes |

## Security properties

Edge encryption/decryption returns data to the host. It is not AES-KW and has no
AEAD tag. The example wraps a random data key, resets IV before each operation,
authenticates the envelope with a vendor signature, and authenticates payload
and metadata with AES-GCM. Host administrators can bypass host-side checks;
the device does not enforce the release or license.

The adapter serializes operations and resets IV before each wrapping direction.
Seeded key derivation is not used. The signing API does not expose the private
key, but this does not establish that private material never exists in MCU RAM.

The legacy ECDH/AES-CTR channel has additive checksums, without an authenticated
handshake transcript, MAC, replay defense, or device attestation. It is not
authenticated encryption and cannot hide secrets from the host terminating it.
Initial PIN setup requires presence; ordinary activation and signing-slot
commands do not establish a fresh touch. The example does not claim otherwise.

## Hardware acceptance

Before deployment, confirm the device and firmware, read GET_INFO, select a test
BYO PIN and unused signing slot, verify P-256 proof against a pinned public key,
exercise repeated wrapping with explicit IV reset, reconnect, try a second key,
and test CDC/FIDO2 coexistence and session errors. Use test-only values in traces.

No generic key unwrap, measured-runtime attestation, trusted expiry clock,
rollback-resistant license counter, or arbitrary protected algorithm execution
is provided by this example.
