# Hostile-root threat model

The attacker is the legitimate customer's administrator. They control the kernel/hypervisor, Docker daemon and image layers, processes, debugger, filesystem, clock, snapshots, network, USB mediation and all software on that host. They may possess and legitimately activate the licensed Ankhor key. Open-source protection code is fully known. The vendor signing key and trusted packaging environment are outside this attacker boundary. Resistance to invasive device extraction is not established by this POC.

| Property | Result / limit |
|---|---|
| Copied encrypted package without key, before any authorized decryption | Intended device-bound at-rest protection, conditional on hardware primitive/security; functional round trip validated on 2026-11-23, not a device security audit |
| Tampered package or entitlement | Rejected by the unmodified implementation; root can replace the verifier |
| Replay an old presence signature | Rejected against a fresh challenge by the unmodified agent |
| Key removed | Next fresh unmodified call fails; in-flight or captured workloads can continue |
| Wrong physical key | Intended unwrap/proof failure; simulator negative test passes, hardware test pending |
| Copy already decrypted library or captured data key | Attacker succeeds; executable bytes are in host memory |
| Patch SDK / agent to ignore license or FIDO2 | Attacker succeeds; policy checks are host-controlled |
| Restore snapshot / roll back host clock | Can bypass local license expiration; expected test demonstrates clock rollback |
| Relay USB requests to an authorized key elsewhere | Not prevented; possession is not geographic or host locality |
| Use key as an unwrap/sign oracle after activation | Device does not inspect vendor license, release measurement or user authorization |
| Restore simulator file | All software secrets are cloneable; simulation is not hardware security |
| Same-host gateway and internal network | Useful application isolation, no confidentiality or access-control boundary against root |
| Denial of service | Host root can always stop, detach, modify or destroy its local deployment |

## Licensing is not confidentiality

A signed license authenticates the vendor's grant. It does not prove that untrusted software enforces the grant. The agent checks version/deployment/feature/time policy for the normal path. The device cannot distinguish an authorized invocation from a patched program requesting the same unwrap/sign operation. Once the unwrapped data key or decrypted library is captured, the attacker need not preserve the license checks at all.

Confidentiality asks whether the algorithm or secret can be extracted. AES-GCM protects the delivered bytes while encrypted. It does not protect bytes after decryption into ordinary host memory. `memfd`, read-only filesystems, non-root container users, dropping capabilities and private container networks reduce routine exposure; none changes the hostile-root result.

## FIDO2 is user authentication

The gateway verifies RP ID, exact origin, challenge, signature, user presence and verification; it consumes challenges once, uses finite validity windows, checks non-zero counters, binds a transaction to an HttpOnly cookie, and requires an out-of-band enrollment token. It supports counterless passkeys. It does not authenticate the Docker host, prove code measurement, impose manufacturer attestation policy, or prevent host root from altering the credential database or bypassing the gateway. Keep the FIDO2 credential separate from the BYO signing and wrapping functions.

## Authentication sequencing and the remaining root bypass

As of 2026-11-24, normal sign-in verifies the BYO password with ACTIVATE and
immediately RELEASES BYO for FIDO2. It does not open the payload bundle, unwrap
the workload key, or decrypt the workload during this password step. Enrollment
also does not authorize a workload unlock. Only after successful WebAuthn login
does the gateway call the bridge confirmation path, which restores BYO and
verifies the encrypted workload. Subsequent calculations request fresh unlocks.
Provisioning/build verification is separate: it handles vendor-side plaintext
and performs a wrapping/decryption check before user enrollment; this local
all-in-one development setup is not a confidential delivery environment.

This fixes early decryption in the unmodified application. It does not make MFA
hardware-enforced. The bridge confirmation endpoint accepts a software ticket
and its local API token, not an independently verified WebAuthn assertion. Root
can obtain that API token, alter the gateway, or drive an activated key directly.
The BYO password itself is checked by the device, but enters through the untrusted
host. Root can capture it or use an authorized activation. Neither an extra
host-side verifier nor hiding the endpoint changes this trust boundary.

Stronger authorization would require a verifier outside customer-controlled
software and device enforcement of its authorization. A future firmware protocol
would need to bind a one-use authorization to a fresh device challenge, the
specific release, intended operation and recipient; retain independent credential
and policy trust anchors; and prevent bypass through the existing raw unwrap
commands. A FIDO2 assertion alone is not proof that the recipient host is safe.
No such firmware enforcement is implemented or claimed here.

Confidential execution additionally requires an attested protected recipient
(e.g. a confidential VM the customer cannot administer internally). The workload
key must be released encrypted to a recipient key bound to verified attestation,
and remain inside that protected environment. A verifier/key service would check
approved code and policy, disabled debugging, fresh evidence and acceptable
security versions before release. The Windows bridge would relay ciphertext
only. Existing BYO plaintext-key release must not remain an alternate path.
This needs compatible hardware and a redesigned release protocol, not a Docker
configuration change. Licensing and FIDO2 would authorize release; the protected
execution boundary would provide memory confidentiality under its stated threat
model. Host denial of service and deliberate workload outputs remain outside
that guarantee.

## Known implementation limits

Single device, release, payload and administrator; no multi-key recovery, account administration, distributed gateway state, automatic renewal, revocation service, persistent audit log, universal OCI image transformer, C/C++ client SDK, or TEE integration. The SDK is Python calling a C ABI sample. Manifest/entitlement verification is local. The simulator and real edge algorithm deliberately have different profile identifiers. The legacy CDC channel is unauthenticated/malleable. Hardware reset/mode/PIN lifecycle needs a dedicated-device test. Source inspection is not a complete firmware vulnerability audit.

Production hardening (separate from the root-confidentiality problem) includes rate limits at the edge, trusted HTTPS termination, permissioned persistent gateway storage, credential recovery, dependency/image provenance with reviewed hashes/digests, multi-process state coordination, bounded concurrency, operational monitoring and independent cryptographic review. No production-readiness claim is made.
