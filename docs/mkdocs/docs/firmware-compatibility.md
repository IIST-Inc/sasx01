# Firmware Compatibility

!!! warning "Firmware compatibility"

    **PQC requires firmware `x.17.0` or later.** On `x.16.x`, PQC requests are
    blocked locally with a compatibility warning; existing non-PQC commands remain available.
    **Firmware `x.16.x` holds the current official FIDO certifications.** Those
    certifications must not be assumed to cover firmware `x.17.x` or later.

| Firmware | Existing commands | PQC |
| --- | --- | --- |
| `x.16.x` | Available | Blocked locally |
| `x.17.0` or later | Available | Enabled |
| Unknown / unreadable | Available | Blocked until version discovery succeeds |

PQC operations include ML-DSA-65 and ML-KEM-768. On `x.16.x`, both CLIs
warn that the firmware is incompatible and send no PQC command. Existing
non-PQC commands remain available.

Run `info` to check the connected device's firmware before using PQC.

## Hardware acceptance

Each language includes a destructive acceptance suite under its `tests/`
directory. Use a disposable key and follow that directory's README. Firmware
x.16.x runs existing operations and skips PQC with a warning; x.17.0 and later
also runs ML-DSA-65 and ML-KEM-768 checks with host verification. Missing host
PQC libraries stop the suite before any reset.

These suites test CLI functionality, not FIDO certification. Passing on one
firmware release does not certify other releases.
