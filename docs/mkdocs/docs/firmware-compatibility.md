# Firmware Compatibility

> **PQC requires firmware `x.17.0` or later.** On `x.16.x`, PQC requests are
> blocked locally with a compatibility warning; existing non-PQC commands remain available.
> **Firmware `x.16.x` holds the current official FIDO certifications.** Those
> certifications must not be assumed to cover firmware `x.17.x` or later.

| Firmware | Existing commands | PQC |
| --- | --- | --- |
| `x.16.x` | Available | Blocked locally |
| `x.17.0` and later feature versions | Available | Enabled |
| Unknown / unreadable | Available | Blocked until version discovery succeeds |

The first version component identifies the product family. PQC requires a feature
version (second component) of at least 17. This includes ML-DSA-65 and ML-KEM-768.
Historical experimental `x.16.250` builds are also blocked.

Both C and Python check requests before transmission, including `raw` commands.
The guarded hexadecimal IDs are `60`, `61`, `62`, `63`, `65`, `70`, `71`, `72`,
`79`, and `7A`. Setting the sequence bit does not bypass the check.

An uncached version is discovered with one read-only `info` request. Once a
16.x version is known, PQC attempts send no further requests and report:

```text
Warning: firmware 1.16.2 is not compatible with PQC; requires x.17.0 or later. No PQC command sent.
```

Disconnects and failed info refreshes clear the cache. Legacy commands do not
require version discovery.

## Hardware acceptance

Each language includes a destructive acceptance suite under its `tests/`
directory. Use a disposable key and follow that directory's README. Firmware
x.16.x runs existing operations and skips PQC with a warning; x.17.0 and later
also runs ML-DSA-65 and ML-KEM-768 checks with host verification. Missing host
PQC libraries stop the suite before any reset.

These suites test CLI functionality, not FIDO certification. Passing on one
firmware release does not certify other releases.
