# Ankhor Secure Docker — first proof of concept

Experimental builder, host agent, Python SDK with a C workload example, and FIDO2/WebAuthn gateway. The newly written code is MIT licensed. The copied IIST WEB_toolkit UI assets retain their proprietary license and Kufam retains its OFL; this assembled local demo is not cleared for public redistribution. See `static/vendor/iist-web-toolkit/PROVENANCE.json` under `src/ankhor_secure/`.

**The customer controls host root, Docker, storage, networking, time and process memory. This prototype provides encrypted delivery and demonstrates hardware-dependent unlocking. It does not provide confidential execution against that customer.** Licensing and user authentication are separate controls; neither makes host memory confidential.

The real CDC adapter is based on inspected Ankhor key1 firmware/API source. Identity, mode, activation, BYO password status and TRNG were exercised on COM220 (firmware 0.17.0). Live password + FIDO2 testing on 2026-11-23 verified BYO encryption/decryption, device signing, workload recovery, and failure when USB was removed; see docs/VALIDATION.md. The old demo used a software device for workload unlocking, even when WebAuthn used a real key. The updated Windows profile has no simulator fallback and clearly reports setup required until real wrapping succeeds.

## What is implemented

| Component | First implementation |
|---|---|
| Builder | AES-256-GCM payload encryption; random 32-byte data key; device-bound wrapping; Ed25519 signed manifest |
| Agent | Pinned vendor verification key; separately signed entitlement; release/deployment/device binding; fresh P-256 proof; unwrap on every request |
| SDK | Python client; Linux in-memory file loading of a small C shared library; fresh agent check before every calculation |
| Gateway | Standard WebAuthn registration/login, user verification required, one administrator, persistent credential and counter, single-use challenges, 15-minute sessions |
| Hardware adapter | CDC framing, legacy P-256 ECDH/CTR session, BYO activation, explicit IV reset, edge encryption/decryption, signing/public-key retrieval |
| Tests | Tampering, wrong identities, replay, expiration, removal, WebAuthn failures, legacy-channel malleability, and expected root-capture/clock-rollback limitations |

No firmware was modified or flashed. No existing PIN, slot or device data was changed. The private firmware sources and operational secrets are not bundled here. No repository has been published.

## Run the prepared Windows demo

Project: `examples/secure-docker/` inside the `sasx01` repository. Requirements: Windows, Python 3.12, Docker Desktop with Linux containers, and an Ankhor key1 with the inspected CDC protocol. Dependencies are pinned in `requirements.lock`; this original experimental adapter is not a released SASX01 SDK integration. It communicates directly over USB CDC and does not invoke the CLI or require the private SASX01 SDK.

```powershell
# From the sasx01 repository root:
Set-Location examples\secure-docker
.\Start-Demo.ps1
# Use -Build after changing source; use -Port COMxxx if the USB port changed.
```

Open **http://localhost:8080**, using `localhost` exactly. The default light UI uses WEB_toolkit 0.2.0: website-aligned Kufam typography, deep teal contrast, real brand/product imagery, circuit accents and glass surfaces.

The shared component source lives in `WEB_toolkit`, beside this repository's checkout.
Only its CSS, fonts, icons and brand assets are copied into this demo.
The component gallery and toolkit documentation remain in `WEB_toolkit`. After
changing it, run its `npm run build` and `npm run check`, then this project's
`Sync-WebToolkit.ps1` and `Start-Demo.ps1 -Build`. The sync script records each
vendored file's hash. Application CSS owns composition; the toolkit owns surfaces,
controls and states. `UI_toolkit` and the production `site` are read-only design
references, not automatically changed consumers.

- **First use:** expand First-time setup and enter the operator setup code from `.demo/runtime/enrollment-token.txt`. Choose and confirm your BYO password (8–32 UTF-8 bytes for a new password), explicitly approve preparation, then press and release the key when it requests confirmation. After creating a new password, the page asks you to unplug/reconnect the key and refresh before continuing with the same password. This avoids an activation-state inconsistency in the inspected firmware. An existing BYO password is never overwritten. Setup then creates a signing key only when the selected slot is empty, builds a real device-bound release and verifies its unwrap. No setup is performed just by opening the page.
- **Daily sign-in:** enter your password, then confirm with FIDO2. Password verification does not unwrap or decrypt the workload. The normal path first decrypts after successful FIDO2 login; the gateway still enforces this order in host-controlled software, not firmware. The password is the BYO unlock credential, not the workload encryption key or the enrollment code. The browser may separately request the authenticator's FIDO2 PIN. Standard UV-capable authenticators can handle FIDO2; the Ankhor CDC device performs BYO crypto.
- **Try it:** after sign-in, calculate `3` to get `16`. Every normal calculation requests a fresh device signature and unwrap. No password is written to disk by the app. The bridge keeps an ephemeral password copy for at most the 120-second MFA window: it releases BYO for FIDO2's shared crypto engine, restores BYO once after verified MFA, and discards that copy. It does not retry failed activations. Python cannot guarantee erasure of every memory copy; host root can inspect requests and process memory.
- **Reset demo:** enter the current setup code and type `RESET DEMO`. This clears app enrollment and sessions, and requests a new 32-byte TRNG value from Ankhor. Save the new setup code shown in the dialog. The old code is invalid; subsequent restarts preserve the new code's hash in SQLite. The original bootstrap file is not updated by browser reset. The USB BYO password, signing slots and authenticator's stored credentials are unchanged.

The saved FIDO2 enrollment from the earlier simulator demo is retained. If present, it can be used after real BYO setup; use Reset demo only to deliberately enroll again. One admin is supported; a new BYO password submission invalidates earlier hardware tickets. No automatic password retries occur. The bridge refuses to spend the final remaining firmware password attempt, which can reset BYO data on failure.

## Prepare a fresh checkout

Do this only when `.demo` does not already exist. The demo generator refuses to overwrite existing material. Close other CDC tools before accessing the port.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install -e . pytest==9.2.0
.\.venv\Scripts\python.exe -m pytest -q
docker build --output type=local,dest=work/compiled examples/vendor
.\.venv\Scripts\ankhor-cdc.exe trng --port COM220 --output work/setup-code.txt
.\.venv\Scripts\ankhor-demo.exe --payload work/compiled/libworkload.so --setup-code-file work/setup-code.txt
.\Start-Demo.ps1 -Build
```

`ankhor-cdc trng` is this POC's headless USB CDC CLI: it sends the inspected key1 command `0x01` (the same TRNG operation as the Ankhor CLI), saves 32 hardware-random bytes as 43 base64url characters, and has no software fallback. It does not set or attempt a password. Internal service/session credentials still use OS randomness; they are distinct from the hardware-generated setup code. The initial generator creates explicitly simulated test artifacts plus the local vendor material. The Desktop profile does not run that simulator; real hardware artifacts are created separately by explicit browser setup under `.demo/runtime/hardware/`.

Licenses last 24 hours. The builder's `license` command can issue a replacement to a new file; preserve the existing bundle and vendor identity. Expiry is a host-side policy, not root-resistant enforcement.

The Windows bridge listens on loopback port 8093 with a bearer credential, no browser Origin access and no access logging. Docker Desktop reaches it via `host.docker.internal`; this was verified locally. The gateway publishes only loopback port 8080. The bridge keeps the CDC session open; do not run another CDC client concurrently. BYO and FIDO2 coexistence on the same physical key still needs the interactive test. For non-local use, configure real HTTPS termination and an exact origin/RP ID; this lab is not production deployment guidance.

```powershell
.\Stop-Demo.ps1
```

This preserves enrollment, setup code and USB device data. Reconnect the key before restarting if its legacy secure CDC session was active when the process stopped.

## Files to distribute versus retain

| Location | Treatment |
|---|---|
| `.demo/delivery/` | Encrypted release, vendor public key and minimal image recipe; safe *sample* delivery context |
| `.demo/vendor/` | Private vendor signing key; trusted vendor machine only |
| `.demo/runtime/` | Local lab tokens, entitlement, simulator secret; not part of image build context |
| `work/compiled/` | Plaintext sample library; vendor-only build output |
| `work/captured-workload.so` | Deliberately captured plaintext from the hostile-host test; never ship as protected content |

The runtime Docker context is an explicit allowlist. The delivery image only adds the encrypted bundle and public key. Encrypting a library after copying it into an earlier delivery image layer would leak it; the sample compiles on the vendor side, outside the delivery image. The sample source and its build cache are intentionally visible on this development machine.

## Real hardware workflow

Read `docs/FIRMWARE-INSPECTION.md` first. Use a dedicated test Ankhor key with an existing BYO PIN. The inspected local firmware revision may differ from the firmware on the USB key. Do not assume compatibility from VID or product name alone.

```powershell
.\.venv\Scripts\ankhor-inspect.exe
.\.venv\Scripts\ankhor-inspect.exe --port COM7
# Only if you deliberately want to CREATE an unused signing slot:
.\.venv\Scripts\ankhor-builder.exe provision-signing-slot --port COM7 --slot 0
.\.venv\Scripts\ankhor-builder.exe init-vendor --directory work/vendor-hardware
.\.venv\Scripts\ankhor-builder.exe build --port COM7 --slot 0 --payload work/compiled/libworkload.so --vendor-key work/vendor-hardware/vendor.key --output work/hardware.ankhor --release 0.1 --deployment lab-hardware-001
.\.venv\Scripts\ankhor-builder.exe license --bundle work/hardware.ankhor --vendor-key work/vendor-hardware/vendor.key --output work/hardware-license.json --hours 24
```

Replace COM7 with the actual port. PINs are prompted without echo, one attempt only. Slot provisioning is an explicit mutation and refuses to overwrite an occupied slot. It does not create/reset the BYO PIN. The builder never silently creates a signing slot. Manufacturing-certified device identity and physical-touch pairing are not implemented: enroll under trusted vendor custody and record the signing-key fingerprint.

The first implementation requires the target device at packaging time to wrap the data key. It does not implement offline public-key wrapping or multi-recipient packages. Signing-key possession binds the package to a provisioned key; the UID alone is not trusted authentication.

For Linux Docker deployment, build a delivery image containing the hardware bundle/public key, put its signed license at `.demo/runtime/license.json`, and supply the existing BYO PIN in `.demo/runtime/byo-pin.txt` for this lab. Use `compose.hardware.yaml` as an override:

```sh
ANKHOR_PORT=/dev/ttyACM0 ANKHOR_SLOT=0 docker compose -f compose.simulator.yaml -f compose.hardware.yaml up -d
```

The override removes the simulator mount and rejects simulation bundles. Windows COM ports do not directly map into Linux containers: either use an explicitly configured USB passthrough or run the agent on Windows with its CLI and configure the container's agent URL/network. Host root can read unattended PIN/token files. Replug between CLI sessions if the legacy firmware retains its ECDH session after closing CDC; do not retry PINs automatically.

## Reproduce the container security demonstration

Use an isolated test Compose project so its synthetic credential never replaces your own login:

```powershell
docker compose -p ankhor-poc-smoke -f compose.simulator.yaml up -d
.\.venv\Scripts\python.exe tests/container_smoke.py
docker compose -p ankhor-poc-smoke -f compose.simulator.yaml down -v
```

Stop the regular demo first if it owns port 8080. The test performs actual WebAuthn verification with a synthetic authenticator, invokes the encrypted C library, captures the decrypted library as a host administrator could, stops the agent, confirms a fresh normal request fails, and runs the captured library in a separate container with **no network or key**. That last success is the expected confidentiality failure, recorded in `work/container-smoke.json`.

See `docs/ARCHITECTURE.md`, `docs/THREAT-MODEL.md` and `docs/VALIDATION.md` for the exact security boundary and remaining hardware work.
