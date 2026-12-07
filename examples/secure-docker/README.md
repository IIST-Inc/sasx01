# Secure Docker example

A local demonstration of encrypted container delivery, hardware-dependent unlocking, and FIDO2/WebAuthn sign-in. It includes a builder, host agent, Python client, and C workload example.

> **The public release provides an unsigned secure channel that remains usable. Signed secure channels and customized security functions are paid offerings. Contact the IIST business service team for commercial options.**

Secure-channel signing is separate from the signed package manifests and licenses used by this example.

Run this example on a trusted host with trusted administrators. Decrypted workloads run in host memory; encrypted delivery does not provide confidential execution. Read the [deployment requirements](docs/THREAT-MODEL.md) before use.

New example code is MIT licensed. Bundled UI assets and fonts retain their separate licenses; see [third-party notices](THIRD-PARTY.md).

## Run the prepared Windows demo

Requirements: Windows, Python 3.12, Docker Desktop with Linux containers, and a compatible Ankhor key with USB CDC support. Dependencies are pinned in `requirements.lock`. The example communicates directly over USB CDC and does not require a separate SDK.

```powershell
# From the sasx01 repository root:
Set-Location examples\secure-docker
.\Start-Demo.ps1
# Use -Build after changing source; use -Port COMxxx if the USB port changed.
```

Open **http://localhost:8080**, using `localhost` exactly.

- **First use:** expand First-time setup and enter the operator setup code from `.demo/runtime/enrollment-token.txt`. Choose and confirm your BYO password, explicitly approve preparation, and touch the key when prompted. Follow the unplug/reconnect prompt after creating a password. Existing BYO passwords are preserved. Setup creates a signing key only in an empty selected slot and prepares the device-bound release.
- **Daily sign-in:** enter your BYO password, then complete FIDO2 authentication. The browser may separately request your authenticator's FIDO2 PIN.
- **Try it:** after sign-in, calculate `3` to get `16`. Keep the key connected during use.
- **Reset demo:** enter the current setup code and type `RESET DEMO`. This clears application enrollment and sessions and generates a new setup code. Save the new code; the original bootstrap file is not updated. The USB BYO password, signing slots, and authenticator credentials remain unchanged.

The example supports one administrator. Check the password carefully: device retry limits apply. Do not automate password retries.

## Prepare a fresh checkout

Do this only when `.demo` does not already exist. The demo generator refuses to overwrite existing material. Close other CDC tools before accessing the port.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install -e .
docker build --output type=local,dest=work/compiled examples/vendor
.\.venv\Scripts\ankhor-cdc.exe trng --port COM7 --output work/setup-code.txt
.\.venv\Scripts\ankhor-demo.exe --payload work/compiled/libworkload.so --setup-code-file work/setup-code.txt
.\Start-Demo.ps1 -Build
```

Replace `COM7` with your device's port. `ankhor-cdc trng` saves a hardware-generated setup code without changing the device password. The generator creates local vendor material and simulation artifacts. The Windows demo uses the hardware release created during explicit browser setup.

Example licenses last 24 hours. Use the builder's `license` command to issue a replacement to a new file while preserving the bundle and vendor identity.

The gateway uses loopback port 8080; the Windows bridge uses loopback port 8093. Docker Desktop accesses the bridge through `host.docker.internal`. Keep these services local and close other CDC clients before using the device.

```powershell
.\Stop-Demo.ps1
```

This preserves enrollment, setup code and USB device data. Reconnect the key before starting a new device session.

## Files to distribute versus retain

| Location | Treatment |
|---|---|
| `.demo/delivery/` | Encrypted release, vendor public key and minimal image recipe; safe *sample* delivery context |
| `.demo/vendor/` | Private vendor signing key; trusted vendor machine only |
| `.demo/runtime/` | Local credentials and runtime material; keep private and outside the image build context |
| `work/compiled/` | Plaintext sample library; vendor-only build output |

Build delivery images only from the encrypted bundle and public key. Keep plaintext libraries, private keys, and runtime credentials outside the delivery image and its build context.

## Real hardware workflow

Use a dedicated test key and confirm its port and firmware with `ankhor-inspect`. Provision the signing slot under trusted operator control.

```powershell
.\.venv\Scripts\ankhor-inspect.exe
.\.venv\Scripts\ankhor-inspect.exe --port COM7
# Only if you deliberately want to CREATE an unused signing slot:
.\.venv\Scripts\ankhor-builder.exe provision-signing-slot --port COM7 --slot 0
.\.venv\Scripts\ankhor-builder.exe init-vendor --directory work/vendor-hardware
.\.venv\Scripts\ankhor-builder.exe build --port COM7 --slot 0 --payload work/compiled/libworkload.so --vendor-key work/vendor-hardware/vendor.key --output work/hardware.ankhor --release 0.1 --deployment lab-hardware-001
.\.venv\Scripts\ankhor-builder.exe license --bundle work/hardware.ankhor --vendor-key work/vendor-hardware/vendor.key --output work/hardware-license.json --hours 24
```

Replace COM7 with the actual port. PINs are prompted without echo. Provisioning creates a signing key only in an empty slot and does not create or reset the BYO PIN. Record the provisioned signing-key fingerprint. The target device must be connected during packaging.

For Linux Docker deployment, build a delivery image containing the hardware bundle/public key, put its signed license at `.demo/runtime/license.json`, and supply the existing BYO PIN in `.demo/runtime/byo-pin.txt` for this local example. Use `compose.hardware.yaml` as an override:

```sh
ANKHOR_PORT=/dev/ttyACM0 ANKHOR_SLOT=0 docker compose -f compose.simulator.yaml -f compose.hardware.yaml up -d
```

The hardware override rejects simulation bundles. For Windows COM devices, use the Windows host agent or configure USB passthrough explicitly. Restrict access to PIN and token files to trusted operators. Reconnect the key between device sessions and do not retry PINs automatically.

See [Architecture](docs/ARCHITECTURE.md) and [Deployment requirements](docs/THREAT-MODEL.md) for the example's operation and intended environment.
