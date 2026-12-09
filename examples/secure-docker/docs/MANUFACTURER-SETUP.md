# Manufacturer setup

**DEMO ONLY. DO NOT USE IN PRODUCTION.**

Use Windows, Python 3.12 with the Python launcher, Docker Desktop using Linux containers, and an Ankhor key. Close other programs using its CDC port. The key can retain its real FIDO2 accounts. Hardware recovery needs an unused OTP application; existing OTP configuration is never reset by these tools.

For Linux commands, see [Linux setup](LINUX-SETUP.md). Short command guides for both platforms are in the example root.

## 1. Prepare the tools

Run PowerShell in `examples/secure-docker`:

```powershell
.\Setup-Environment.ps1
```

This installs the local bridge and manufacturer tooling. It does not access the key.

Find the key's COM port in Device Manager under Ports (COM & LPT). Replace `COM4` in all following commands with that port.

## 2. Set a BYO PIN only if the key has none

If you already know the key's BYO PIN, skip initialization.

```powershell
.\Initialize-Key.ps1 -Port COM4
```

Choose and confirm a PIN locally. Touch and release the key when requested. The command refuses to replace an existing PIN. Unplug and reconnect the key after running it, even if it reports that a PIN already exists. FIDO2 remains unchanged.

If initialization cannot open the secure channel, the key may retain a previous secure session. This does not indicate whether a PIN exists. Close other key tools, unplug and reconnect the key, confirm its COM port, then run initialization again. The status check does not submit a PIN.

The customer can change this BYO PIN after signing in. A manufacturer supplied PIN must be unique to the device and handed over separately. There is no shared default password.

## 3. Build and bind

For a portable license that follows the key:

```powershell
.\Build-Demo.ps1 --port COM4
```

To also restrict the release to a customer host MAC:

```powershell
.\Build-Demo.ps1 --port COM4 -Mac AA-BB-CC-DD-EE-FF
```

Obtain that address from the customer's host using `getmac`. Do not use a Docker interface address.

The builder prompts for the existing BYO PIN once. It automatically selects unused signing and encryption slots. An explicit `-Slot 2` may reuse an existing compatible signing identity; it never overwrites an occupied signing slot. Unknown firmware or failed ML DSA operations stop the build without a classical fallback.

The build creates:

1. `.demo/manufacturer/IMAGE_UID/`: private issuer key, encrypted recovery archive, private recovery key and warning. Keep this folder with the manufacturer.
2. `.demo/customer/`: customer image archive, signed encrypted release, launcher, offline dependency wheels and customer instructions.
3. `ankhor-manufacturer:demo`: plaintext manufacturer toolbox. Never send this image to the customer.
4. `ankhor-delivery:licensed`: encrypted customer image.

Record the printed image UID and key fingerprint. The image UID is a public identifier and the OTP activation input. It is not the private recovery key or TOTP secret.

The default license is valid for 8,760 hours. Use `-Hours` to change that demonstration period. Host clock expiry is not resistant to rollback.

The output directory must be new. For another build, use `-Output .demo/customer-next`. If image export or dependency download fails after binding succeeds, resume with:

```powershell
.\Export-Customer.ps1 -Release .demo/customer
```

Do not repeat hardware provisioning merely to retry an image build or download.

If Docker reports a registry TLS timeout while building the runtime or manufacturer image, provisioning has not started. Restore Docker's network connection and rerun the build command. Both `-Port COM4` and `--port COM4` are accepted.

## 4. Configure recovery on the original key

Unplug and reconnect the key. Replace IMAGE_UID with the printed 32 character UID:

```powershell
.\Setup-Recovery.ps1 -Port COM4 -Uid IMAGE_UID
```

The first run sets the unused OTP application's activation input to the image UID. Touch the key when requested. It stops and asks you to unplug and reconnect.

After reconnecting, run the same command again. It imports the separate per image TOTP secret and checks a real hardware code against the manufacturer record. It never resets OTP or FIDO2. If OTP is already configured without this setup record, it stops without an activation attempt.

Back up the complete private manufacturer record securely. Protect `recovery.key` separately from `recovery.json`. A TOTP code alone cannot open that archive or issue a replacement image.

## 5. Deliver and check

Send only the complete `.demo/customer` folder and the licensed key. Send the existing BYO PIN through a separate channel. Do not send the repository workspace, manufacturer image, private records or `work/compiled`.

Follow [Customer setup](CUSTOMER-SETUP.md) on the target computer. Confirm a calculation succeeds and that removal blocks the next calculation. Verify that a different key is rejected before a BYO PIN attempt. Test PIN changes using a dedicated test key before handing a production device to anyone.

Do not erase BYO on a key with unrelated BYO data just to test the example. BYO erasure affects every stored BYO key and secret.

## Implementation locations

The plaintext workload is `examples/vendor/algorithm.c`. `Dockerfile.manufacturer` builds the manufacturer toolbox. Windows orchestration performs USB provisioning through the host Python tool because Docker Desktop does not directly expose Windows COM ports. The final customer Docker build sees only the encrypted delivery context.

The manufacturer toolbox also exposes `python -m ankhor_secure.manufacturing_cli`. Native Linux orchestration uses `Build-Demo.sh` and the same host USB bridge. Customer exports include launchers and offline wheels for both Windows and Linux x86_64.
