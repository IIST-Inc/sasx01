# Customer setup

**DEMO ONLY. DO NOT USE IN PRODUCTION.**

These commands use Windows. For Linux use the supplied `QUICKSTART-CUSTOMER-LINUX.md` and `LINUX-SETUP.md` in the exported folder, or [Linux setup](LINUX-SETUP.md) in the repository.

You need the complete customer folder, its licensed Ankhor key, the existing BYO PIN, Python 3.12 with the Windows Python launcher, and Docker Desktop using Linux containers.

The image is bound to one Ankhor signing identity. Reset demo cannot authorize another key. FIDO2 settings and existing accounts are never reset or changed by this example.

## 1. Install offline components

Open PowerShell in the supplied customer folder:

```powershell
.\Setup-Environment.ps1
docker load --input customer-image.tar
```

The supplied wheels install the bridge without contacting a package server. Python and Docker Desktop must already be installed. The manufacturer folder contains wheels for its Windows Python 3.12 platform.

## 2. Connect and start

Plug in the licensed key and find its COM port in Device Manager under Ports (COM & LPT):

```powershell
.\Start-Demo.ps1 --port COM4
```

Replace COM4 with your port. Omitting the port on Windows shows guidance and starts nothing. The script retains `/dev/ttyUSB0` as its parameter default, but the supplied process management is Windows specific.

Open **http://localhost:8080**, using localhost exactly.

Startup extracts only the signed encrypted release and public issuer key from the image. It creates a random local setup code and bridge access token. It never generates a license or manufacturer key.

Docker state is separated by image UID. The supplied interface uses port 8080, so stop one demo before starting another. Keep the same customer folder when installing a replacement for the same UID so the local setup code is retained. If you move that UID to a fresh folder while its Docker database still exists, use Reset demo with the new folder's setup code to clear the previous enrollment.

## 3. Enroll and sign in

1. Read the setup code from `.demo/runtime/enrollment-token.txt`. Keep it private.
2. Enter that code and the existing BYO PIN in the browser.
3. Leave **Require FIDO2 PIN or biometrics** unchecked for the default key touch request. Check it to require additional verification during registration and future sign ins. Register through the browser prompt; the browser or key may still require its own verification. This does not reset or change its PIN.
4. Sign in again with the BYO PIN and FIDO2.
5. Check the image UID and licensed key fingerprint, then calculate 3. The result should be 16.

There is no default application password. FIDO2 registration alone does not grant a different Ankhor key permission to decrypt the application.

The choice is saved only after successful registration. Existing enrollments keep their previous verification requirement. To change it, use Reset demo and register again with the desired checkbox setting. Do not reset BYO or FIDO2. The BYO PIN and a valid security key touch remain required in hardware mode.

The license panel checks presence periodically while the page is active. Each calculation also performs a fresh hardware proof. An optional MAC restriction is checked against the host's network interfaces.

## 4. Choose your own BYO PIN

After signing in, select **Change BYO PIN**. Enter the current PIN and matching new PINs. Touch the key when prompted and wait for the result.

Unplug the key, reconnect it, click Refresh and sign in using the new PIN. The stored signing and encryption identities are preserved by the PIN change operation. No new license or image is issued. FIDO2 remains unchanged.

If a change cannot be confirmed, do not guess between PINs or repeatedly retry. Read the displayed recovery guidance.

## 5. Stop, reset and recover

```powershell
.\Stop-Demo.ps1
```

Stopping preserves the image, local enrollment and key data.

**Reset demo** requires the original setup code and `RESET DEMO`. It clears local enrollment and sessions without contacting the key. It preserves the manufacturer release, setup code and FIDO2 credentials on the authenticator.

**Reset BYO** requires `ERASE BYO`, the setup code and physical confirmation. It erases all BYO material on that key, including the licensed identity. It does not reset FIDO2. After erasure, this image cannot run until the manufacturer provides a replacement licensed release.

For manufacturer recovery, connect the original key and use **Manufacturer recovery** in the license panel. Enter the setup code. The image UID activates the separate OTP application and retrieves its current recovery code. Give the manufacturer the UID and current code when they are ready. Recovery signs you out; reconnect afterward.

The manufacturer also needs its private record and recovery key. The recovery code alone does not unlock the application. If the original key or its OTP configuration is lost, this recovery path cannot generate a code; contact the manufacturer for separately authorized replacement provisioning.

## Troubleshooting

1. **Wrong key or erased BYO:** connect the original licensed key or contact the manufacturer. Creating a new BYO PIN does not restore the old signing identity.
2. **Secure connection error:** unplug, reconnect, click Refresh, then use only your known PIN.
3. **MAC mismatch:** use the licensed host interface or request a manufacturer approved replacement release.
4. **License expiry:** request a replacement license release from the manufacturer.
5. **Key service unavailable:** check the COM port and `work/hardware-service.err.log`. Close other CDC tools.
6. **OTP already configured or recovery unavailable:** do not reset it. Ask the manufacturer to inspect the provisioning record.
7. **Image changed:** load the replacement image and restart the demo. Use a separate customer folder for a different image UID.

This prototype discourages copying and unauthorized execution. It does not prevent an administrator from extracting running code or modifying the application.
