# Manufacturer recovery

**DEMO ONLY. DO NOT USE IN PRODUCTION.**

Recovery requires the original image UID, a current TOTP code from the original key, the manufacturer's encrypted recovery archive and that image's private recovery key. The customer image contains none of those private manufacturer files.

The public image UID is used as the OTP application activation input. A separate secret inside the OTP application generates codes. The manufacturer archive contains the corresponding secret, original program and issuer material encrypted under a key derived from the per image private recovery key.

## Recovery procedure

1. Prepare the target key before requesting a code. If BYO was erased, stop the customer bridge using its Stop-Demo script, reconnect, run Initialize-Key from the manufacturer folder to choose a new BYO PIN, then reconnect again. This does not restore the erased licensed identity. A replacement physical key must support the original signature profile.
2. Have the customer use the original image's Manufacturer recovery dialog when the manufacturer is ready. The original key's separate OTP application must still work. For a test using one computer and one key, restart the customer demo to request a fresh code, then stop that customer demo and reconnect before the manufacturer command takes the serial port. Keep the turnaround short because the code expires.
3. Run the recovery command with a new output folder:

```powershell
.\Recover-Demo.ps1 -Port COM4 -Uid $ImageUid -Output .demo/customer-recovered
```

4. Use the real UID saved in `$ImageUid`. The private key defaults to `.demo/manufacturer/UID/recovery.key`; use `-PrivateKey` only if stored elsewhere. Files are checked before asking for the current recovery code and target key's known BYO PIN. Nothing is sent to an external service. Codes change every 30 seconds; the verifier allows one adjacent period for clock skew.
5. Recovery builds a new encrypted release with the same image UID and manufacturer issuer, but exactly one target signing identity. The private archive is updated to track the target device.
6. If a different physical key was used, configure its unused OTP application with Setup-Recovery.ps1, including the reconnect and second run. Never erase another OTP configuration automatically.
7. Deliver the new customer folder. The customer loads its image, restarts the bridge and signs in.

For a customer who erased BYO, the disabled registration button is expected. The old image still requires the identity created during manufacturing. Reset demo, another FIDO2 registration or choosing a new BYO PIN cannot restore that identity. Recovery issues a replacement binding and does not reset FIDO2.

An approved host change can include `-Mac AA-BB-CC-DD-EE-FF`. Without that option, the original MAC restriction is retained.

The old image is not remotely revoked. In a fully offline environment, an old image can still operate with its old intact licensed key. BYO reset makes that particular old identity unusable. Concurrent container limits and remote revocation are outside this prototype.

If the original OTP configuration is lost, the ordinary recovery command refuses to proceed without its code. The manufacturer must handle that case through its own separately authorized replacement process. There is no customer master password.

Keep manufacturer backups separate from delivered files. All FIDO2 settings and credentials remain untouched.
