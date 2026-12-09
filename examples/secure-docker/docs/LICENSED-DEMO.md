# Licensed demo design

**DEMO ONLY. DO NOT USE IN PRODUCTION.**

The manufacturer and customer workflows are now separate. See [Manufacturer setup](MANUFACTURER-SETUP.md), [Customer setup](CUSTOMER-SETUP.md) and [Recovery](RECOVERY.md) for the executable steps.

Each manufactured image has one UID and one authorized Ankhor signing identity. The encrypted payload uses a persistent BYO encryption slot. Manufacturer signatures bind the payload metadata, signing identity, slot selection, image UID and optional host MAC. The separate signed license binds the release hash, features and validity period.

Firmware selection uses the second version component. Firmware `x.17.0` and later selects ML DSA 65 for the issuer and hardware proof. Earlier firmware selects Ed25519 for the issuer and P256 for the hardware proof. Unknown firmware or failed ML DSA operations stop the build. The signed release determines customer verification algorithms, so later firmware changes cannot silently downgrade a release.

The manufacturer issuer identity is separate from the customer's hardware signing identity. A unique local issuer and private recovery key are generated for each image UID. No universal test private key is shipped. Customer mode loads only public verification material and the encrypted program.

The gateway uses standard FIDO2 registration and authentication. The hardware bridge verifies the existing BYO PIN, verifies licensed possession, releases BYO for the browser ceremony and restores it after successful authentication. Each calculation has a fresh proof. The periodic browser presence endpoint verifies without decrypting the program.

PIN change migrates stored BYO keys; erasure invalidates them. The firmware migration path and the complete USB workflow require physical acceptance testing. No claim of physical validation is made by software device tests.

FIDO2 reset, PIN setup or change, credential deletion and full device reset are forbidden throughout this example, including provisioning and recovery. BYO operations are explicitly scoped to BYO. OTP setup uses an unused OTP application and refuses to overwrite existing activation configuration.

Reset demo clears local enrollment and sessions without changing the licensed assets or issuing new identities. Manufacturer recovery uses the image UID as the OTP activation input, a separate TOTP secret and a private per image recovery archive. It creates a replacement release instead of disabling licensing checks.

The accepted scope is discouraging easy cloning and unauthorized execution. Host patching, runtime extraction, MAC spoofing, host clock rollback, request relaying and concurrent use are outside the enforcement guarantees of this example.
