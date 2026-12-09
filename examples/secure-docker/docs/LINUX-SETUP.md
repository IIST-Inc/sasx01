# Linux setup

**DEMO ONLY. DO NOT USE IN PRODUCTION.**

The manufacturer and customer workflows support native Linux x86_64 with Python 3.12, Bash, Docker Engine and the Docker Compose plugin. Run the scripts as your normal account with access to Docker and the USB serial device. Linux Docker Desktop, remote Docker engines, rootless networking and ARM are not supported by this initial launcher. Existing Windows scripts remain available.

Use the short manufacturer or customer command guide in the example root. Manufacturer builds require network access. The exported customer folder includes Python wheels for Windows and Linux x86_64, so installation can run offline once Python and Docker are installed. Images must be built for Linux amd64 for these bundles.

`bash Setup-Environment.sh` creates `.venv-linux`. If `python3` is not Python 3.12, use `PYTHON=python3.12 bash Setup-Environment.sh`. Some distributions package virtual environment support separately, such as `python3.12-venv`. The script explains when it is missing.

## Key access

The default port is `/dev/ttyUSB0`. Ankhor may instead appear as `/dev/ttyACM0`. List devices with `.venv-linux/bin/ankhor-inspect` or use a stable path under `/dev/serial/by-id` with `--port`. The scripts do not reset the key or retry a PIN automatically.

If the serial device exists but access is denied, the launcher reports its owning group. Ask your administrator to grant your account access to that group and log out and back in. Do not make the device writable by everyone. Browser FIDO2 access is a separate HID permission; use your distribution's supported security key rules if the browser cannot see it. The example never changes FIDO2 PINs or resets FIDO2.

Close other programs using the key. After initialization, OTP setup, PIN changes or a previous secure channel, follow the unplug and reconnect instructions. An unavailable secure channel does not indicate whether a PIN is set.

## Manufacturer and recovery

`bash Build-Demo.sh --port /dev/ttyUSB0` builds the plaintext manufacturer toolbox, binds the encrypted workload and license to one key, and exports `.demo/customer`. `--output` selects a new folder, `--mac` adds a customer host restriction, and `--slot` explicitly selects a signing slot. Existing occupied identities are never overwritten.

Firmware `x.17.x` and later uses ML DSA 65. Older firmware uses the classical profile. Failed operations do not silently downgrade it. There is no default BYO password.

Keep `.demo/manufacturer/IMAGE_UID` private. Run `Setup-Recovery.sh --uid IMAGE_UID --port PORT` twice, reconnecting between runs. The public UID activates the unused OTP application. A separate secret generates TOTP codes. Recovery also requires the private per image recovery key and archive. Existing OTP configuration is never erased.

`Recover-Demo.sh --uid IMAGE_UID --port PORT --private-key PATH --output NEW_FOLDER` creates a replacement release using the current original key TOTP and target key BYO PIN. If the target key has no BYO PIN, initialize it first and reconnect. If the physical key changes, configure its unused OTP application using the two recovery setup runs. Old offline images cannot be remotely revoked.

If binding succeeds but image export fails, resume with `bash Export-Customer.sh --release .demo/customer`. Do not repeat hardware provisioning to retry a download.

## Customer operation

Load `customer-image.tar`, then use `bash Start-Demo.sh --port PORT`. Open `http://localhost:8080` exactly. Enrollment needs the original setup code and existing BYO PIN, followed by browser FIDO2. Customers may change BYO PIN after signing in. BYO reset erases the licensed identity and requires manufacturer recovery.

The registration checkbox **Require FIDO2 PIN or biometrics** is unchecked by default. Unchecked requests a key touch; checked requires user verification for registration and future sign ins. Browser or key policy can still request verification. Existing enrollments retain their saved policy. Use Reset demo and register again to change it, without resetting BYO or FIDO2.

The host bridge owns the serial port. The gateway and workload use Linux host networking and bind only to `127.0.0.1` on ports 8080 and 8092. The bridge binds port 8093. This lets the containers reach the local USB service without exposing it to the LAN. Host networking shares the host network namespace; it does not provide network isolation. See [Docker host networking](https://docs.docker.com/engine/network/drivers/host/).

Container processes use your numeric user and group IDs. Credentials are delivered through file mounts, and local state lives in `.demo/runtime`, including `gateway-linux/gateway.sqlite`. Stop one demo before starting another. Keep the same customer folder for a replacement with the same UID. Use a separate folder for a different UID.

Reset demo replaces the local database without requiring the key and keeps the original setup code and licensed files. `bash Stop-Demo.sh` preserves all data and stops only the recorded bridge process. Reconnect the key before a new secure session.

## Clean installation tests

Stop the demo first. Back up manufacturer records outside the example before clearing generated `.demo` and `work` directories. `.venv` and `.venv-linux` can be recreated by the environment scripts. Delete only this demo's named Docker images and containers. Clearing files does not reset hardware slots, BYO, OTP or FIDO2. A previously provisioned key is still provisioned after a filesystem cleanup.
