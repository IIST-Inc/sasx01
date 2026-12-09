1. `cd /path/to/sasx01_CLI/examples/secure-docker` : Open your checkout on Linux x86_64 with Python 3.12 and native Docker Engine installed.
2. `bash Setup-Environment.sh` : Create .venv-linux and install manufacturer tools.
3. `.venv-linux/bin/ankhor-inspect` : List connected Ankhor ports and replace /dev/ttyUSB0 below with yours.
4. `bash Initialize-Key.sh --port /dev/ttyUSB0` : Only if BYO has no PIN, choose one locally, then unplug and reconnect.
5. `bash Build-Demo.sh --port /dev/ttyUSB0` : Enter the existing BYO PIN once to create the unique licensed image and customer folder.
6. `IMAGE_UID='PASTE_PRINTED_IMAGE_UID'` : Save the UID printed by the build, then unplug and reconnect the key.
7. `bash Setup-Recovery.sh --port /dev/ttyUSB0 --uid "$IMAGE_UID"` : First run activates unused OTP with the UID, then unplug and reconnect.
8. `bash Setup-Recovery.sh --port /dev/ttyUSB0 --uid "$IMAGE_UID"` : Second run installs and verifies recovery TOTP, then reconnect before customer use.
9. `xdg-open .demo/customer` : Deliver only this folder and the licensed key, and send its existing BYO PIN separately.
10. `xdg-open ".demo/manufacturer/$IMAGE_UID"` : Back up private manufacturer records separately and never send them to customers.
11. `bash Export-Customer.sh --release .demo/customer` : Only after an export failure, resume packaging without provisioning the key again.
12. `bash Recover-Demo.sh --port /dev/ttyUSB0 --uid "$IMAGE_UID" --output .demo/customer-recovered` : Use the saved UID's private record, current original key TOTP and target key BYO PIN to create a replacement image.
