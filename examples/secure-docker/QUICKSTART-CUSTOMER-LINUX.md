1. `cd /path/to/customer` : Open the supplied folder on Linux x86_64 with Python 3.12 and native Docker Engine installed.
2. `bash Setup-Environment.sh` : Create .venv-linux and install the supplied offline dependencies.
3. `docker load --input customer-image.tar` : Import the manufacturer's licensed image.
4. `.venv-linux/bin/ankhor-inspect` : List Ankhor ports and replace /dev/ttyUSB0 below with yours.
5. `bash Start-Demo.sh --port /dev/ttyUSB0` : Connect the licensed key and start the demo, using the current port or a stable path from /dev/serial/by-id.
6. `cat .demo/runtime/enrollment-token.txt` : Read the setup code for browser enrollment.
7. `xdg-open http://localhost:8080` : Enter the setup code and BYO PIN, optionally check Require FIDO2 PIN or biometrics (unchecked by default), register, then sign in and calculate 3 to get 16.
8. `xdg-open http://localhost:8080` : After signing in, use Change BYO PIN to choose your own PIN, then reconnect as instructed.
9. `xdg-open http://localhost:8080` : For recovery, select Manufacturer recovery and give the manufacturer the UID and current TOTP when requested.
10. `bash Stop-Demo.sh` : Stop while preserving enrollment, setup code, licensed files and key data.
