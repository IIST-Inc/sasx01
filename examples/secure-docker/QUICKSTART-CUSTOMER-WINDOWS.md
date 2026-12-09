1. `Set-Location .\customer` : Open the supplied customer folder with Python 3.12 and Docker Desktop already installed.
2. `.\Setup-Environment.ps1` : Create the Python environment and install the supplied offline dependencies.
3. `docker load --input customer-image.tar` : Import the manufacturer's licensed image.
4. `.\.venv\Scripts\ankhor-inspect.exe` : List Ankhor ports and replace COM221 below with yours.
5. `.\Start-Demo.ps1 --port COM221` : Connect the licensed key and start the demo.
6. `Get-Content .demo/runtime/enrollment-token.txt` : Read the setup code for browser enrollment.
7. `Start-Process http://localhost:8080` : Enter the setup code and BYO PIN, optionally check Require FIDO2 PIN or biometrics (unchecked by default), register, then sign in and calculate 3 to get 16.
8. `Start-Process http://localhost:8080` : After signing in, use Change BYO PIN to choose your own PIN, then reconnect as instructed.
9. `Start-Process http://localhost:8080` : For recovery, select Manufacturer recovery and give the manufacturer the UID and current TOTP when requested.
10. `.\Stop-Demo.ps1` : Stop while preserving enrollment, setup code, licensed files and key data.
