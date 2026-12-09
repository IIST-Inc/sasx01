1. `Set-Location .\examples\secure-docker` : From the repository root, open the manufacturer example.
2. `.\Setup-Environment.ps1` : Create the Python 3.12 environment and install tools, with Docker Desktop already installed.
3. `.\.venv\Scripts\ankhor-inspect.exe` : List connected Ankhor ports and replace COM221 below with yours.
4. `.\Initialize-Key.ps1 -Port COM221` : Only if BYO has no PIN, choose one locally, then unplug and reconnect.
5. `.\Build-Demo.ps1 --port COM221` : Enter the existing BYO PIN once to create the unique licensed image and customer folder.
6. `$ImageUid = 'PASTE_PRINTED_IMAGE_UID'` : Save the UID printed by the build, then unplug and reconnect the key.
7. `.\Setup-Recovery.ps1 -Port COM221 -Uid $ImageUid` : First run activates unused OTP with the UID, then unplug and reconnect.
8. `.\Setup-Recovery.ps1 -Port COM221 -Uid $ImageUid` : Second run installs and verifies recovery TOTP, then reconnect before customer use.
9. `explorer.exe .demo\customer` : Deliver only this folder and the licensed key, and send its existing BYO PIN separately.
10. `explorer.exe ".demo\manufacturer\$ImageUid"` : Back up private manufacturer records separately and never send them to customers.
11. `.\Export-Customer.ps1 -Release .demo/customer` : Only after an export failure, resume packaging without provisioning the key again.
12. `.\Recover-Demo.ps1 -Port COM221 -Uid $ImageUid -Output .demo/customer-recovered` : Use the saved UID's private record, current original key TOTP and target key BYO PIN to create a replacement image.
