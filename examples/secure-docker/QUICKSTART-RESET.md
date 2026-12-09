1. `.\Reset-Demo.ps1` : Windows, clear generated local demo files and standard images without contacting the key, after typed confirmation and private record backup.
2. `.\Reset-Demo.ps1 -Port COM221 -EraseByo` : Windows, also erase the forgotten BYO PIN and ALL BYO keys and secrets, requiring typed confirmation and physical touch, while preserving FIDO2 and OTP.
3. `.\Initialize-Key.ps1 -Port COM221` : Windows, after erasing and reconnecting, choose a new BYO PIN, then unplug and reconnect again.
4. `.\Build-Demo.ps1 --port COM221` : Windows, build a new licensed image using the new PIN; existing OTP recovery must use its saved UID and recovery record instead of being overwritten.
5. `bash Reset-Demo.sh` : Linux, clear generated local demo files and standard images without contacting the key, after typed confirmation and private record backup.
6. `bash Reset-Demo.sh --port /dev/ttyUSB0 --erase-byo` : Linux, also erase the forgotten BYO PIN and ALL BYO keys and secrets, requiring typed confirmation and physical touch, while preserving FIDO2 and OTP.
7. `bash Initialize-Key.sh --port /dev/ttyUSB0` : Linux, after erasing and reconnecting, choose a new BYO PIN, then unplug and reconnect again.
8. `bash Build-Demo.sh --port /dev/ttyUSB0` : Linux, build a new licensed image using the new PIN; existing OTP recovery must use its saved UID and recovery record instead of being overwritten.
