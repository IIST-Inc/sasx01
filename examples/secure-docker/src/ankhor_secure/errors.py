"""Public recovery instructions shared by the bridge and gateway."""

MESSAGES = {
    "manufacturer_required": "This release is bound to the manufacturer's Ankhor key. Connect the original licensed key. The setup code cannot authorize a replacement key. Ask the manufacturer for a new signed release if that key was erased or replaced.",
    "license_unavailable": "Licensed key verification failed. Access is locked. Connect the original licensed Ankhor key and sign in again. If it is already connected, check the signed license and its expiry. No PIN attempt was made by this check.",
    "reconnect_required": "The key connection must be renewed. 1. Unplug the Ankhor key. 2. Plug it back in. 3. Click Refresh. 4. Continue with your known BYO PIN. No automatic PIN retry was made.",
    "pin_not_set": "This key has no BYO PIN. Create a PIN in the setup form, touch and release the key when prompted, then unplug it, reconnect it and click Refresh.",
    "pin_rejected": "The key rejected the BYO PIN. No automatic retry was made. Use only your known BYO PIN, or use Reset BYO if you need to erase the BYO application.",
    "attempts_low": "Too few safe PIN attempts remain. No PIN attempt was made. Use Reset BYO to erase the BYO application if you no longer know its PIN.",
    "invalid_pin": "Enter matching BYO PINs. A new PIN must contain 8 to 32 UTF8 bytes.",
    "other_app_active": "Another Ankhor application is active. Close that application, unplug the key, reconnect it and click Refresh.",
    "device_rejected": "The key did not complete the operation. Touch and release its button when prompted. If the secure connection was interrupted, unplug the key, reconnect it and click Refresh. No automatic retry was made.",
    "service_unavailable": "The local key service is unavailable. Start the demo with the COM port assigned to your key, then click Refresh. No PIN attempt was made by this request.",
    "setup_failed": "The key service could not finish preparing the workload. Check the local service logs and demo files before trying again. No automatic retry was made.",
    "pin_change_unconfirmed": "The PIN change could not be confirmed. Unplug the Ankhor key, plug it back in and click Refresh. Do not guess between the old and new PIN or retry automatically. Use BYO recovery if you cannot confirm which PIN is set.",
}


class HardwareError(Exception):
    def __init__(self, code):
        self.code = code if isinstance(code, str) and code in MESSAGES else 'setup_failed'
        super().__init__(MESSAGES[self.code])
