"""Hardware identity and persistent wrapping for manufactured releases."""
from cryptography.hazmat.primitives.asymmetric import ec
from .crypto import ec_public
from .serial_device import AnkhorDevice, Transport, parse_info


def signature_profile(version):
    parts = version.split('.')
    if len(parts) != 3 or any(not part.isdigit() for part in parts):
        raise ValueError('Unknown firmware version. Packaging stopped.')
    return 'ML-DSA-65' if int(parts[1]) >= 17 else 'P-256'


class LicensedDevice(AnkhorDevice):
    wrap_algorithm = 'ANKHOR-SLOT-CBC-v1'

    def __init__(self, transport, slot, wrap_slot, algorithm):
        super().__init__(transport, slot)
        if not 0 <= wrap_slot <= 7 or algorithm not in ('P-256', 'ML-DSA-65'):
            raise ValueError('Invalid licensed device profile')
        self.wrap_slot, self.algorithm = wrap_slot, algorithm

    def public_key(self):
        return self.transport.rpc(0x65 if self.algorithm == 'ML-DSA-65' else 0x45,
                                  bytes([self.slot]), length=1952 if self.algorithm == 'ML-DSA-65' else 64)

    def sign(self, challenge_digest):
        if len(challenge_digest) != 32: raise ValueError('Expected a 32 byte challenge')
        return self.transport.rpc(0x61 if self.algorithm == 'ML-DSA-65' else 0x41,
                                  bytes([self.slot]) + challenge_digest,
                                  length=3309 if self.algorithm == 'ML-DSA-65' else 64)

    def _wrap(self, command, value, iv):
        if len(value) != 32 or len(iv) != 16: raise ValueError('Invalid envelope size')
        self.transport.rpc(0x33, iv, length=0)
        return self.transport.rpc(command, bytes([self.wrap_slot]) + value, length=32)

    def wrap(self, value, iv): return self._wrap(0x34, value, iv)
    def unwrap(self, value, iv): return self._wrap(0x35, value, iv)


def free_slot(bitmap):
    for slot in range(8):
        if not bitmap & (1 << slot): return slot
    raise ValueError('No unused slot is available. Existing keys were preserved.')


def open_byo(port, pin):
    if not 1 <= len(pin) <= 32: raise ValueError('BYO PIN must contain 1 to 32 bytes')
    transport = Transport(port, timeout=12)
    try:
        info = parse_info(transport.rpc(0))
        signature_profile(info['firmware'])
        transport.secure()
        mode = transport.rpc(3, length=1)[0]
        active = transport.rpc(0x13, length=1)[0] == 0
        if active and mode != 4: raise ValueError('Another application is active. Reconnect the key first.')
        if mode != 4: transport.rpc(4, b'\x04', length=0)
        status, retries = transport.rpc(0x10, return_status=True)
        if status == 1: raise ValueError('BYO has no PIN. Run Initialize-Key.ps1 first, then reconnect.')
        if status != 0 or len(retries) != 1 or retries[0] <= 1:
            raise ValueError('Too few safe PIN attempts remain. No PIN attempt was made.')
        if active: transport.rpc(0x15, length=0)
        transport.rpc(0x14, pin, length=0)
        return transport, info
    except Exception:
        transport.close()
        raise


def provision(port, pin, slot=None, expected_algorithm=None):
    transport, info = open_byo(port, pin)
    try:
        algorithm = signature_profile(info['firmware'])
        if expected_algorithm and algorithm != expected_algorithm:
            raise ValueError('Recovery requires a key with the original signature profile. No slots were changed.')
        classic = transport.rpc(0x40, length=1)[0]
        pqc = transport.rpc(0x60, length=1)[0] if algorithm == 'ML-DSA-65' else 0
        occupied = classic | pqc
        if slot is None: slot = free_slot(occupied)
        if not 0 <= slot <= 7: raise ValueError('Signing slot must be 0 to 7')
        wrap_slot = free_slot(transport.rpc(0x30, length=1)[0])
        device = LicensedDevice(transport, slot, wrap_slot, algorithm)
        # Read an existing identity using the selected algorithm. Never replace it.
        if occupied & (1 << slot): device.public_key()
        else: transport.rpc(0x62 if algorithm == 'ML-DSA-65' else 0x42, bytes([slot]), length=0)
        peer = ec.generate_private_key(ec.SECP256R1())
        transport.rpc(0x31, bytes([wrap_slot]) + ec_public(peer), length=64)
        device.public_key()
        device.info = info
        return device
    except Exception:
        transport.close()
        raise
