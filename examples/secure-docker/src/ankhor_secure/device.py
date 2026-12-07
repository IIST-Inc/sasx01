"""Device contract and explicit software simulator (NOT a PUF or hardware emulator)."""
import json
import os
from pathlib import Path
from typing import Protocol
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from .crypto import b64, unb64, ec_public, sign_digest


class Device(Protocol):
    simulated: bool
    def public_key(self) -> bytes: ...
    def wrap(self, key: bytes, iv: bytes) -> bytes: ...
    def unwrap(self, wrapped: bytes, iv: bytes) -> bytes: ...
    def sign(self, challenge_digest: bytes) -> bytes: ...


class SimulatedDevice:
    """Test-only CBC wrapping with a file-backed key; deliberately exportable."""
    simulated = True

    def __init__(self, path):
        self.path = Path(path)
        self.present = True
        record = json.loads(self.path.read_text())
        if record.get("kind") != "INSECURE-SOFTWARE-DEVICE":
            raise ValueError("Not a simulator key file")
        self._wrap_key = unb64(record["wrap_key"])
        self._sign_key = ec.derive_private_key(int(record["sign_scalar"], 16), ec.SECP256R1())

    @classmethod
    def create(cls, path):
        key = ec.generate_private_key(ec.SECP256R1())
        record = {"kind": "INSECURE-SOFTWARE-DEVICE", "wrap_key": b64(os.urandom(32)), "sign_scalar": format(key.private_numbers().private_value, "x")}
        with Path(path).open("x", encoding="utf-8") as f:
            json.dump(record, f)
        return cls(path)

    def _check(self):
        if not self.present or not self.path.exists():
            raise ConnectionError("Simulated device removed")

    def public_key(self):
        self._check()
        return ec_public(self._sign_key)

    def wrap(self, key, iv):
        self._check()
        if len(key) != 32 or len(iv) != 16:
            raise ValueError("Expected 32-byte key and 16-byte IV")
        enc = Cipher(algorithms.AES(self._wrap_key), modes.CBC(iv)).encryptor()
        return enc.update(key) + enc.finalize()

    def unwrap(self, wrapped, iv):
        self._check()
        if len(wrapped) != 32 or len(iv) != 16:
            raise ValueError("Invalid envelope sizes")
        dec = Cipher(algorithms.AES(self._wrap_key), modes.CBC(iv)).decryptor()
        return dec.update(wrapped) + dec.finalize()

    def sign(self, challenge_digest):
        self._check()
        return sign_digest(self._sign_key, challenge_digest)
