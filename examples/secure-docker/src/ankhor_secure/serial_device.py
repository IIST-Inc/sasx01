"""Minimal original adapter for the inspected Ankhor key1 CDC protocol.

Requests fit one frame. Large PQC replies use checked continuation frames. Legacy ECDH/CTR
transport has no authenticated transcript or MAC and is NOT a hostile-host boundary.
Never retries activation or automatically resets, provisions or erases a device.
"""
import os
import threading
import time
import serial
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from .crypto import ec_public

ACK = bytes.fromhex("0000ff00ff00")
NACK = bytes.fromhex("0000ffff0000")


class DeviceRejected(PermissionError):
    """A valid device response rejected a command; the transport stays synchronized."""


def ctr(key, iv, data):
    c = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return c.update(data) + c.finalize()


def encode_frame(payload, session_key=None, *, tfi=0xD4, iv=None):
    if not 1 <= len(payload) <= 254:
        raise ValueError("Unsupported frame size")
    trailer = b""
    if session_key is not None:
        iv = os.urandom(16) if iv is None else iv
        payload = ctr(session_key, iv, payload)
        trailer = iv + bytes([-sum(iv) & 255])
    size = len(payload) + 1
    body = bytes([tfi]) + payload
    return b"\x00\x00\xff" + bytes([size, -size & 255]) + body + bytes([-sum(body) & 255]) + trailer + b"\x00"


def decode_frame(frame, session_key=None, *, sequence=False):
    if len(frame) < 9 or frame[:3] != b"\x00\x00\xff":
        raise ValueError("Bad frame header")
    size, lcs, tfi = frame[3:6]
    encrypted = session_key is not None and tfi != 0x7F
    if size < 2 or (size + lcs) & 255 or len(frame) != 7 + size + (17 if encrypted else 0):
        raise ValueError("Bad frame length")
    end = 5 + size
    if frame[-1] != 0 or sum(frame[5:end+1]) & 255:
        raise ValueError("Bad frame checksum")
    if tfi != (0xD7 if sequence else 0xD5):
        raise ValueError("Device error or unsupported fragmented response")
    payload = frame[6:end]
    if encrypted:
        iv = frame[end+1:end+17]
        if sum(frame[end+1:end+18]) & 255:
            raise ValueError("Bad IV checksum")
        payload = payload[:1] + ctr(session_key, iv, payload[1:]) if sequence else ctr(session_key, iv, payload)
    return payload


class Transport:
    def __init__(self, port, baudrate=921600, timeout=3.0):
        self.io = serial.Serial(port, baudrate=baudrate, timeout=0.1, write_timeout=timeout)
        self.timeout, self.key = timeout, None
        self.lock = threading.Lock()
        self.io.reset_input_buffer()

    def _read(self, count, deadline):
        result = bytearray()
        while len(result) < count and time.monotonic() < deadline:
            result.extend(self.io.read(count - len(result)))
        if len(result) != count:
            raise TimeoutError("Ankhor response timed out; reconnect USB before retrying")
        return bytes(result)

    def rpc(self, command, data=b"", *, length=None, return_status=False):
        with self.lock:
            try:
                packet = encode_frame(bytes([command]) + data, self.key)
                if self.io.write(packet) != len(packet):
                    raise IOError("Short serial write")
                deadline = time.monotonic() + (120 if command in (0x61, 0x62, 0x65) else self.timeout)
                if self._read(6, deadline) != ACK:
                    raise IOError("Expected Ankhor ACK")
                header = self._read(6, deadline)
                if header[:3] != b"\x00\x00\xff" or (header[3] + header[4]) & 255 or header[3] < 2:
                    raise ValueError("Invalid response header")
                count = 7 + header[3] + (17 if self.key is not None and header[5] != 0x7F else 0)
                response = decode_frame(header + self._read(count - 6, deadline), self.key)
                # PQC replies may carry an explicit count or an implicit first fragment.
                fragments = None
                if response and response[0] == (command | 0x80):
                    fragments = response[1]
                    response = bytes([command]) + response[2:]
                elif length is not None and len(response) >= 2 and response[1] == 0 and len(response) < length + 2:
                    fragments = (length + 2 - len(response) + 252) // 253
                if fragments is not None:
                    if length is None or not 1 <= fragments <= 255:
                        raise ValueError('Unexpected fragmented reply')
                    for index in range(fragments):
                        header = self._read(6, deadline)
                        if header[:3] != b'\x00\x00\xff' or (header[3] + header[4]) & 255 or header[3] < 3:
                            raise ValueError('Invalid continuation header')
                        count = 7 + header[3] + (17 if self.key is not None else 0)
                        part = decode_frame(header + self._read(count - 6, deadline), self.key, sequence=True)
                        if not part or part[0] != index:
                            raise ValueError('Out of order continuation')
                        response += part[1:]
                        if len(response) > length + 2: raise ValueError('Oversized reply')
                if len(response) < 2 or response[0] != command:
                    raise PermissionError(f"Ankhor command 0x{command:02x} rejected")
                if return_status:
                    return response[1], response[2:]
                if response[1] != 0:
                    raise DeviceRejected(f"Ankhor command 0x{command:02x} rejected")
                result = response[2:]
                if length is not None and len(result) != length:
                    raise ValueError("Unexpected Ankhor response length")
                return result
            except DeviceRejected:
                raise
            except Exception:
                self.close()  # No reuse after ambiguous transport/crypto state.
                raise

    def secure(self):
        if self.key is not None:
            raise ValueError("Session already established")
        private = ec.generate_private_key(ec.SECP256R1())
        peer = self.rpc(0x02, ec_public(private), length=64)
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + peer)
        self.key = private.exchange(ec.ECDH(), public)

    def close(self):
        self.key = None
        self.io.close()


def parse_info(data):
    # Layout verified against inspected key1 source: model NUL, name[32], UID[32], version[3].
    end = data.find(b"\x00", 0, 33)
    if end < 1 or len(data) < end + 1 + 67:
        raise ValueError("Unsupported GET_INFO layout; do not guess device offsets")
    offset = end + 1
    return {"model": data[:end].decode("ascii"), "name": data[offset:offset+32].split(b"\x00")[0].decode("ascii"),
            "uid": data[offset+32:offset+64].hex(), "firmware": ".".join(map(str, data[offset+64:offset+67])),
            "security_boundary": "information only; UID is not proof of possession"}


class AnkhorDevice:
    simulated = False

    def __init__(self, transport, slot):
        if not 0 <= slot <= 7:
            raise ValueError("Signing slot must be 0..7")
        self.transport, self.slot = transport, slot

    @classmethod
    def connect(cls, port, pin, slot=0, *, initialize_slot=False, create_if_missing=False):
        if not 1 <= len(pin) <= 32:
            raise ValueError("PIN must be 1..32 bytes")
        transport = Transport(port)
        try:
            transport.secure()
            mode = transport.rpc(0x03, length=1)[0]
            active = transport.rpc(0x13, length=1)[0] == 0
            if mode != 4:
                if active:
                    raise ValueError("Another app is active; deactivate it with existing Ankhor tools first")
                transport.rpc(0x04, b"\x04", length=0)
            if active:
                transport.rpc(0x15, length=0)
            transport.rpc(0x14, pin, length=0)  # One real attempt even when already active.
            device = cls(transport, slot)
            if initialize_slot or create_if_missing:
                status = transport.rpc(0x40, length=1)[0]
                if initialize_slot and status & (1 << slot):
                    raise ValueError("Signing slot already occupied; no overwrite attempted")
                if not status & (1 << slot):
                    transport.rpc(0x42, bytes([slot]), length=0)
            device.public_key()  # Fail immediately if slot has not been provisioned.
            return device
        except Exception:
            transport.close()
            raise

    def public_key(self):
        return self.transport.rpc(0x45, bytes([self.slot]), length=64)

    def _edge(self, command, value, iv):
        if len(value) != 32 or len(iv) != 16:
            raise ValueError("Edge operation needs 32 bytes and 16-byte IV")
        # Essential: firmware has stateful CBC chains and separate encrypt/decrypt contexts.
        self.transport.rpc(0x33, iv, length=0)
        return self.transport.rpc(command, value, length=32)

    def wrap(self, key, iv):
        return self._edge(0x37, key, iv)

    def unwrap(self, wrapped, iv):
        return self._edge(0x38, wrapped, iv)

    def sign(self, challenge_digest):
        if len(challenge_digest) != 32:
            raise ValueError("Signing requires a SHA-256 digest")
        return self.transport.rpc(0x41, bytes([self.slot]) + challenge_digest, length=64)

    def close(self):
        # Best effort release; a lost session may require physical reconnection.
        try:
            if self.transport.io.is_open:
                self.transport.rpc(0x15, length=0)
        finally:
            self.transport.close()
