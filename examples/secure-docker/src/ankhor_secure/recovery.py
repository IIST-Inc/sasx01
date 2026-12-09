"""Per image manufacturer recovery and Ankhor OTP activation by image UID."""
import hashlib
import hmac
import json
import os
import struct
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .crypto import b64, unb64, canonical

TITLE = b'Ankhor recovery\0'


def uid_bytes(uid):
    if len(uid) != 32 or any(c not in '0123456789abcdef' for c in uid):
        raise ValueError('Image UID must be 32 lowercase hexadecimal characters')
    return uid.encode('ascii')


def totp(secret, counter):
    mac = hmac.new(secret, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = mac[-1] & 15
    return f'{(int.from_bytes(mac[offset:offset+4], "big") & 0x7fffffff) % 1000000:06d}'


def _otp_mode(transport):
    if transport.rpc(0x13, length=1)[0] == 0: transport.rpc(0x15, length=0)
    transport.rpc(4, b'\x03', length=0)


def provision_totp(transport, uid, secret):
    """Only initialize an unused OTP application. Never erase an existing one."""
    credential = uid_bytes(uid)
    _otp_mode(transport)
    status, _ = transport.rpc(0x10, return_status=True)
    if status != 1:
        raise ValueError('OTP already has an activation credential. Existing OTP data was preserved. Use a dedicated test key with an unused OTP application.')
    transport.rpc(0x11, credential, length=0)
    # Firmware requires a USB reconnect after creating an application credential.
    return {'reconnect_required': True}


def install_totp(transport, uid, secret):
    _otp_mode(transport)
    status, retries = transport.rpc(0x10, return_status=True)
    if status != 0 or len(retries) != 1 or retries[0] <= 1:
        raise ValueError('OTP is unavailable or too few safe attempts remain')
    transport.rpc(0x14, uid_bytes(uid), length=0)
    data = int(time.time()).to_bytes(4, 'little') + bytes([6, 30]) + TITLE + uid_bytes(uid) + b'\0' + secret
    transport.rpc(0x32, data, length=0)
    code = read_totp_active(transport, uid)
    if not any(hmac.compare_digest(code, totp(secret, int(time.time()) // 30 + offset)) for offset in (-1, 0, 1)):
        raise ValueError('Hardware TOTP verification failed')
    transport.rpc(0x15, length=0)


def read_totp_active(transport, uid):
    raw = transport.rpc(0x31, int(time.time()).to_bytes(4, 'little') + TITLE + uid_bytes(uid) + b'\0')
    code = raw.rstrip(b'\0').decode('ascii')
    if len(code) != 6 or not code.isdigit(): raise ValueError('Invalid recovery code response')
    return code


def read_totp(transport, uid):
    _otp_mode(transport)
    status, retries = transport.rpc(0x10, return_status=True)
    if status != 0 or len(retries) != 1 or retries[0] <= 1:
        raise ValueError('OTP is unavailable or too few safe attempts remain')
    transport.rpc(0x14, uid_bytes(uid), length=0)
    try: return read_totp_active(transport, uid)
    finally: transport.rpc(0x15, length=0)


def save_archive(directory, record):
    directory = Path(directory)
    if (directory / 'recovery.json').exists(): raise FileExistsError('Recovery archive already exists')
    private = ed25519.Ed25519PrivateKey.generate().private_bytes_raw()
    nonce = os.urandom(12)
    key = hashlib.sha256(b'ankhor-recovery-archive-v1' + private).digest()
    envelope = {'uid': record['image_uid'], 'nonce': b64(nonce),
                'ciphertext': b64(AESGCM(key).encrypt(nonce, canonical(record), uid_bytes(record['image_uid'])))}
    (directory / 'recovery.key').write_bytes(private)
    (directory / 'recovery.json').write_bytes(canonical(envelope))


def update_archive(path, private_path, record):
    private = Path(private_path).read_bytes()
    if len(private) != 32: raise ValueError('Invalid image recovery private key')
    key = hashlib.sha256(b'ankhor-recovery-archive-v1' + private).digest()
    nonce = os.urandom(12)
    envelope = {'uid': record['image_uid'], 'nonce': b64(nonce),
                'ciphertext': b64(AESGCM(key).encrypt(nonce, canonical(record), uid_bytes(record['image_uid'])))}
    pending = Path(path).with_suffix('.pending')
    with pending.open('xb') as stream: stream.write(canonical(envelope))
    pending.replace(path)


def validate_recovery_files(directory, private_path=None):
    directory = Path(directory)
    private_path = Path(private_path) if private_path is not None else directory / 'recovery.key'
    for path in (directory / 'recovery.json', private_path):
        if not path.is_file():
            raise ValueError(f'Recovery file not found: {path}. Use the real image UID or restore its manufacturer record. No recovery code or PIN was requested.')
    # Detect a wrong private key or damaged archive before a time sensitive code is requested.
    from cryptography.exceptions import InvalidTag
    try: open_archive(directory / 'recovery.json', private_path)
    except (InvalidTag, ValueError, KeyError) as error:
        raise ValueError('The recovery private key and archive could not be verified. No recovery code or PIN was requested.') from error
    return private_path


def open_archive(path, private_path, code=None):
    envelope = json.loads(Path(path).read_text(encoding='utf-8'))
    private = Path(private_path).read_bytes()
    if len(private) != 32: raise ValueError('Invalid image recovery private key')
    key = hashlib.sha256(b'ankhor-recovery-archive-v1' + private).digest()
    record = json.loads(AESGCM(key).decrypt(unb64(envelope['nonce']), unb64(envelope['ciphertext']), uid_bytes(envelope['uid'])))
    if record['image_uid'] != envelope['uid']: raise ValueError('Recovery UID mismatch')
    if code is not None:
        secret = unb64(record['totp_secret'])
        if not any(hmac.compare_digest(code, totp(secret, int(time.time()) // 30 + offset)) for offset in (-1, 0, 1)):
            raise PermissionError('Recovery code is invalid or expired')
    return record
