#!/usr/bin/env python3
# Copyright (c) 2026 IIST Inc. All rights reserved.
"""Destructive acceptance of all four CLI applications on a disposable key.

Requires --force. Uses the supplied test PIN for existing applications, resets
each application before and after testing, and stops on the first failure.
FIDO2 and power-cycle endurance testing are outside this suite.
"""

import argparse
import hashlib
import hmac
from pathlib import Path
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from api import SaseApi
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

IV = bytes(range(16))
DATA = bytes(range(32))
SECRET = b"12345678901234567890"
NAMES = ("API Key Manager", "Password Manager", "TOTP Manager", "BYO")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def value(result, message):
    ok, data = result
    require(ok, message)
    return data


def touch(action):
    input(f"{action}: press Enter when ready, then approve touch if requested. ")


def activate(api, pin):
    require(api.app_activate(pin)[0], "activation failed (check the test PIN)")
    require(api.is_activated(), "application did not activate")


def select(api, mode):
    if api.is_activated():
        require(api.deactivate(), "deactivate failed")
    if api.check_mode() != (True, mode):
        api.change_mode(mode)
    require(api.check_mode() == (True, mode), "mode selection failed")


def reset(api):
    touch("Reset application")
    require(api.app_reset(), "reset failed")
    require(not api.app_pin_status()[0], "PIN remained set after reset")


def prepare(api, mode, pin):
    select(api, mode)
    if api.app_pin_status()[0]:
        activate(api, pin)
        reset(api)
    touch("Set test PIN")
    require(api.app_set_pin(pin), "set PIN failed")
    require(api.app_pin_status()[0], "PIN was not set")
    activate(api, pin)
    alternate = b"654321" if pin != b"654321" else b"123456"
    for old, new in ((pin, alternate), (alternate, pin)):
        touch("Change test PIN")
        require(api.app_change_pin(old, new), "change PIN failed")
        require(api.deactivate(), "deactivate after PIN change failed")
        activate(api, new)


def akm(api):
    require(api.akm_list() == [], "API key list is not empty")
    require(api.akm_add("acceptance", "test-key"), "add API key failed")
    require(api.akm_list() == ["acceptance"], "API key list mismatch")
    require(value(api.akm_get("acceptance"), "get API key failed") == "test-key", "API key mismatch")
    require(api.akm_delete("acceptance"), "delete API key failed")
    require(api.akm_list() == [], "API key deletion failed")


def pm(api):
    require(api.pm_list() == [], "password list is not empty")
    require(api.pm_add("acceptance", "user", "test-password"), "add password failed")
    records = api.pm_list()
    require(len(records) == 1 and records[0].title == "acceptance" and records[0].name == "user", "password list mismatch")
    require(value(api.pm_get("acceptance", "user"), "get password failed") == "test-password", "password mismatch")
    require(api.pm_delete("acceptance", "user"), "delete password failed")
    require(api.pm_list() == [], "password deletion failed")


def totp(counter):
    digest = hmac.new(SECRET, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{number % 1000000:06d}"


def otp(api):
    require(api.otp_list() == [], "TOTP list is not empty")
    require(api.otp_new_totp(6, 30, "acceptance", "user", SECRET), "add TOTP failed")
    records = api.otp_list()
    require(len(records) == 1 and records[0].title == "acceptance" and records[0].name == "user", "TOTP list mismatch")
    before = int(time.time()) // 30
    code = value(api.otp_get_totp("acceptance", "user"), "get TOTP failed")
    after = int(time.time()) // 30
    require(code in {totp(n) for n in range(before, after + 1)}, "TOTP does not match host")
    require(api.otp_delete("acceptance", "user"), "delete TOTP failed")
    require(api.otp_list() == [], "TOTP deletion failed")


def bitmap(call, expected):
    require(value(call(), "slot status failed") == expected, "unexpected occupied slots")


def aes(api, slot, key=None):
    require(api.byo_set_iv(IV), "set IV failed")
    encrypted = value(api.byo_encrypt(slot, DATA), "AES encryption failed")
    require(len(encrypted) == len(DATA), "AES ciphertext length mismatch")
    if key is not None:
        encryptor = Cipher(algorithms.AES(key), modes.CBC(IV)).encryptor()
        require(encrypted == encryptor.update(DATA) + encryptor.finalize(), "device and host AES mismatch")
    require(api.byo_set_iv(IV), "reset IV failed")
    require(value(api.byo_decrypt(slot, encrypted), "AES decryption failed") == DATA, "AES roundtrip mismatch")
    return encrypted


def byo(api):
    for call in (api.byo_key_status, api.byo_secret_status, api.byo_signkey_status):
        bitmap(call, 0)
    derived = value(api.byo_get_key_from_seed(DATA), "derive key failed")
    require(len(derived) == 32 and value(api.byo_get_key_from_seed(DATA), "derive key failed") == derived, "key derivation mismatch")
    require(api.byo_set_iv(IV), "set edge IV failed")
    encrypted = value(api.byo_edge_encrypt(DATA), "edge encryption failed")
    require(api.byo_set_iv(IV), "reset edge IV failed")
    require(value(api.byo_edge_decrypt(encrypted), "edge decryption failed") == DATA, "edge roundtrip mismatch")
    peer = value(api.byo_pairing_init(), "ECDH pairing init failed")
    public = value(api.byo_generate_shared(0, peer), "ECDH generate failed")
    require(api.byo_pairing(1, public), "ECDH pairing failed")
    bitmap(api.byo_key_status, 3)
    require(aes(api, 0) == aes(api, 1), "paired AES keys disagree")
    for slot in (0, 1):
        require(api.byo_delete_shared(slot), "delete shared key failed")
    bitmap(api.byo_key_status, 0)
    require(api.byo_save_secret(0, DATA), "save secret failed")
    bitmap(api.byo_secret_status, 1)
    require(value(api.byo_read_secret(0), "read secret failed") == DATA, "secret mismatch")
    require(api.byo_delete_secret(0), "delete secret failed")
    bitmap(api.byo_secret_status, 0)
    require(api.byo_gen_signkey(0), "generate signing key failed")
    bitmap(api.byo_signkey_status, 1)
    public = value(api.byo_get_verify_key(0), "get public key failed")
    signature = value(api.byo_sign_key(0, DATA), "P-256 signing failed")
    require(value(api.byo_verify(0, DATA, signature), "P-256 verification failed"), "device rejected signature")
    require(len(signature) == 64, "P-256 signature length mismatch")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + public)
    encoded = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    key.verify(encoded, DATA, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    require(api.byo_del_signkey(0), "delete signing key failed")
    bitmap(api.byo_signkey_status, 0)


def pqc(api, mldsa, mlkem):
    bitmap(api.byo_mldsa_key_status, 0)
    bitmap(api.byo_mlkem_key_status, 0)
    require(api.byo_mldsa_generate_key(0), "ML-DSA generation failed")
    bitmap(api.byo_mldsa_key_status, 1)
    public = value(api.byo_mldsa_get_public_key(0), "ML-DSA public key failed")
    signature = value(api.byo_mldsa_sign(0, DATA), "ML-DSA signing failed")
    mldsa.MLDSA65PublicKey.from_public_bytes(public).verify(signature, DATA, context=b"")
    require(api.byo_mldsa_delete_key(0), "ML-DSA deletion failed")
    bitmap(api.byo_mldsa_key_status, 0)
    host = mlkem.MLKEM768PrivateKey.generate()
    ciphertext = value(api.byo_mlkem_encapsulate(0, host.public_key().public_bytes_raw()), "ML-KEM encapsulation failed")
    bitmap(api.byo_mlkem_key_status, 1)
    aes(api, 0, host.decapsulate(ciphertext))
    require(api.byo_mlkem_delete_key(0), "ML-KEM deletion failed")
    bitmap(api.byo_mlkem_key_status, 0)
    public = value(api.byo_mlkem_pairing_init(), "ML-KEM pairing init failed")
    shared, ciphertext = mlkem.MLKEM768PublicKey.from_public_bytes(public).encapsulate()
    require(api.byo_mlkem_pairing_final(0, ciphertext), "ML-KEM pairing final failed")
    bitmap(api.byo_mlkem_key_status, 1)
    aes(api, 0, shared)
    require(api.byo_mlkem_delete_key(0), "ML-KEM pairing deletion failed")
    bitmap(api.byo_mlkem_key_status, 0)


def run(api, port, pin):
    require(api.connect_port(port, baudrate=921600, timeout=0.5), "connection failed")
    info = api.get_device_info()
    parts = info.get("fw", "").split(".")
    require(len(parts) == 3 and all(p.isdecimal() for p in parts), "firmware version is unknown; no reset performed")
    enabled = int(parts[1]) >= 17
    if enabled:
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
        except ImportError as exc:
            raise RuntimeError("PQC validation requires cryptography >= 48; no reset performed") from exc
    else:
        print("SKIP PQC: firmware x.17.0 or later required; no PQC requests will be sent.")
    require(len(value(api.trng(), "TRNG failed")) >= 16, "short TRNG response")
    for mode, test in enumerate((akm, pm, otp, byo), 1):
        print(f"Testing {NAMES[mode - 1]}", flush=True)
        prepare(api, mode, pin)
        test(api)
        if mode == 4 and enabled:
            pqc(api, mldsa, mlkem)
        reset(api)
        print(f"PASS {NAMES[mode - 1]}", flush=True)
    require(api.secure_channel(), "secure channel failed")
    require(api.get_device_info().get("uid") == info.get("uid"), "secure device identity mismatch")
    require(len(value(api.trng(), "secure TRNG failed")) >= 16, "short secure TRNG response")
    print("PASS acceptance: all four applications reset; FIDO2 excluded.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True)
    parser.add_argument("--force", action="store_true", help="consent to erase all four CLI applications")
    parser.add_argument("--pin", default="123456", help="test PIN, also used to unlock existing applications (default: 123456)")
    args = parser.parse_args(argv)
    if not args.force:
        parser.error("--force is required; this test erases application PINs, records, and keys")
    if not args.pin.isascii() or not 1 <= len(args.pin) <= 32:
        parser.error("PIN must be 1..32 ASCII characters")
    print("WARNING: erasing all four CLI applications on this disposable key.")
    api = SaseApi()
    try:
        run(api, args.port, args.pin.encode("ascii"))
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        print(f"FAIL: {exc}. Test data or a test PIN may remain; inspect before reuse.", file=sys.stderr)
        return 1
    finally:
        api.disconnect_port()


if __name__ == "__main__":
    sys.exit(main())
