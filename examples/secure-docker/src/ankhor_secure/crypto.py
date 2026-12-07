"""Small, versioned signed records. No custom cryptographic primitives."""
import base64
import hashlib
import json
from cryptography.hazmat.primitives.asymmetric import ed25519, ec, utils
from cryptography.hazmat.primitives import hashes


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value):
    return base64.b64decode(value, validate=True)


def digest(data):
    return hashlib.sha256(data).digest()


def sign_record(body, key):
    return {"body": body, "signature": b64(key.sign(canonical(body)))}


def verify_record(record, public_key, kind):
    if set(record) != {"body", "signature"}:
        raise ValueError("Invalid signed record")
    ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(unb64(record["signature"]), canonical(record["body"]))
    if record["body"].get("kind") != kind or record["body"].get("schema") != 1:
        raise ValueError("Unsupported record type/version")
    return record["body"]


def ec_public(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]


def sign_digest(key, message):
    signature = key.sign(message, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(signature)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_digest(public_key, message, signature):
    if len(public_key) != 64 or len(message) != 32 or len(signature) != 64:
        raise ValueError("Invalid P-256 proof size")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + public_key)
    der = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    key.verify(der, message, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
