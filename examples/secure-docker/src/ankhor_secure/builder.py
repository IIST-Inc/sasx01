"""Vendor-side packaging: only ciphertext and signed public metadata are delivered."""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .crypto import canonical, b64, digest, sign_record, verify_record

MAX_PAYLOAD = 16 * 1024 * 1024


def build(payload, device, vendor_key, *, release, deployment, image_uid=None, mac=None):
    if not 0 < len(payload) <= MAX_PAYLOAD or not release or not deployment:
        raise ValueError("Payload, release and deployment are required; payload limit is 16 MiB")
    key, iv, nonce = os.urandom(32), os.urandom(16), os.urandom(12)
    metadata = {"schema": 1, "release": release, "deployment": deployment,
                "device_public_key": b64(device.public_key()), "simulated": device.simulated,
                "payload_algorithm": "AES-256-GCM", "wrap_algorithm": "SIM-CBC-v1" if device.simulated else getattr(device, 'wrap_algorithm', 'ANKHOR-EDGE-v1'),
                "wrap_iv": b64(iv), "wrapped_key": b64(device.wrap(key, iv)), "nonce": b64(nonce)}
    if hasattr(device, "slot"):
        metadata["signing_slot"] = device.slot
    if hasattr(device, 'wrap_slot'): metadata['wrapping_slot'] = device.wrap_slot
    if hasattr(device, 'algorithm'): metadata['device_algorithm'] = device.algorithm
    if hasattr(device, 'info'): metadata['device_uid'] = device.info['uid']
    if image_uid is not None: metadata['image_uid'] = image_uid
    if mac is not None:
        from .host_binding import normalize_mac
        metadata['host_mac'] = normalize_mac(mac)
    ciphertext = AESGCM(key).encrypt(nonce, payload, canonical(metadata))
    body = {"kind": "ankhor-release", "schema": 1, "metadata": metadata,
            "ciphertext_sha256": digest(ciphertext).hex()}
    return {"manifest": sign_record(body, vendor_key), "ciphertext": b64(ciphertext)}


def release_id(bundle):
    return digest(canonical(bundle["manifest"]["body"])).hex()


def issue_license(bundle, vendor_key, *, not_before, expires_at, features=("compute",)):
    if type(not_before) is not int or type(expires_at) is not int or expires_at <= not_before:
        raise ValueError("License must have an ordered integer validity window")
    body = verify_record(bundle["manifest"], vendor_key.public_key().public_bytes_raw(), "ankhor-release")
    m = body["metadata"]
    return sign_record({"kind": "ankhor-license", "schema": 1, "release_id": release_id(bundle),
                        "release": m["release"], "deployment": m["deployment"],
                        "device_public_key": m["device_public_key"], "features": list(features),
                        "not_before": not_before, "expires_at": expires_at}, vendor_key)
