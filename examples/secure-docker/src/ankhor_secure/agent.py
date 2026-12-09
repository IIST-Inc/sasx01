"""Host-side policy checks. Host root can patch these and capture returned plaintext."""
import hmac
import os
import threading
import time
from fastapi import FastAPI, Header, HTTPException, Response
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .builder import MAX_PAYLOAD, release_id
from .crypto import canonical, unb64, digest, verify_record, verify_digest


class Agent:
    def __init__(self, device, vendor_public_key, bundle, license_record, *, allow_simulator=False, clock=time.time, host_addresses=None):
        if device.simulated and not allow_simulator:
            raise ValueError("Simulator requires explicit opt-in")
        self.device, self.vendor_key = device, vendor_public_key
        self.bundle, self.license = bundle, license_record
        self.clock = clock
        self.host_addresses = host_addresses
        self.session = os.urandom(32).hex()
        self.lock = threading.Lock()

    def _validate(self):
        body = verify_record(self.bundle["manifest"], self.vendor_key, "ankhor-release")
        m = body["metadata"]
        lic = verify_record(self.license, self.vendor_key, "ankhor-license")
        if m["schema"] != 1 or m["payload_algorithm"] != "AES-256-GCM":
            raise ValueError("Unsupported encryption profile")
        expected_wrap = "SIM-CBC-v1" if self.device.simulated else getattr(self.device, 'wrap_algorithm', 'ANKHOR-EDGE-v1')
        if m["simulated"] is not self.device.simulated or m["wrap_algorithm"] != expected_wrap:
            raise ValueError("Device/profile mismatch")
        if lic["release_id"] != release_id(self.bundle) or any(lic[k] != m[k] for k in ("release", "deployment", "device_public_key")):
            raise ValueError("License binding mismatch")
        if type(lic["not_before"]) is not int or type(lic["expires_at"]) is not int:
            raise ValueError("Invalid license timestamps")
        if not lic["not_before"] <= self.clock() < lic["expires_at"] or "compute" not in lic["features"]:
            raise PermissionError("License expired, not active, or missing compute entitlement")
        if m.get('host_mac'):
            from .host_binding import host_macs
            addresses = self.host_addresses if self.host_addresses is not None else host_macs()
            if m['host_mac'] not in addresses: raise PermissionError('Host MAC does not match the license')
        if len(self.bundle["ciphertext"]) > (MAX_PAYLOAD + 16) * 4 // 3 + 4:
            raise ValueError("Payload exceeds limit")
        ciphertext = unb64(self.bundle["ciphertext"])
        if digest(ciphertext).hex() != body["ciphertext_sha256"]:
            raise ValueError("Ciphertext hash mismatch")
        return m, lic, ciphertext

    def _prove(self, metadata, *, session, purpose):
        public_key = unb64(metadata["device_public_key"])
        if self.device.public_key() != public_key:
            raise PermissionError("Wrong device signing identity")
        challenge = digest(canonical({"domain": "ankhor-presence-v2", "release_id": release_id(self.bundle),
                                      "deployment": metadata["deployment"], "session": session or self.session,
                                      "purpose": purpose, "nonce": os.urandom(32).hex()}))
        verify_digest(public_key, challenge, self.device.sign(challenge), metadata.get('device_algorithm', 'P-256'))

    def check_presence(self, *, session=""):
        """Verify a fresh licensed key proof without unwrapping or decrypting."""
        with self.lock:
            metadata, license_body, _ = self._validate()
            self._prove(metadata, session=session, purpose="presence")
            return {"verified": True, "simulated": self.device.simulated,
                    "image_uid": metadata.get('image_uid'), "host_mac": metadata.get('host_mac'),
                    "algorithm": metadata.get('device_algorithm', 'P-256'),
                    "release": metadata["release"], "deployment": metadata["deployment"],
                    "device_fingerprint": digest(unb64(metadata["device_public_key"])).hex(),
                    "issuer_fingerprint": digest(self.vendor_key).hex(),
                    "features": license_body["features"], "expires_at": license_body["expires_at"],
                    "verified_at": int(self.clock())}

    def unlock(self, *, session=""):
        # Serialize proof and unwrap because the device CBC state is shared.
        with self.lock:
            m, _, ciphertext = self._validate()
            self._prove(m, session=session, purpose="unlock")
            key = self.device.unwrap(unb64(m["wrapped_key"]), unb64(m["wrap_iv"]))
            # This plaintext and DEK are observable to root. Python cannot promise zeroization.
            return AESGCM(key).decrypt(unb64(m["nonce"]), ciphertext, canonical(m))


def create_app(agent, token):
    if len(token) < 32:
        raise ValueError("Agent token must contain at least 32 characters")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health():
        return {"status": "running", "simulated": agent.device.simulated, "confidential_execution": False}

    @app.post("/v1/payload")
    def payload(authorization: str = Header(default="")):
        if not hmac.compare_digest(authorization, "Bearer " + token):
            raise HTTPException(401, "Unauthorized")
        try:
            data = agent.unlock()
        except Exception:
            # Do not disclose padding, licensing, transport or cryptographic details remotely.
            raise HTTPException(403, "Protected workload unavailable") from None
        return Response(data, media_type="application/octet-stream", headers={"Cache-Control": "no-store"})

    return app
