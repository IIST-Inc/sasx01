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
    def __init__(self, device, vendor_public_key, bundle, license_record, *, allow_simulator=False, clock=time.time):
        if device.simulated and not allow_simulator:
            raise ValueError("Simulator requires explicit opt-in")
        self.device, self.vendor_key = device, vendor_public_key
        self.bundle, self.license = bundle, license_record
        self.clock = clock
        self.lock = threading.Lock()

    def unlock(self):
        # Serialize IV reset, proof and unwrap: Ankhor's BYO CBC state is shared.
        with self.lock:
            body = verify_record(self.bundle["manifest"], self.vendor_key, "ankhor-release")
            m = body["metadata"]
            lic = verify_record(self.license, self.vendor_key, "ankhor-license")
            if m["schema"] != 1 or m["payload_algorithm"] != "AES-256-GCM":
                raise ValueError("Unsupported encryption profile")
            expected_wrap = "SIM-CBC-v1" if self.device.simulated else "ANKHOR-EDGE-v1"
            if m["simulated"] is not self.device.simulated or m["wrap_algorithm"] != expected_wrap:
                raise ValueError("Device/profile mismatch")
            if lic["release_id"] != release_id(self.bundle) or any(lic[k] != m[k] for k in ("release", "deployment", "device_public_key")):
                raise ValueError("License binding mismatch")
            if type(lic["not_before"]) is not int or type(lic["expires_at"]) is not int:
                raise ValueError("Invalid license timestamps")
            if not lic["not_before"] <= self.clock() < lic["expires_at"] or "compute" not in lic["features"]:
                raise PermissionError("License expired, not active, or missing compute entitlement")
            if len(self.bundle["ciphertext"]) > (MAX_PAYLOAD + 16) * 4 // 3 + 4:
                raise ValueError("Payload exceeds limit")
            ciphertext = unb64(self.bundle["ciphertext"])
            if digest(ciphertext).hex() != body["ciphertext_sha256"]:
                raise ValueError("Ciphertext hash mismatch")
            public_key = unb64(m["device_public_key"])
            if self.device.public_key() != public_key:
                raise PermissionError("Wrong device signing identity")
            challenge = digest(canonical({"domain": "ankhor-presence-v1", "release_id": release_id(self.bundle),
                                          "deployment": m["deployment"], "nonce": os.urandom(32).hex()}))
            verify_digest(public_key, challenge, self.device.sign(challenge))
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
