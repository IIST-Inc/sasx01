"""Windows host bridge for real Ankhor CDC; no simulator fallback or PIN storage."""
import base64
import hmac
import json
import secrets
import threading
import time
from pathlib import Path
import httpx
from fastapi import FastAPI, HTTPException, Response
from .agent import Agent
from .builder import build, issue_license
from .cli import private_key
from .crypto import canonical
from .serial_device import Transport, AnkhorDevice, parse_info


class HardwareController:
    def __init__(self, port, directory, payload, vendor_key, slot=0):
        self.port, self.directory = port, Path(directory)
        self.payload, self.vendor_key, self.slot = Path(payload), Path(vendor_key), slot
        if not 0 <= slot <= 7: raise ValueError("Slot must be 0..7")
        self.lock = threading.RLock()
        self.transport = None
        self.tickets = {}

    def connection(self):
        if self.transport is None or (hasattr(self.transport, 'io') and not self.transport.io.is_open):
            self.transport = Transport(self.port, timeout=12)
        return self.transport

    @staticmethod
    def _forget_password(record):
        password = record.pop("password", None)
        if password is not None: password[:] = b'\0' * len(password)

    def _clear_tickets(self):
        for record in self.tickets.values(): self._forget_password(record)
        self.tickets.clear()

    def _expire_password(self, ticket):
        with self.lock:
            record = self.tickets.get(ticket)
            if record and not record["confirmed"]:
                self._forget_password(record)
                self.tickets.pop(ticket, None)

    def status(self):
        with self.lock:
            t = self.connection()
            info = parse_info(t.rpc(0))
            mode, active = t.rpc(3, length=1)[0], t.rpc(0x13, length=1)[0] == 0
            if active and mode != 4:
                return {"connected": True, "model": info["model"], "firmware": info["firmware"], "state": "other_app_active"}
            if mode != 4: t.rpc(4, b"\x04", length=0)
            try:
                status, data = t.rpc(0x10, return_status=True)
                if status not in (0, 1): raise ValueError("Unknown PIN status")
            finally:
                if mode != 4: t.rpc(4, bytes([mode]), length=0)
            ready = (self.directory / "hardware.ankhor").exists() and (self.directory / "hardware-license.json").exists()
            return {"connected": True, "model": info["model"], "firmware": info["firmware"],
                    "pin_configured": status == 0, "bundle_ready": ready,
                    "state": "ready" if status == 0 and ready else "setup_required",
                    "slot": self.slot}

    @staticmethod
    def pin_bytes(pin):
        if not isinstance(pin, str): raise ValueError("Enter the BYO password")
        raw = pin.encode("utf-8")
        if not 1 <= len(raw) <= 32: raise ValueError("BYO password must be 1–32 UTF-8 bytes")
        return raw

    def _select_secure_byo(self):
        t = self.connection()
        mode, active = t.rpc(3, length=1)[0], t.rpc(0x13, length=1)[0] == 0
        if mode != 4 and active: raise ValueError("Deactivate the other Ankhor application first")
        if t.key is None: t.secure()
        if mode != 4: t.rpc(4, b"\x04", length=0)
        return t

    def _activate(self, pin):
        raw = self.pin_bytes(pin)
        t = self._select_secure_byo()
        status, retries = t.rpc(0x10, return_status=True)
        if status != 0 or len(retries) != 1 or retries[0] <= 1:
            raise PermissionError("Password not configured or too few safe attempts remain; no PIN attempt made")
        # Firmware returns success without checking a PIN if already activated.
        # Explicitly release first so EVERY password submission is checked by the key.
        if t.rpc(0x13, length=1)[0] == 0: t.rpc(0x15, length=0)
        self._clear_tickets()
        t.rpc(0x14, raw, length=0)  # One attempt; never retry.
        return AnkhorDevice(t, self.slot)

    def prepare(self, pin, confirm_pin, initialize):
        raw = self.pin_bytes(pin)
        if pin != confirm_pin: raise ValueError("Passwords do not match")
        with self.lock:
            bundle_path = self.directory / "hardware.ankhor"
            if bundle_path.exists() or (self.directory / "hardware-license.json").exists():
                raise ValueError("Hardware release already exists; setup will not overwrite it")
            # Validate local inputs before any device provisioning.
            vendor = private_key(self.vendor_key)
            payload = self.payload.read_bytes()
            t = self._select_secure_byo()
            status, _ = t.rpc(0x10, return_status=True)
            if status == 1:
                if not initialize: raise ValueError("Explicit first-time setup consent required")
                if len(raw) < 8: raise ValueError("Choose at least 8 UTF-8 bytes for a new password")
                t.rpc(0x11, raw, length=0)  # Requires a physical press/release.
                # Inspected SET_PIN leaves the SASe signature loaded while the
                # application activation flag is false. RELEASE then does not
                # flush it. Reconnect before attempting ACTIVATE, or even the
                # correct password can consume a retry on this firmware.
                t.close()
                self.transport = None
                return {"ready": False, "password_created": True, "reconnect_required": True}
            elif status != 0:
                raise ValueError("Unable to read BYO PIN status")
            device = self._activate(pin)
            occupied = t.rpc(0x40, length=1)[0] & (1 << self.slot)
            if not occupied:
                if not initialize: raise ValueError("Explicit consent required to create the demo signing slot")
                t.rpc(0x42, bytes([self.slot]), length=0)
            bundle = build(payload, device, vendor, release="hardware-demo-0.1", deployment="hardware-lab-001")
            now = int(time.time())
            license_record = issue_license(bundle, vendor, not_before=now, expires_at=now+86400)
            agent = Agent(device, vendor.public_key().public_bytes_raw(), bundle, license_record)
            if agent.unlock() != payload: raise ValueError("Hardware wrapping verification failed")
            self.directory.mkdir(parents=True, exist_ok=True)
            with bundle_path.open("xb") as stream: stream.write(canonical(bundle))
            with (self.directory / "hardware-license.json").open("xb") as stream: stream.write(canonical(license_record))
            t.rpc(0x15, length=0)
            return {"ready": True, "hardware_wrap_verified": True}

    def authenticate(self, pin):
        with self.lock:
            # Password verification must not unwrap a data key or decrypt the
            # workload. The gateway calls confirm only after verifying FIDO2.
            # This ordering is application policy, not a boundary against root.
            self._activate(pin)
            # FIDO2 shares SASe hardware with BYO. Leave it free for the ceremony.
            self.connection().rpc(0x15, length=0)
            ticket = secrets.token_urlsafe(32)
            self.tickets[ticket] = {"expires": time.monotonic()+120, "confirmed": False,
                                    "password": bytearray(self.pin_bytes(pin))}
            timer = threading.Timer(120, self._expire_password, args=(ticket,))
            timer.daemon = True
            timer.start()
            return {"ticket": ticket}

    def _agent(self, device):
        bundle = json.loads((self.directory / "hardware.ankhor").read_text())
        license_record = json.loads((self.directory / "hardware-license.json").read_text())
        return Agent(device, private_key(self.vendor_key).public_key().public_bytes_raw(), bundle, license_record)

    def confirm(self, ticket):
        with self.lock:
            record = self.tickets.get(ticket)
            if not record or record["expires"] <= time.monotonic() or record["confirmed"]:
                raise PermissionError("Password authorization expired or already confirmed")
            self.tickets.pop(ticket)
            try:
                # One activation with the already-verified password, AFTER MFA,
                # restores BYO following FIDO2. No retry after any device error.
                device = self._activate(record["password"].decode("utf-8"))
                self._agent(device).unlock()
                self.tickets[ticket] = {"expires": time.monotonic()+900, "confirmed": True}
            finally:
                self._forget_password(record)

    def unlock(self, ticket):
        with self.lock:
            record = self.tickets.get(ticket)
            if not record or record["expires"] <= time.monotonic() or not record["confirmed"]:
                raise PermissionError("Password and FIDO2 authorization required")
            return self._agent(AnkhorDevice(self.connection(), self.slot)).unlock()

    def trng_token(self):
        with self.lock:
            random_bytes = self.connection().rpc(0x01, length=32)
            if len(set(random_bytes)) == 1: raise ValueError("TRNG returned a constant block")
            return base64.urlsafe_b64encode(random_bytes).rstrip(b"=").decode("ascii")

    def revoke(self):
        with self.lock:
            self._clear_tickets()
            if self.transport is not None and self.transport.io.is_open and self.transport.rpc(3, length=1) == b'\x04':
                self.transport.rpc(0x15, length=0)

    def close(self):
        with self.lock:
            self._clear_tickets()
            if self.transport is not None: self.transport.close()


class RemoteHardware:
    def __init__(self, url, token): self.url, self.token = url.rstrip("/"), token
    def call(self, path, body=None):
        with httpx.Client(timeout=20, trust_env=False) as client:
            response = client.post(self.url+path, json=body or {}, headers={"Authorization":"Bearer "+self.token})
            if response.status_code != 200: raise ValueError("Ankhor operation failed. Check the key, password and physical touch; no automatic retry was made.")
            return response.json()
    def status(self): return self.call("/v1/status")
    def prepare(self, pin, confirm_pin, initialize): return self.call("/v1/setup", {"pin":pin,"confirm_pin":confirm_pin,"initialize":initialize})
    def authenticate(self, pin): return self.call("/v1/password", {"pin":pin})["ticket"]
    def confirm(self, ticket): self.call("/v1/confirm", {"ticket":ticket})
    def trng_token(self):
        result = self.call("/v1/trng")
        if result.get("source") != "ankhor-usb-cdc-trng" or len(result.get("token", "")) != 43:
            raise ValueError("Invalid hardware token response")
        return result["token"]
    def revoke(self): self.call("/v1/revoke")


def create_hardware_app(controller, token):
    if len(token)<32: raise ValueError("Host bridge requires a strong access token")
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    @app.middleware("http")
    async def authorize(request, call_next):
        if request.headers.get("origin") or not hmac.compare_digest(request.headers.get("authorization",""),"Bearer "+token):
            return Response(status_code=401)
        size=request.headers.get("content-length","")
        if not size.isdigit() or int(size)>4096: return Response(status_code=413)
        response=await call_next(request)
        response.headers["Cache-Control"]="no-store"
        return response
    @app.post("/v1/{operation}")
    def operate(operation: str, body: dict):
        try:
            if operation=="status": return controller.status()
            if operation=="setup": return controller.prepare(body["pin"],body["confirm_pin"],body.get("initialize") is True)
            if operation=="password": return controller.authenticate(body["pin"])
            if operation=="confirm": controller.confirm(body["ticket"]); return {"ok":True}
            if operation=="trng": return {"token":controller.trng_token(),"source":"ankhor-usb-cdc-trng"}
            if operation=="revoke": controller.revoke(); return {"ok":True}
            if operation=="payload": return Response(controller.unlock(body["ticket"]),media_type="application/octet-stream")
            raise ValueError("Unknown operation")
        except Exception:
            raise HTTPException(503,"Hardware operation unavailable; no fallback or automatic PIN retry") from None
    return app
