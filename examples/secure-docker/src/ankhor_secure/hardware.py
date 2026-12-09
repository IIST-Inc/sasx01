"""Windows host bridge for real Ankhor CDC; no simulator fallback or PIN storage."""
import base64
import hmac
import json
import logging
import secrets
import threading
import time
from pathlib import Path
import httpx
from fastapi import FastAPI, HTTPException, Response
from .agent import Agent
from .builder import build, issue_license
from .cli import private_key
from .crypto import canonical, verify_record
from .serial_device import Transport, AnkhorDevice, parse_info, DeviceRejected
from .demo_state import DemoState
from .errors import HardwareError, MESSAGES


class HardwareController:
    def __init__(self, port, directory, payload, vendor_key, slot=0):
        self.port, self.directory = port, Path(directory)
        self.payload, self.vendor_key, self.slot = Path(payload), Path(vendor_key), slot
        if not 0 <= slot <= 7: raise ValueError("Slot must be 0..7")
        self.lock = threading.RLock()
        self.transport = None
        self.tickets = {}
        self.local_state = DemoState(directory)
        self.reconnect_required = False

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
        try:
            return self._status()
        except (OSError, TimeoutError, ValueError, PermissionError):
            with self.lock: self._disconnect()
            return {'connected': False, 'state': 'reconnect_required', 'message': MESSAGES['reconnect_required']}

    def _disconnect(self):
        self._clear_tickets()
        try:
            if self.transport is not None: self.transport.close()
        finally:
            self.transport = None
            self.reconnect_required = True

    def _status(self):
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
            self.reconnect_required = False
            ready = status == 0 and (self.directory / "hardware.ankhor").exists() and (self.directory / "hardware-license.json").exists()
            if status == 1: self._clear_tickets()
            return {"connected": True, "model": info["model"], "firmware": info["firmware"],
                    "pin_configured": status == 0, "bundle_ready": ready,
                    "state": "pin_not_set" if status == 1 else "ready" if ready else "setup_required",
                    "message": MESSAGES['pin_not_set'] if status == 1 else '',
                    "slot": self.slot}

    @staticmethod
    def pin_bytes(pin):
        if not isinstance(pin, str): raise HardwareError('invalid_pin')
        raw = pin.encode("utf-8")
        if not 1 <= len(raw) <= 32: raise HardwareError('invalid_pin')
        return raw

    def _select_secure_byo(self):
        if self.reconnect_required: raise HardwareError('reconnect_required')
        t = self.connection()
        mode, active = t.rpc(3, length=1)[0], t.rpc(0x13, length=1)[0] == 0
        if mode != 4 and active: raise HardwareError('other_app_active')
        if t.key is None: t.secure()
        if mode != 4: t.rpc(4, b"\x04", length=0)
        return t

    def _activate(self, pin):
        raw = self.pin_bytes(pin)
        t = self._select_secure_byo()
        status, retries = t.rpc(0x10, return_status=True)
        if status == 1: raise HardwareError('pin_not_set')
        if status != 0 or len(retries) != 1 or retries[0] <= 1:
            raise HardwareError('attempts_low')
        # Firmware returns success without checking a PIN if already activated.
        # Explicitly release first so EVERY password submission is checked by the key.
        if t.rpc(0x13, length=1)[0] == 0: t.rpc(0x15, length=0)
        self._clear_tickets()
        t.rpc(0x14, raw, length=0)  # One attempt; never retry.
        return AnkhorDevice(t, self.slot)

    def prepare(self, pin, confirm_pin, initialize):
        raw = self.pin_bytes(pin)
        if pin != confirm_pin: raise HardwareError('invalid_pin')
        if not initialize: raise ValueError('Explicit setup consent required')
        with self.lock:
            bundle_path = self.directory / "hardware.ankhor"
            # Validate local inputs before any device provisioning.
            try:
                vendor = private_key(self.vendor_key)
                payload = self.payload.read_bytes()
            except OSError: raise HardwareError('setup_failed') from None
            t = self._select_secure_byo()
            status, _ = t.rpc(0x10, return_status=True)
            if status == 1:
                if len(raw) < 8: raise HardwareError('invalid_pin')
                self.local_state.clear()  # Discard a release from before an external BYO reset.
                t.rpc(0x11, raw, length=0)  # Requires a physical press/release.
                # Inspected SET_PIN leaves the SASe signature loaded while the
                # application activation flag is false. RELEASE then does not
                # flush it. Reconnect before attempting ACTIVATE, or even the
                # correct password can consume a retry on this firmware.
                self.transport = t
                self._disconnect()
                return {"ready": False, "password_created": True, "reconnect_required": True}
            elif status != 0:
                raise ValueError("Unable to read BYO PIN status")
            if bundle_path.exists() and (self.directory / "hardware-license.json").exists():
                return {"ready": True, "already_prepared": True}
            self.local_state.clear()  # Recover a partial or invalidated local release.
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
                                    "generation": self.local_state.generation(),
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
            if not record or record["expires"] <= time.monotonic() or record["confirmed"] or record.get('generation', 'initial') != self.local_state.generation():
                raise PermissionError("Password authorization expired or already confirmed")
            self.tickets.pop(ticket)
            try:
                # One activation with the already-verified password, AFTER MFA,
                # restores BYO following FIDO2. No retry after any device error.
                device = self._activate(record["password"].decode("utf-8"))
                self._agent(device).check_presence(session=ticket)
                self.tickets[ticket] = {"expires": time.monotonic()+900, "confirmed": True, "generation": self.local_state.generation()}
            finally:
                self._forget_password(record)

    def _licensed_operation(self, ticket, *, presence=False):
        with self.lock:
            record = self.tickets.get(ticket)
            if not record or record["expires"] <= time.monotonic() or not record["confirmed"] or record.get('generation', 'initial') != self.local_state.generation():
                raise PermissionError("Password and FIDO2 authorization required")
            try:
                agent = self._agent(AnkhorDevice(self.connection(), self.slot))
                return agent.check_presence(session=ticket) if presence else agent.unlock(session=ticket)
            except Exception:
                self.tickets.pop(ticket, None)
                raise

    def presence(self, ticket):
        try:
            return self._licensed_operation(ticket, presence=True)
        except (OSError, TimeoutError):
            with self.lock: self._disconnect()
            raise HardwareError('license_unavailable') from None
        except Exception:
            raise HardwareError('license_unavailable') from None

    def unlock(self, ticket):
        return self._licensed_operation(ticket)

    def change_pin(self, ticket, old_pin, new_pin, confirm_pin):
        old, new = self.pin_bytes(old_pin), self.pin_bytes(new_pin)
        if new_pin != confirm_pin or len(new) < 8 or old == new: raise HardwareError('invalid_pin')
        with self.lock:
            record = self.tickets.get(ticket)
            if not record or not record['confirmed'] or record['expires'] <= time.monotonic() or record.get('generation', 'initial') != self.local_state.generation():
                raise PermissionError('Sign in before changing the BYO PIN')
            t = self._select_secure_byo()
            status, retries = t.rpc(0x10, return_status=True)
            if status == 1: raise HardwareError('pin_not_set')
            if status != 0 or len(retries) != 1 or retries[0] <= 1: raise HardwareError('attempts_low')
            self._clear_tickets()
            try:
                t.rpc(0x12, bytes([len(old)]) + old + bytes([len(new)]) + new, length=0)
            finally:
                # The key may have changed even if its final response was lost.
                self._disconnect()
                self.local_state.clear()
            return {'ok': True, 'pin_changed': True, 'reconnect_required': True}

    def reset_byo(self, confirmation):
        if confirmation != 'ERASE BYO': raise ValueError('Explicit BYO erase confirmation required')
        with self.lock:
            t = self._select_secure_byo()
            try:
                t.rpc(0x16, length=0)  # Physical presence required; erases the selected BYO app.
            finally:
                self._disconnect()
                self.local_state.clear()
            return {'ok': True, 'byo_erased': True, 'reconnect_required': True}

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


class LicensedHardwareController(HardwareController):
    """Customer bridge. Only encrypted assets and a public issuer key are loaded."""

    def __init__(self, port, directory, release_directory):
        release = Path(release_directory)
        self.bundle = json.loads((release / 'release.ankhor').read_text(encoding='utf-8'))
        self.license_record = json.loads((release / 'license.json').read_text(encoding='utf-8'))
        self.issuer_public_key = (release / 'vendor.pub').read_bytes()
        manifest = verify_record(self.bundle['manifest'], self.issuer_public_key, 'ankhor-release')
        verify_record(self.license_record, self.issuer_public_key, 'ankhor-license')
        if manifest['metadata']['simulated'] is not False:
            raise ValueError('Customer mode requires a real hardware release')
        self.metadata = manifest['metadata']
        super().__init__(port, directory, '', '', manifest['metadata'].get('signing_slot', 0))

    def _agent(self, device):
        if self.metadata.get('wrap_algorithm') == 'ANKHOR-SLOT-CBC-v1':
            from .licensed_device import LicensedDevice
            device = LicensedDevice(device.transport, self.slot, self.metadata['wrapping_slot'], self.metadata['device_algorithm'])
        return Agent(device, self.issuer_public_key, self.bundle, self.license_record)

    def _activate(self, pin):
        info = parse_info(self.connection().rpc(0))
        if self.metadata.get('device_uid') and info['uid'] != self.metadata['device_uid']:
            raise HardwareError('manufacturer_required')
        device = super()._activate(pin)
        try: self._agent(device).check_presence(session='login')
        except Exception: raise HardwareError('license_unavailable') from None
        return device

    def _status(self):
        result = super()._status()
        result['manufacturer_bound'] = True
        result['bundle_ready'] = True
        result['image_uid'] = self.metadata.get('image_uid')
        result['signature_algorithm'] = self.metadata.get('device_algorithm', 'P-256')
        result['host_mac'] = self.metadata.get('host_mac')
        if result.get('pin_configured') is False:
            result.update(state='licensed_key_required', message=MESSAGES['manufacturer_required'])
        elif result.get('pin_configured'):
            result['state'] = 'ready'
        return result

    def status(self):
        return {**super().status(), 'manufacturer_bound': True, 'image_uid': self.metadata.get('image_uid'),
                'signature_algorithm': self.metadata.get('device_algorithm', 'P-256'), 'host_mac': self.metadata.get('host_mac')}

    def prepare(self, pin, confirm_pin, initialize):
        raise HardwareError('manufacturer_required')

    def change_pin(self, ticket, old_pin, new_pin, confirm_pin):
        if self.metadata.get('wrap_algorithm') != 'ANKHOR-SLOT-CBC-v1':
            raise HardwareError('manufacturer_required')
        return {**super().change_pin(ticket, old_pin, new_pin, confirm_pin), 'binding_preserved': True}

    def recovery_code(self):
        from .recovery import read_totp
        with self.lock:
            t = self.connection()
            if parse_info(t.rpc(0))['uid'] != self.metadata.get('device_uid'):
                raise HardwareError('manufacturer_required')
            if t.key is None: t.secure()
            self._clear_tickets()
            try:
                return {'image_uid': self.metadata['image_uid'], 'code': read_totp(t, self.metadata['image_uid']),
                        'reconnect_required': True}
            finally: self._disconnect()


class RemoteHardware:
    def __init__(self, url, token): self.url, self.token = url.rstrip("/"), token
    def call(self, path, body=None):
        try:
            with httpx.Client(timeout=130, trust_env=False) as client:
                response = client.post(self.url+path, json=body or {}, headers={"Authorization":"Bearer "+self.token})
        except httpx.ConnectError: raise HardwareError('service_unavailable') from None
        except httpx.TransportError: raise HardwareError('pin_change_unconfirmed' if path == '/v1/change-pin' else 'reconnect_required') from None
        if response.status_code != 200:
            try: code = response.json().get('detail', {}).get('code')
            except (ValueError, AttributeError): code = 'setup_failed'
            raise HardwareError(code)
        return response.json()
    def status(self): return self.call("/v1/status")
    def prepare(self, pin, confirm_pin, initialize): return self.call("/v1/setup", {"pin":pin,"confirm_pin":confirm_pin,"initialize":initialize})
    def authenticate(self, pin): return self.call("/v1/password", {"pin":pin})["ticket"]
    def confirm(self, ticket): self.call("/v1/confirm", {"ticket":ticket})
    def presence(self, ticket): return self.call('/v1/presence', {'ticket':ticket})
    def recovery_code(self): return self.call('/v1/recovery-code')
    def trng_token(self):
        result = self.call("/v1/trng")
        if result.get("source") != "ankhor-usb-cdc-trng" or len(result.get("token", "")) != 43:
            raise ValueError("Invalid hardware token response")
        return result["token"]
    def revoke(self): self.call("/v1/revoke")
    def change_pin(self, ticket, old_pin, new_pin, confirm_pin): return self.call('/v1/change-pin', {'ticket':ticket,'old_pin':old_pin,'new_pin':new_pin,'confirm_pin':confirm_pin})
    def reset_byo(self, confirmation): return self.call('/v1/reset-byo', {'confirmation':confirmation})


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
            if operation=='change-pin': return controller.change_pin(body['ticket'],body['old_pin'],body['new_pin'],body['confirm_pin'])
            if operation=='reset-byo': return controller.reset_byo(body.get('confirmation'))
            if operation=="password": return controller.authenticate(body["pin"])
            if operation=="confirm": controller.confirm(body["ticket"]); return {"ok":True}
            if operation=="presence": return controller.presence(body["ticket"])
            if operation=='recovery-code': return controller.recovery_code()
            if operation=="trng": return {"token":controller.trng_token(),"source":"ankhor-usb-cdc-trng"}
            if operation=="revoke": controller.revoke(); return {"ok":True}
            if operation=="payload": return Response(controller.unlock(body["ticket"]),media_type="application/octet-stream")
            raise ValueError("Unknown operation")
        except HardwareError as exc:
            raise HTTPException(409, {'code':exc.code,'message':str(exc)}) from None
        except DeviceRejected as exc:
            code = 'pin_change_unconfirmed' if operation == 'change-pin' else 'pin_rejected' if '0x14' in str(exc) else 'device_rejected'
            raise HTTPException(409, {'code':code,'message':MESSAGES[code]}) from None
        except (TimeoutError, OSError):
            with controller.lock: controller._disconnect()
            code = 'pin_change_unconfirmed' if operation == 'change-pin' else 'reconnect_required'
            raise HTTPException(409, {'code':code,'message':MESSAGES[code]}) from None
        except Exception as exc:
            logging.getLogger(__name__).warning('Hardware operation %s failed (%s)', operation, type(exc).__name__)
            raise HTTPException(503, {'code':'setup_failed','message':MESSAGES['setup_failed']}) from None
    return app
