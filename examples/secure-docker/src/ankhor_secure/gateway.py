"""Single-admin WebAuthn POC, compatible with standard UV-capable authenticators.

Server-side single-use challenges, explicit enrollment, persistent credential/counter,
opaque short-lived sessions. This host-side gateway can be bypassed by host root.
"""
import hmac
import hashlib
import json
import secrets
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fido2.server import Fido2Server
from fido2.webauthn import AttestedCredentialData, AuthenticationResponse, RegistrationResponse
from .workload import Input
from .demo_state import DemoState
from .errors import HardwareError


class AuthenticationStartError(ValueError):
    """A known, safe explanation for a ceremony that cannot start."""


class Gateway:
    def __init__(self, database, *, rp_id, origin, enrollment_token, upstream, clock=time.monotonic, hardware=None, enable_demo_reset=False, hardware_directory=None):
        parsed = urlsplit(origin)
        if parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password:
            raise ValueError("Origin must be scheme://host[:port]")
        if parsed.hostname != rp_id:
            raise ValueError("POC requires RP ID to exactly match origin hostname")
        if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname == "localhost"):
            raise ValueError("HTTPS required except explicit http://localhost development")
        if len(enrollment_token) < 32:
            raise ValueError("Use a random enrollment token with at least 32 characters")
        self.origin, self.secure = origin, parsed.scheme == "https"
        self.enrollment_token, self.upstream, self.clock = enrollment_token, upstream, clock
        self.hardware, self.enable_demo_reset = hardware, enable_demo_reset
        self.hardware_state = DemoState(hardware_directory) if hardware_directory else None
        self.server = Fido2Server({"id": rp_id, "name": "Ankhor Secure Docker"}, verify_origin=lambda value: value == origin)
        self.database = ':memory:' if str(database) == ':memory:' else str(Path(database).resolve())
        self.db = self._open_database(self.database, enrollment_token)
        self.lock = threading.RLock()
        self.pending, self.sessions = {}, {}
        self.passwords, self.session_hardware = {}, {}

    @classmethod
    def _open_database(cls, database, enrollment_token):
        db = sqlite3.connect(database, check_same_thread=False)
        try:
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS credential (singleton INTEGER PRIMARY KEY CHECK(singleton=1), data BLOB NOT NULL, counter INTEGER NOT NULL)")
                db.execute("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
                db.execute("INSERT OR IGNORE INTO settings VALUES ('enrollment_hash', ?)", (cls.token_hash(enrollment_token),))
                if db.execute('SELECT 1 FROM credential LIMIT 1').fetchone() is None:
                    # A recovered folder can reuse the image UID's empty Docker volume
                    # with a new bootstrap file. There is no enrollment to preserve yet.
                    db.execute("UPDATE settings SET value=? WHERE name='enrollment_hash'", (cls.token_hash(enrollment_token),))
        except Exception:
            db.close()
            raise
        return db

    def _replace_database(self, enrollment_token):
        if self.database == ':memory:':
            fresh = self._open_database(':memory:', enrollment_token)
            self.db.close()
            self.db = fresh
            return
        # Prepare the fresh database before replacing the saved file. All callers
        # hold the gateway lock so requests cannot use the closed connection.
        with tempfile.TemporaryDirectory(prefix='.gateway-reset-', dir=Path(self.database).parent) as directory:
            fresh_path = Path(directory) / 'gateway.sqlite'
            self._open_database(fresh_path, enrollment_token).close()
            self.db.close()
            try:
                for attempt in range(5):
                    try:
                        fresh_path.replace(self.database)
                        break
                    except PermissionError:
                        if attempt == 4: raise
                        time.sleep(0.05)  # Brief Windows file scanner lock, never a USB retry.
            finally:
                # If replacement failed, reopen the original database unchanged.
                self.db = sqlite3.connect(self.database, check_same_thread=False)

    @staticmethod
    def token_hash(token):
        if not isinstance(token, str): raise ValueError("Invalid enrollment token")
        return hashlib.sha256(token.encode()).hexdigest()

    def valid_token(self, token):
        stored = self.db.execute("SELECT value FROM settings WHERE name='enrollment_hash'").fetchone()[0]
        return hmac.compare_digest(stored, self.token_hash(token))

    def password(self, pin):
        if not self.hardware: raise ValueError("Real hardware mode required")
        with self.lock:
            self.prune()
            if len(self.passwords) >= 128: raise ValueError("Too many pending logins")
            ticket = self.hardware.authenticate(pin)
            binding = secrets.token_urlsafe(32)
            self.passwords[binding] = {"ticket":ticket,"expires":self.clock()+120}
            return binding

    def reset_demo(self, token, confirmation):
        if not self.enable_demo_reset: raise ValueError("Demo reset is unavailable")
        with self.lock:
            if confirmation != "RESET DEMO" or not self.operator_token(token): raise ValueError("Reset authorization rejected")
            self._replace_database(self.enrollment_token)
            self.clear_sessions()
            if self.hardware_state: self.hardware_state.clear()

    def operator_token(self, token):
        # The original file also authorizes recovery from older rotated codes.
        return isinstance(token, str) and (self.valid_token(token) or hmac.compare_digest(self.token_hash(token), self.token_hash(self.enrollment_token)))

    def clear_sessions(self):
        self.pending.clear(); self.sessions.clear(); self.passwords.clear(); self.session_hardware.clear()

    def credential(self):
        row = self.db.execute("SELECT data, counter FROM credential WHERE singleton=1").fetchone()
        return (AttestedCredentialData(row[0]), row[1]) if row else None

    def user_verification(self):
        row = self.db.execute("SELECT value FROM settings WHERE name='fido_user_verification'").fetchone()
        # Existing enrollments required verification before this setting existed.
        return 'discouraged' if row and row[0] == 'discouraged' else 'required'

    def prune(self):
        now = self.clock()
        self.pending = {k: v for k, v in self.pending.items() if v["expires"] > now}
        self.sessions = {k: v for k, v in self.sessions.items() if v > now}
        self.passwords = {k:v for k,v in self.passwords.items() if v["expires"] > now}
        self.session_hardware = {k:v for k,v in self.session_hardware.items() if k in self.sessions}

    def begin(self, kind, token="", password_binding="", *, require_user_verification=False):
        with self.lock:
            self.prune()
            if kind == 'register' and type(require_user_verification) is not bool:
                raise AuthenticationStartError('The FIDO2 verification option must be checked or unchecked.')
            if len(self.pending) >= 128:
                raise AuthenticationStartError('Too many pending requests. Wait two minutes, refresh, and try again.')
            credential = self.credential()
            authorization = self.passwords.pop(password_binding, None) if self.hardware else None
            if self.hardware and not authorization:
                raise AuthenticationStartError('BYO authorization is missing or expired. Open http://localhost:8080, allow its cookies, and enter your known BYO PIN again. No PIN retry was made by this request.')
            if kind == "register":
                if credential:
                    raise AuthenticationStartError('A security key is already enrolled. Refresh and sign in, or use Reset demo with the current folder setup code to register again. Do not reset BYO.')
                if not isinstance(token, str) or not self.valid_token(token):
                    raise AuthenticationStartError('Setup code rejected. Use .demo/runtime/enrollment-token.txt from the customer folder you started. If this is a recovered folder, use Reset demo with that code, then register again. Do not reset BYO.')
                verification = 'required' if require_user_verification else 'discouraged'
                options, state = self.server.register_begin({"id": b"ankhor-admin-v1", "name": "admin", "displayName": "Administrator"},
                                                            user_verification=verification, resident_key_requirement='discouraged')
            elif kind == "authenticate" and credential:
                verification = self.user_verification()
                options, state = self.server.authenticate_begin([credential[0]], user_verification=verification)
            else:
                raise AuthenticationStartError('No security key is enrolled yet. Refresh, enter the current folder setup code, and register your security key first.')
            transaction = secrets.token_urlsafe(32)
            binding = secrets.token_urlsafe(32)
            self.pending[transaction] = {"kind": kind, "state": state, "binding": binding, "expires": self.clock() + 120,
                                         "user_verification": verification}
            if authorization:
                self.pending[transaction]["hardware_ticket"] = authorization["ticket"]
                self.pending[transaction]["expires"] = min(self.pending[transaction]["expires"], authorization["expires"])
            return {"transaction": transaction, "options": dict(options)}, binding

    def complete(self, kind, transaction, binding, response):
        with self.lock:
            self.prune()
            pending = self.pending.pop(transaction, None)  # Consume even on failed verification.
            if not pending or pending["kind"] != kind or not hmac.compare_digest(pending["binding"], binding):
                raise ValueError("Invalid, expired or reused challenge")
            parsed_response = (RegistrationResponse if kind == "register" else AuthenticationResponse).from_dict(response)
            if parsed_response.response.client_data.cross_origin:
                raise ValueError("Cross-origin ceremonies are not supported")
            if kind == "register":
                if self.credential():
                    raise ValueError("Already enrolled")
                auth = self.server.register_complete(pending["state"], response)
                with self.db:
                    self.db.execute("INSERT INTO credential VALUES (1, ?, ?)", (bytes(auth.credential_data), auth.counter))
                    self.db.execute("INSERT OR REPLACE INTO settings VALUES ('fido_user_verification', ?)", (pending['user_verification'],))
                return None  # Registration is not a login.
            credential, old_counter = self.credential()
            parsed = AuthenticationResponse.from_dict(response)
            if parsed.response.user_handle not in (None, b"ankhor-admin-v1"):
                raise ValueError("Wrong user handle")
            self.server.authenticate_complete(pending["state"], [credential], parsed)
            counter = parsed.response.authenticator_data.counter
            if (old_counter or counter) and counter <= old_counter:
                raise ValueError("Authenticator counter did not advance")
            if self.hardware:
                self.hardware.confirm(pending["hardware_ticket"])
            self.db.execute("UPDATE credential SET counter=? WHERE singleton=1", (counter,))
            self.db.commit()
            if len(self.sessions) >= 128:
                raise ValueError("Too many sessions")
            session = secrets.token_urlsafe(32)
            self.sessions[session] = self.clock() + 900
            if self.hardware: self.session_hardware[session] = pending["hardware_ticket"]
            return session

    def authenticated(self, token):
        with self.lock:
            self.prune()
            return token in self.sessions


def create_app(gateway):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=Path(__file__).with_name("static")), name="static")

    @app.middleware("http")
    async def limits(request, call_next):
        # All mutations require same-origin browser requests; do not trust forwarded headers.
        if request.method == "POST" and request.headers.get("origin") != gateway.origin:
            return Response(status_code=403)
        if request.method == "POST":
            length = request.headers.get("content-length", "")
            if not length.isdigit() or int(length) > 16384:
                return Response(status_code=413)
        result = await call_next(request)
        result.headers["Cache-Control"] = "no-store"
        result.headers["X-Content-Type-Options"] = "nosniff"
        result.headers["Referrer-Policy"] = "no-referrer"
        result.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return result

    @app.get("/", response_class=HTMLResponse)
    def index():
        return Path(__file__).with_name("static").joinpath("index.html").read_text(encoding="utf-8")

    @app.get("/demo/status")
    def demo_status(request: Request, check_hardware: bool = True):
        result={"mode":"hardware" if gateway.hardware else "simulation", "reset_available": gateway.enable_demo_reset}
        with gateway.lock:
            result["enrolled"]=bool(gateway.credential())
            result['fido_user_verification'] = gateway.user_verification() if result['enrolled'] else 'discouraged'
        result["authenticated"] = gateway.authenticated(request.cookies.get("ankhor_session", ""))
        if gateway.hardware and check_hardware:
            try: result["hardware"]=gateway.hardware.status()
            except HardwareError as exc: result["hardware"]={"connected":False,"state":exc.code,"message":str(exc)}
            except Exception: result["hardware"]={"connected":False,"state":"service_unavailable","message":str(HardwareError('service_unavailable'))}
            if result['hardware'].get('pin_configured') is False:
                with gateway.lock: gateway.clear_sessions()
                result['authenticated'] = False
        return result

    @app.post("/auth/password")
    def password(body: dict, response: Response):
        try: binding=gateway.password(body.get("pin"))
        except HardwareError as exc: raise HTTPException(409, str(exc)) from None
        except Exception: raise HTTPException(403,"Your password or key could not be verified. Check that this key is set up. No automatic retry was made.") from None
        response.set_cookie("ankhor_password",binding,max_age=120,httponly=True,secure=gateway.secure,samesite="strict",path="/auth")
        return {"ok":True}

    @app.post("/demo/license")
    def license_presence(request: Request):
        with gateway.lock:
            session = request.cookies.get('ankhor_session', '')
            if not gateway.authenticated(session):
                raise HTTPException(401, 'Sign in to verify the licensed key.')
            if not gateway.hardware:
                return {'verified': False, 'simulated': True, 'demo_only': True}
            ticket = gateway.session_hardware.get(session)
            try:
                if not ticket: raise ValueError('Missing hardware authorization')
                report = gateway.hardware.presence(ticket)
                if report.get('verified') is not True or report.get('simulated') is not False:
                    raise ValueError('A real licensed key proof is required')
                return {**report, 'demo_only': True, 'check_interval_seconds': 10}
            except Exception:
                gateway.sessions.pop(session, None)
                gateway.session_hardware.pop(session, None)
                # The failed session stays invalid even if the browser retains its cookie.
                raise HTTPException(403, str(HardwareError('license_unavailable'))) from None

    @app.post("/demo/setup")
    def setup(body: dict):
        with gateway.lock:
            token = body.get("enrollment_token", "")
            if not isinstance(token, str) or not gateway.valid_token(token):
                raise HTTPException(403, "Setup code rejected. Use the code in .demo/runtime/enrollment-token.txt. If this is an older demo, use Reset demo with that original code first. Your password was not checked.")
            if not gateway.hardware:
                raise HTTPException(409, "Key setup requires hardware mode. Your password was not checked.")
            if body.get("initialize") is not True:
                raise HTTPException(400, "Confirm key setup before continuing. Your password was not checked.")
            try:
                return gateway.hardware.prepare(body.get("pin"),body.get("confirm_pin"),True)
            except HardwareError as exc: raise HTTPException(409, str(exc)) from None
            except Exception: raise HTTPException(503,"Setup did not complete. Check the password, touch the key when requested, and do not retry a guessed PIN.") from None

    @app.post("/demo/reset")
    def reset(body: dict, response: Response):
        try: gateway.reset_demo(body.get("enrollment_token",""),body.get("confirmation",""))
        except ValueError: raise HTTPException(403,"Enter the original setup code and type RESET DEMO. The key does not need to be connected.") from None
        except Exception: raise HTTPException(503,"The local demo reset could not finish. Check that its database and release directory are writable. No USB key operation was requested.") from None
        clear_cookies(response)
        return {"ok":True,"setup_code_unchanged":True,"byo_pin_changed":False}

    def clear_cookies(response):
        response.delete_cookie("ankhor_session",path="/")
        response.delete_cookie("ankhor_password",path="/auth")
        response.delete_cookie("ankhor_challenge",path="/auth")

    @app.post("/demo/change-pin")
    def change_pin(body: dict, request: Request, response: Response):
        with gateway.lock:
            session = request.cookies.get('ankhor_session', '')
            if not gateway.hardware or not gateway.authenticated(session):
                raise HTTPException(401, 'Sign in with your BYO PIN and security key before changing the PIN.')
            ticket = gateway.session_hardware.get(session)
            if not ticket: raise HTTPException(403, 'Sign in again before changing the BYO PIN.')
            try:
                result = gateway.hardware.change_pin(ticket, body.get('old_pin'), body.get('new_pin'), body.get('confirm_pin'))
            except HardwareError as exc: raise HTTPException(409, str(exc)) from None
            except Exception: raise HTTPException(503, 'The PIN change did not complete. Reconnect the key and check its status before continuing. No automatic retry was made.') from None
            gateway.clear_sessions()
        clear_cookies(response)
        return result

    @app.post("/demo/reset-byo")
    def reset_byo(body: dict, response: Response):
        with gateway.lock:
            if not gateway.enable_demo_reset or not gateway.hardware or not gateway.operator_token(body.get('enrollment_token')) or body.get('confirmation') != 'ERASE BYO':
                raise HTTPException(403, 'Enter the original setup code and type ERASE BYO to confirm erasing the BYO PIN, keys and secrets.')
            try:
                result = gateway.hardware.reset_byo('ERASE BYO')
            except HardwareError as exc: raise HTTPException(409, str(exc)) from None
            except Exception: raise HTTPException(503, 'The BYO reset could not be confirmed. Reconnect the key and click Refresh before continuing. No automatic retry was made.') from None
            gateway.clear_sessions()
            try: gateway._replace_database(gateway.enrollment_token)
            except Exception: raise HTTPException(503, 'BYO was erased, but the local database could not be cleared. Run Reset demo before setting up the key again.') from None
        clear_cookies(response)
        return result

    @app.post('/demo/recovery-code')
    def recovery_code(body: dict):
        with gateway.lock:
            if not gateway.hardware or not gateway.operator_token(body.get('enrollment_token')):
                raise HTTPException(403, 'Enter the original setup code to request manufacturer recovery.')
            try:
                return gateway.hardware.recovery_code()
            except Exception:
                raise HTTPException(409, 'Recovery code unavailable. Connect the original key with its manufacturer OTP configuration. Reconnect before retrying. No FIDO2 setting was changed.') from None
            finally: gateway.clear_sessions()

    @app.post("/auth/{kind}/begin")
    async def begin(kind: str, request: Request, response: Response):
        try:
            if kind not in ("register", "authenticate"):
                raise ValueError()
            body = await request.json()
            options, binding = gateway.begin(kind, body.get("enrollment_token", ""), request.cookies.get("ankhor_password", ""),
                                             require_user_verification=body.get('require_user_verification', False))
        except AuthenticationStartError as error:
            raise HTTPException(403, str(error)) from None
        except Exception:
            raise HTTPException(403, "Authentication request rejected") from None
        response.set_cookie("ankhor_challenge", binding, max_age=120, httponly=True, secure=gateway.secure, samesite="strict", path="/auth")
        return options

    @app.post("/auth/{kind}/complete")
    async def complete(kind: str, request: Request, response: Response):
        try:
            body = await request.json()
            session = gateway.complete(kind, body["transaction"], request.cookies.get("ankhor_challenge", ""), body["credential"])
        except Exception:
            raise HTTPException(403, "Authentication rejected") from None
        response.delete_cookie("ankhor_challenge", path="/auth")
        response.delete_cookie("ankhor_password", path="/auth")
        if session:
            response.set_cookie("ankhor_session", session, max_age=900, httponly=True, secure=gateway.secure, samesite="strict", path="/")
        return {"ok": True}

    @app.post("/auth/logout")
    def logout(request: Request, response: Response):
        with gateway.lock:
            session=request.cookies.get("ankhor_session", "")
            gateway.sessions.pop(session, None)
            gateway.session_hardware.pop(session,None)
            if gateway.hardware:
                try: gateway.hardware.revoke()
                except Exception: pass  # Local logout still succeeds with USB absent.
            gateway.sessions.clear()
            gateway.passwords.clear()
            gateway.pending.clear()
            gateway.session_hardware.clear()
        response.delete_cookie("ankhor_session", path="/")
        return {"ok": True}

    @app.post("/api/compute")
    async def compute(body: Input, request: Request):
        if not gateway.authenticated(request.cookies.get("ankhor_session", "")):
            raise HTTPException(401, "Sign in with your security key")
        try:
            headers={}
            if gateway.hardware:
                ticket=gateway.session_hardware.get(request.cookies.get("ankhor_session",""))
                if not ticket: raise ValueError("Missing hardware authorization")
                headers["X-Ankhor-Ticket"]=ticket
            async with httpx.AsyncClient(timeout=150, trust_env=False) as client:
                result = await client.post(gateway.upstream.rstrip("/") + "/compute", json=body.model_dump(),headers=headers)
                result.raise_for_status()
                return result.json()
        except Exception:
            raise HTTPException(503, "Protected operation unavailable") from None

    return app
