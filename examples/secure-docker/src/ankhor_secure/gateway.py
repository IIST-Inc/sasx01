"""Single-admin WebAuthn POC, compatible with standard UV-capable authenticators.

Server-side single-use challenges, explicit enrollment, persistent credential/counter,
opaque short-lived sessions. This host-side gateway can be bypassed by host root.
"""
import hmac
import hashlib
import json
import secrets
import sqlite3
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


class Gateway:
    def __init__(self, database, *, rp_id, origin, enrollment_token, upstream, clock=time.monotonic, hardware=None, enable_demo_reset=False):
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
        self.server = Fido2Server({"id": rp_id, "name": "Ankhor Secure Docker"}, verify_origin=lambda value: value == origin)
        self.db = sqlite3.connect(database, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS credential (singleton INTEGER PRIMARY KEY CHECK(singleton=1), data BLOB NOT NULL, counter INTEGER NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.execute("INSERT OR IGNORE INTO settings VALUES ('enrollment_hash', ?)", (self.token_hash(enrollment_token),))
        self.db.commit()
        self.lock = threading.RLock()
        self.pending, self.sessions = {}, {}
        self.passwords, self.session_hardware = {}, {}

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
        if not self.enable_demo_reset or not self.hardware: raise ValueError("Hardware-backed demo reset is unavailable")
        with self.lock:
            if confirmation != "RESET DEMO" or not self.valid_token(token): raise ValueError("Reset authorization rejected")
            new_token = self.hardware.trng_token()
            if len(new_token) != 43 or self.valid_token(new_token): raise ValueError("Invalid fresh hardware token")
            self.hardware.revoke()
            with self.db:
                self.db.execute("DELETE FROM credential")
                self.db.execute("UPDATE settings SET value=? WHERE name='enrollment_hash'", (self.token_hash(new_token),))
            self.pending.clear(); self.sessions.clear(); self.passwords.clear(); self.session_hardware.clear()
            return new_token

    def credential(self):
        row = self.db.execute("SELECT data, counter FROM credential WHERE singleton=1").fetchone()
        return (AttestedCredentialData(row[0]), row[1]) if row else None

    def prune(self):
        now = self.clock()
        self.pending = {k: v for k, v in self.pending.items() if v["expires"] > now}
        self.sessions = {k: v for k, v in self.sessions.items() if v > now}
        self.passwords = {k:v for k,v in self.passwords.items() if v["expires"] > now}
        self.session_hardware = {k:v for k,v in self.session_hardware.items() if k in self.sessions}

    def begin(self, kind, token="", password_binding=""):
        with self.lock:
            self.prune()
            if len(self.pending) >= 128:
                raise ValueError("Too many pending requests")
            credential = self.credential()
            authorization = self.passwords.pop(password_binding, None) if self.hardware else None
            if self.hardware and not authorization: raise ValueError("Enter your BYO password first")
            if kind == "register":
                if credential or not self.valid_token(token):
                    raise ValueError("Enrollment unavailable")
                options, state = self.server.register_begin({"id": b"ankhor-admin-v1", "name": "admin", "displayName": "Administrator"}, user_verification="required")
            elif kind == "authenticate" and credential:
                options, state = self.server.authenticate_begin([credential[0]], user_verification="required")
            else:
                raise ValueError("Authentication unavailable")
            transaction = secrets.token_urlsafe(32)
            binding = secrets.token_urlsafe(32)
            self.pending[transaction] = {"kind": kind, "state": state, "binding": binding, "expires": self.clock() + 120}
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
                self.db.execute("INSERT INTO credential VALUES (1, ?, ?)", (bytes(auth.credential_data), auth.counter))
                self.db.commit()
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
    def demo_status(request: Request):
        result={"mode":"hardware" if gateway.hardware else "simulation", "reset_available": bool(gateway.enable_demo_reset and gateway.hardware)}
        with gateway.lock: result["enrolled"]=bool(gateway.credential())
        result["authenticated"] = gateway.authenticated(request.cookies.get("ankhor_session", ""))
        if gateway.hardware:
            try: result["hardware"]=gateway.hardware.status()
            except Exception: result["hardware"]={"connected":False,"state":"unavailable"}
        return result

    @app.post("/auth/password")
    def password(body: dict, response: Response):
        try: binding=gateway.password(body.get("pin"))
        except Exception: raise HTTPException(403,"Your password or key could not be verified. Check that this key is set up. No automatic retry was made.") from None
        response.set_cookie("ankhor_password",binding,max_age=120,httponly=True,secure=gateway.secure,samesite="strict",path="/auth")
        return {"ok":True}

    @app.post("/demo/setup")
    def setup(body: dict):
        try:
            with gateway.lock:
                if not gateway.hardware or not gateway.valid_token(body.get("enrollment_token","")): raise ValueError()
                if body.get("initialize") is not True: raise ValueError()
                return gateway.hardware.prepare(body.get("pin"),body.get("confirm_pin"),True)
        except Exception: raise HTTPException(503,"Setup did not complete. Check the password, touch the key when requested, and do not retry a guessed PIN.") from None

    @app.post("/demo/reset")
    def reset(body: dict, response: Response):
        try: token=gateway.reset_demo(body.get("enrollment_token",""),body.get("confirmation",""))
        except Exception: raise HTTPException(403,"Reset failed. Check the current setup code and connected Ankhor key. Enrollment was not cleared.") from None
        response.delete_cookie("ankhor_session",path="/")
        response.delete_cookie("ankhor_password",path="/auth")
        response.delete_cookie("ankhor_challenge",path="/auth")
        return {"token":token,"source":"ankhor-usb-cdc-trng","byo_pin_changed":False}

    @app.post("/auth/{kind}/begin")
    async def begin(kind: str, request: Request, response: Response):
        try:
            if kind not in ("register", "authenticate"):
                raise ValueError()
            body = await request.json()
            options, binding = gateway.begin(kind, body.get("enrollment_token", ""), request.cookies.get("ankhor_password", ""))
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
            if gateway.hardware: gateway.hardware.revoke()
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
            async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
                result = await client.post(gateway.upstream.rstrip("/") + "/compute", json=body.model_dump(),headers=headers)
                result.raise_for_status()
                return result.json()
        except Exception:
            raise HTTPException(503, "Protected operation unavailable") from None

    return app
