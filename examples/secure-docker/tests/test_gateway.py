import hashlib
import json
import os
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from fastapi.testclient import TestClient
from fido2 import cbor
from fido2.cose import ES256
from fido2.utils import websafe_encode
from fido2.webauthn import AttestedCredentialData, AuthenticatorData
from ankhor_secure.gateway import Gateway, create_app

class Authenticator:
    """Synthetic authenticator with real P-256 signatures, for tests only."""
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1()); self.id = os.urandom(32)
        self.data = AttestedCredentialData.create(b"\0" * 16, self.id, ES256.from_cryptography_key(self.key.public_key()))
    def response(self, begin, *, kind="authenticate", origin="https://example.test", rp="example.test", uv=True, up=True, counter=1, challenge=None, cross_origin=False):
        c = challenge or begin["options"]["publicKey"]["challenge"]
        client = json.dumps({"type": "webauthn.create" if kind == "register" else "webauthn.get", "challenge": c, "origin": origin, "crossOrigin": cross_origin}).encode()
        flags = (1 if up else 0) | (4 if uv else 0) | (64 if kind == "register" else 0)
        auth = AuthenticatorData.create(hashlib.sha256(rp.encode()).digest(), flags, counter, self.data if kind == "register" else b"")
        result = {"id": websafe_encode(self.id), "rawId": websafe_encode(self.id), "type": "public-key", "response": {"clientDataJSON": websafe_encode(client)}, "clientExtensionResults": {}}
        if kind == "register":
            result["response"]["attestationObject"] = websafe_encode(cbor.encode({"fmt": "none", "authData": bytes(auth), "attStmt": {}}))
        else:
            result["response"].update(authenticatorData=websafe_encode(auth), signature=websafe_encode(self.key.sign(bytes(auth) + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))), userHandle=websafe_encode(b"ankhor-admin-v1"))
        return result

@pytest.fixture
def setup(tmp_path):
    clock = [0]
    g = Gateway(tmp_path / "gateway.sqlite", rp_id="example.test", origin="https://example.test", enrollment_token="T" * 32, upstream="http://workload", clock=lambda: clock[0])
    auth = Authenticator()
    yield g, auth, clock
    g.db.close()

def enroll(g, auth):
    begin, binding = g.begin("register", "T" * 32, require_user_verification=True)
    assert g.complete("register", begin["transaction"], binding, auth.response(begin, kind="register", counter=0)) is None

def test_actual_webauthn_registration_login_and_replay(setup):
    g, auth, clock = setup; enroll(g, auth)
    begin, binding = g.begin("authenticate"); response = auth.response(begin)
    session = g.complete("authenticate", begin["transaction"], binding, response)
    assert g.authenticated(session)
    with pytest.raises(ValueError): g.complete("authenticate", begin["transaction"], binding, response)
    clock[0] = 901
    assert not g.authenticated(session)

@pytest.mark.parametrize("mutation", ["origin", "rp", "uv", "challenge", "signature", "user", "binding"])
def test_authentication_rejects_invalid_assertions(setup, mutation):
    g, auth, clock = setup; enroll(g, auth)
    begin, binding = g.begin("authenticate")
    kwargs = {"origin": "https://evil.test"} if mutation == "origin" else {"rp": "evil.test"} if mutation == "rp" else {"uv": False} if mutation == "uv" else {"challenge": websafe_encode(os.urandom(32))} if mutation == "challenge" else {}
    response = auth.response(begin, **kwargs)
    if mutation == "signature": response["response"]["signature"] = websafe_encode(b"invalid")
    if mutation == "user": response["response"]["userHandle"] = websafe_encode(b"wrong-user")
    if mutation == "binding": binding = "wrong-browser"
    with pytest.raises(Exception): g.complete("authenticate", begin["transaction"], binding, response)
    assert not g.sessions

def test_counter_reuse_and_expired_challenge(setup):
    g, auth, clock = setup; enroll(g, auth)
    begin, binding = g.begin("authenticate")
    g.complete("authenticate", begin["transaction"], binding, auth.response(begin, counter=1))
    begin, binding = g.begin("authenticate")
    with pytest.raises(ValueError, match="counter"):
        g.complete("authenticate", begin["transaction"], binding, auth.response(begin, counter=1))
    begin, binding = g.begin("authenticate"); clock[0] = 121
    with pytest.raises(ValueError, match="expired"):
        g.complete("authenticate", begin["transaction"], binding, auth.response(begin, counter=2))

def test_zero_counter_passkeys_supported(setup):
    g, auth, clock = setup; enroll(g, auth)
    for _ in range(2):
        begin, binding = g.begin("authenticate")
        assert g.complete("authenticate", begin["transaction"], binding, auth.response(begin, counter=0))

def test_enrollment_requires_token_and_cannot_replace_credential(setup):
    g, auth, clock = setup
    with pytest.raises(ValueError): g.begin("register", "wrong")
    enroll(g, auth)
    with pytest.raises(ValueError): g.begin("register", "T" * 32)

def test_http_origin_gate_cookie_flags_and_logout(setup):
    g, auth, clock = setup
    client = TestClient(create_app(g), base_url="https://example.test")
    assert client.post("/auth/register/begin", json={}).status_code == 403
    headers = {"Origin": "https://example.test"}
    assert client.post("/api/compute", json={"value": 3}, headers=headers).status_code == 401
    response = client.post("/auth/register/begin", json={"enrollment_token": "T" * 32}, headers=headers)
    assert response.status_code == 200
    cookie = response.headers["set-cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=strict" in cookie
    begin = response.json()
    response = client.post("/auth/register/complete", json={"transaction": begin["transaction"], "credential": auth.response(begin, kind="register", counter=0)}, headers=headers)
    assert response.status_code == 200
    begin = client.post("/auth/authenticate/begin", json={}, headers=headers).json()
    response = client.post("/auth/authenticate/complete", json={"transaction": begin["transaction"], "credential": auth.response(begin)}, headers=headers)
    assert response.status_code == 200 and "ankhor_session" in client.cookies
    token = client.cookies["ankhor_session"]; assert g.authenticated(token)
    assert client.post("/auth/logout", json={}, headers=headers).status_code == 200
    assert not g.authenticated(token)

def test_insecure_nonlocal_origin_rejected(tmp_path):
    with pytest.raises(ValueError, match="HTTPS"):
        Gateway(tmp_path / "g.sqlite", rp_id="example.test", origin="http://example.test", enrollment_token="T" * 32, upstream="http://workload")

def test_cross_origin_ceremony_rejected(setup):
    g, auth, clock = setup; enroll(g, auth)
    begin, binding = g.begin("authenticate")
    with pytest.raises(ValueError, match="Cross-origin"):
        g.complete("authenticate", begin["transaction"], binding, auth.response(begin, cross_origin=True))
