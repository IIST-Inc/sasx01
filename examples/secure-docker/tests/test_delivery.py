import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient
from ankhor_secure.agent import Agent, create_app
from ankhor_secure.builder import build, issue_license
from ankhor_secure.crypto import canonical, unb64, b64, sign_record
from ankhor_secure.device import SimulatedDevice

@pytest.fixture
def setup(tmp_path):
    d = SimulatedDevice.create(tmp_path / "device.json")
    v = ed25519.Ed25519PrivateKey.generate()
    p = b"sample private workload" * 20
    b = build(p, d, v, release="1.0", deployment="customer-a")
    l = issue_license(b, v, not_before=100, expires_at=200)
    a = Agent(d, v.public_key().public_bytes_raw(), b, l, allow_simulator=True, clock=lambda: 150)
    return d, v, p, b, l, a

def test_roundtrip_no_plaintext_in_delivery(setup):
    d, v, p, b, l, a = setup
    assert p not in canonical(b)
    assert a.unlock() == p
    assert a.unlock() == p

def test_simulator_requires_explicit_opt_in(setup):
    d, v, p, b, l, a = setup
    with pytest.raises(ValueError, match="opt-in"):
        Agent(d, v.public_key().public_bytes_raw(), b, l)

@pytest.mark.parametrize("field", ["release", "deployment", "wrapped_key", "wrap_iv", "device_public_key", "simulated"])
def test_manifest_tampering(setup, field):
    *_, a = setup
    a.bundle["manifest"]["body"]["metadata"][field] = "tampered"
    with pytest.raises(InvalidSignature): a.unlock()

def test_ciphertext_tampering(setup):
    *_, a = setup
    data = bytearray(unb64(a.bundle["ciphertext"])); data[-1] ^= 1
    a.bundle["ciphertext"] = b64(data)
    with pytest.raises(ValueError, match="hash"): a.unlock()

def test_wrong_device(setup, tmp_path):
    *_, a = setup
    a.device = SimulatedDevice.create(tmp_path / "other.json")
    with pytest.raises(PermissionError, match="Wrong device"): a.unlock()

def test_wrong_vendor(setup):
    *_, a = setup
    a.vendor_key = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(InvalidSignature): a.unlock()

def test_replayed_presence_signature_rejected(setup):
    d, *_, a = setup
    original_sign, saved = d.sign, []
    def replay(message):
        if not saved: saved.append(original_sign(message))
        return saved[0]
    d.sign = replay
    a.unlock()
    with pytest.raises(InvalidSignature): a.unlock()

def test_removal_blocks_fresh_unlock_but_captured_plaintext_survives(setup):
    d, v, p, b, l, a = setup
    captured = a.unlock(); d.present = False
    with pytest.raises(ConnectionError): a.unlock()
    assert captured == p  # Expected hostile-root limitation.

@pytest.mark.parametrize("now", [99, 200, 201])
def test_license_window(setup, now):
    *_, a = setup
    a.clock = lambda: now
    with pytest.raises(PermissionError): a.unlock()

def test_clock_rollback_is_known_limitation(setup):
    *_, a = setup
    a.clock = lambda: 201
    with pytest.raises(PermissionError): a.unlock()
    a.clock = lambda: 150
    assert a.unlock()  # Root controls this clock. No offline expiry guarantee.

def test_license_cannot_be_transplanted(setup):
    d, v, p, b, l, a = setup
    a.bundle = build(p, d, v, release="2.0", deployment="customer-b")
    with pytest.raises(ValueError, match="binding"): a.unlock()

def test_license_tampering(setup):
    *_, a = setup
    a.license["body"]["expires_at"] = 99999
    with pytest.raises(InvalidSignature): a.unlock()

def test_missing_feature(setup):
    d, v, p, b, l, a = setup
    a.license = issue_license(b, v, not_before=100, expires_at=200, features=())
    with pytest.raises(PermissionError): a.unlock()

def test_signed_but_incorrect_wrapping_fails_aead(setup):
    d, v, p, b, l, a = setup
    b["manifest"]["body"]["metadata"]["wrapped_key"] = b64(b"X" * 32)
    b["manifest"] = sign_record(b["manifest"]["body"], v)
    a.license = issue_license(b, v, not_before=100, expires_at=200)
    with pytest.raises(InvalidTag): a.unlock()

def test_agent_http_auth_and_no_cache(setup):
    d, v, p, b, l, a = setup
    client = TestClient(create_app(a, "a" * 32))
    assert client.post("/v1/payload").status_code == 401
    response = client.post("/v1/payload", headers={"Authorization": "Bearer " + "a" * 32})
    assert response.content == p and response.headers["cache-control"] == "no-store"
    d.present = False
    assert client.post("/v1/payload", headers={"Authorization": "Bearer " + "a" * 32}).status_code == 403
