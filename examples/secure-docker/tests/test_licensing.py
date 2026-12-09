"""License proof and manufacturer isolation tests using software device doubles."""
import json
import time
import pytest
from cryptography.exceptions import InvalidSignature
from fastapi.testclient import TestClient
from ankhor_secure.crypto import digest
from ankhor_secure.device import SimulatedDevice
from ankhor_secure.errors import HardwareError
from ankhor_secure.gateway import create_app
from ankhor_secure.hardware import LicensedHardwareController
from ankhor_secure.manufacturer import customer_release, demo_issuer
from test_delivery import setup
from test_hardware_flow import flow, enroll


def test_presence_never_decrypts_and_rejects_replay(setup, monkeypatch):
    device, _, _, _, _, agent = setup
    def forbidden(*args): raise AssertionError('Presence must not unwrap the workload')
    monkeypatch.setattr(device, 'unwrap', forbidden)
    signatures = []
    sign = device.sign
    def replay(challenge):
        if not signatures: signatures.append(sign(challenge))
        return signatures[0]
    monkeypatch.setattr(device, 'sign', replay)
    result = agent.check_presence(session='first session')
    assert result['verified'] and result['device_fingerprint'] == digest(device.public_key()).hex()
    with pytest.raises(InvalidSignature): agent.check_presence(session='second session')


@pytest.mark.parametrize('problem', ['removed', 'expired', 'wrong-key', 'tampered'])
def test_presence_rejects_invalid_license_or_device(setup, tmp_path, problem):
    device, _, _, _, _, agent = setup
    if problem == 'removed': device.present = False
    if problem == 'expired': agent.clock = lambda: 200
    if problem == 'wrong-key': agent.device = SimulatedDevice.create(tmp_path / 'other.json')
    if problem == 'tampered': agent.license['body']['features'].append('extra')
    with pytest.raises((PermissionError, ConnectionError, InvalidSignature)):
        agent.check_presence(session='session')


def test_manufacturer_output_needs_no_private_key_on_customer(tmp_path, monkeypatch):
    issuer_dir = tmp_path / 'manufacturer'
    issuer = demo_issuer(issuer_dir)
    assert demo_issuer(issuer_dir).public_key().public_bytes_raw() == issuer.public_key().public_bytes_raw()
    assert 'DO NOT USE IN PRODUCTION' in (issuer_dir / 'WARNING.txt').read_text()
    device = SimulatedDevice.create(tmp_path / 'device.json')
    output = tmp_path / 'customer'
    with pytest.raises(ValueError, match='physical'):
        customer_release(b'private algorithm', device, issuer, output, release='1', deployment='customer')
    # This double exercises real cryptography, but does not validate USB hardware.
    device.simulated = False
    report = customer_release(b'private algorithm', device, issuer, output, release='1', deployment='customer')
    assert report['verified'] and not (output / 'vendor.key').exists()
    assert b'private algorithm' not in (output / 'release.ankhor').read_bytes()
    assert 'license.json' in (output / 'Dockerfile').read_text()
    with pytest.raises(FileExistsError):
        customer_release(b'other', device, issuer, output, release='2', deployment='customer')
    controller = LicensedHardwareController('never-open', tmp_path / 'state', output)
    assert controller._agent(device).unlock() == b'private algorithm'
    with pytest.raises(HardwareError): controller.prepare('known PIN', 'known PIN', True)
    other = SimulatedDevice.create(tmp_path / 'other.json')
    other.simulated = False
    with pytest.raises(PermissionError, match='Wrong device'):
        controller._agent(other).unlock()
    controller.local_state.clear()
    assert controller._agent(device).unlock() == b'private algorithm'
    assert (output / 'license.json').exists() and controller.transport is None


def test_presence_failure_revokes_gateway_session(flow, monkeypatch):
    gateway, hardware, auth = flow
    enroll(gateway, auth)
    begin, binding = gateway.begin('authenticate', password_binding=gateway.password('chosen password'))
    session = gateway.complete('authenticate', begin['transaction'], binding, auth.response(begin))
    client = TestClient(create_app(gateway), base_url=gateway.origin)
    client.cookies.set('ankhor_session', session)
    calls = []
    def presence(ticket):
        calls.append(ticket)
        if len(calls) > 1: raise ConnectionError('Key removed')
        return {'verified': True, 'simulated': False}
    monkeypatch.setattr(hardware, 'presence', presence, raising=False)
    assert client.post('/demo/license', json={}).status_code == 403
    assert not calls
    headers = {'Origin': gateway.origin}
    assert client.post('/demo/license', json={}, headers=headers).json()['verified']
    assert client.post('/demo/license', json={}, headers=headers).status_code == 403
    assert not gateway.authenticated(session)
    assert client.post('/api/compute', json={'value': 3}, headers=headers).status_code == 401
