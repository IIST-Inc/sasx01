"""Mocked-device policy tests; these do not claim physical hardware validation."""
import base64
import time
from types import SimpleNamespace
import pytest
from fastapi.testclient import TestClient
from ankhor_secure.gateway import Gateway, create_app
from ankhor_secure.hardware import HardwareController, RemoteHardware, create_hardware_app
from ankhor_secure.serial_device import DeviceRejected
from ankhor_secure.errors import HardwareError
from ankhor_secure.demo_state import DemoState
from test_gateway import Authenticator


class Hardware:
    def __init__(self):
        self.confirmed = []; self.revoked = False; self.password_attempts = 0
        self.new_code = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b'=').decode()
    def authenticate(self, password):
        self.password_attempts += 1
        if password != 'chosen password': raise PermissionError('Incorrect password')
        return 'internal-hardware-ticket'
    def confirm(self, ticket): self.confirmed.append(ticket)
    def trng_token(self): return self.new_code
    def revoke(self): self.revoked = True
    def status(self): return {'connected': True, 'bundle_ready': True, 'pin_configured': True, 'state': 'ready'}
    def prepare(self, *args): raise AssertionError('No automatic provisioning')


@pytest.fixture
def flow(tmp_path):
    hardware = Hardware()
    g = Gateway(tmp_path/'g.sqlite', rp_id='example.test', origin='https://example.test', enrollment_token='T'*32,
                upstream='http://workload', hardware=hardware, enable_demo_reset=True)
    yield g, hardware, Authenticator()
    g.db.close()


def enroll(g, auth):
    password = g.password('chosen password')
    begin, binding = g.begin('register', 'T'*32, password, require_user_verification=True)
    g.complete('register', begin['transaction'], binding, auth.response(begin, kind='register', counter=0))


def test_password_then_fido_required_and_no_password_persisted(flow):
    g, hardware, auth = flow
    with pytest.raises(ValueError): g.begin('register', 'T'*32)
    with pytest.raises(PermissionError): g.password('wrong')
    assert hardware.password_attempts == 1 and not g.passwords and not g.sessions
    enroll(g, auth)
    assert not hardware.confirmed and not g.sessions  # Enrollment is not login.
    with pytest.raises(ValueError): g.begin('authenticate')
    password = g.password('chosen password')
    begin, binding = g.begin('authenticate', password_binding=password)
    with pytest.raises(ValueError): g.begin('authenticate', password_binding=password)
    session = g.complete('authenticate', begin['transaction'], binding, auth.response(begin))
    assert g.authenticated(session)
    assert hardware.confirmed == ['internal-hardware-ticket']
    assert g.session_hardware[session] == 'internal-hardware-ticket'
    assert 'chosen password' not in '\n'.join(g.db.iterdump())


def test_invalid_fido_never_confirms_hardware(flow):
    g, hardware, auth = flow; enroll(g, auth)
    begin, binding = g.begin('authenticate', password_binding=g.password('chosen password'))
    with pytest.raises(Exception):
        g.complete('authenticate', begin['transaction'], binding, auth.response(begin, uv=False))
    assert not g.sessions and not hardware.confirmed


def test_reset_preserves_original_code_and_survives_restart(flow, tmp_path):
    g, hardware, auth = flow; enroll(g, auth)
    old_connection = g.db
    with g.db:
        g.db.execute("CREATE TABLE stale_demo_data (value TEXT)")
        g.db.execute("INSERT INTO stale_demo_data VALUES ('old demo')")
        g.db.execute("INSERT INTO settings VALUES ('obsolete_setting', 'old value')")
    g.sessions['existing'] = time.monotonic()+900
    g.session_hardware['existing'] = 'internal-hardware-ticket'
    g.reset_demo('T'*32, 'RESET DEMO')
    assert not hardware.revoked and g.credential() is None
    assert not (g.sessions or g.pending or g.passwords or g.session_hardware)
    assert g.valid_token('T'*32) and not g.valid_token(hardware.new_code)
    assert g.db is not old_connection
    assert {row[0] for row in g.db.execute("SELECT name FROM sqlite_master WHERE type='table'")} == {'credential', 'settings'}
    assert g.db.execute('SELECT name FROM settings').fetchall() == [('enrollment_hash',)]
    assert not list(tmp_path.glob('.gateway-reset-*'))
    reopened = Gateway(tmp_path/'g.sqlite', rp_id='example.test', origin='https://example.test', enrollment_token='T'*32, upstream='http://workload')
    assert reopened.valid_token('T'*32) and not reopened.valid_token(hardware.new_code)
    reopened.db.close()
    assert g.password('chosen password')


@pytest.mark.parametrize('stage', ['create', 'replace'])
def test_database_reset_failure_keeps_original_usable(flow, tmp_path, monkeypatch, stage):
    g, hardware, auth = flow; enroll(g, auth)
    def failed(*args, **kwargs):
        raise OSError('Database replacement failed')
    if stage == 'create': monkeypatch.setattr(g, '_open_database', failed)
    else: monkeypatch.setattr('ankhor_secure.gateway.Path.replace', failed)
    with pytest.raises(OSError): g.reset_demo('T'*32, 'RESET DEMO')
    assert g.credential() and g.valid_token('T'*32)
    assert not list(tmp_path.glob('.gateway-reset-*'))


def test_reset_endpoint_recreates_database_and_clears_browser_cookies(flow):
    g, hardware, auth = flow; enroll(g, auth)
    g.sessions['existing'] = time.monotonic()+900
    g.pending['pending'] = {'expires': time.monotonic()+120}
    g.passwords['password'] = {'expires': time.monotonic()+120}
    g.session_hardware['existing'] = 'ticket'
    client = TestClient(create_app(g), base_url=g.origin)
    response = client.post('/demo/reset', json={
        'enrollment_token': 'T'*32, 'confirmation': 'RESET DEMO',
    }, headers={'Origin': g.origin})
    assert response.status_code == 200
    assert response.json()['setup_code_unchanged'] is True
    assert 'token' not in response.json()
    assert response.json()['byo_pin_changed'] is False
    for name in ['ankhor_session', 'ankhor_password', 'ankhor_challenge']:
        assert any(name in value and 'Max-Age=0' in value for value in response.headers.get_list('set-cookie'))
    assert not g.credential() and not (g.sessions or g.pending or g.passwords or g.session_hardware)
    assert g.valid_token('T'*32) and hardware.password_attempts == 1


@pytest.mark.parametrize('reason', ['wrong-code','wrong-confirmation','disabled'])
def test_failed_reset_preserves_enrollment(flow, reason):
    g, hardware, auth = flow; enroll(g, auth)
    token, confirmation = 'T'*32, 'RESET DEMO'
    if reason == 'wrong-code': token = 'incorrect'
    if reason == 'wrong-confirmation': confirmation = 'yes'
    if reason == 'disabled': g.enable_demo_reset = False
    with pytest.raises(Exception): g.reset_demo(token, confirmation)
    assert g.credential() and g.valid_token('T'*32) and not hardware.revoked


def test_password_endpoint_origin_and_cookie_and_truthful_status(flow):
    g, hardware, auth = flow
    c = TestClient(create_app(g), base_url='https://example.test')
    assert c.post('/auth/password', json={'pin':'chosen password'}).status_code == 403
    assert hardware.password_attempts == 0
    r = c.post('/auth/password', json={'pin':'chosen password'}, headers={'Origin':g.origin})
    assert r.status_code == 200
    assert 'HttpOnly' in r.headers['set-cookie'] and 'Secure' in r.headers['set-cookie']
    assert 'internal-hardware-ticket' not in r.text
    status = c.get('/demo/status').json()
    assert status['mode'] == 'hardware' and not status['authenticated']


@pytest.mark.parametrize('token', ['wrong-code', '', None, 123, ['T'*32]])
def test_setup_rejects_invalid_code_before_contacting_key(flow, monkeypatch, token):
    g, hardware, _ = flow
    calls = []
    monkeypatch.setattr(hardware, 'prepare', lambda *args: calls.append(args))
    client = TestClient(create_app(g), base_url=g.origin)
    response = client.post('/demo/setup', json={
        'enrollment_token': token, 'pin': 'chosen password',
        'confirm_pin': 'chosen password', 'initialize': True,
    }, headers={'Origin': g.origin})
    assert response.status_code == 403
    assert 'Setup code rejected' in response.json()['detail']
    assert 'Your password was not checked' in response.json()['detail']
    assert not calls and hardware.password_attempts == 0


def test_setup_accepts_only_current_code_after_reset(flow, monkeypatch):
    g, hardware, _ = flow
    g.reset_demo('T'*32, 'RESET DEMO')
    current_code = 'T'*32
    calls = []
    def prepare(*args):
        calls.append(args)
        return {'ready': True}
    monkeypatch.setattr(hardware, 'prepare', prepare)
    client = TestClient(create_app(g), base_url=g.origin)
    body = {'enrollment_token': 'invalid', 'pin': 'chosen password',
            'confirm_pin': 'chosen password', 'initialize': True}
    assert client.post('/demo/setup', json=body, headers={'Origin': g.origin}).status_code == 403
    assert not calls
    body['enrollment_token'] = current_code
    response = client.post('/demo/setup', json=body, headers={'Origin': g.origin})
    assert response.status_code == 200 and response.json()['ready']
    assert calls == [('chosen password', 'chosen password', True)]


def test_setup_requires_consent_and_does_not_retry_hardware_failure(flow, monkeypatch):
    g, hardware, _ = flow
    calls = []
    def prepare(*args):
        calls.append(args)
        raise PermissionError('private device diagnostics')
    monkeypatch.setattr(hardware, 'prepare', prepare)
    client = TestClient(create_app(g), base_url=g.origin)
    body = {'enrollment_token': 'T'*32, 'pin': 'chosen password',
            'confirm_pin': 'chosen password', 'initialize': False}
    response = client.post('/demo/setup', json=body, headers={'Origin': g.origin})
    assert response.status_code == 400 and not calls
    body['initialize'] = True
    response = client.post('/demo/setup', json=body, headers={'Origin': g.origin})
    assert response.status_code == 503 and len(calls) == 1
    assert 'Setup did not complete' in response.json()['detail']
    assert 'private device diagnostics' not in response.text


def test_no_unlock_before_mfa_and_confirmation_cannot_extend_forever(tmp_path, monkeypatch):
    controller = HardwareController('fake', tmp_path, 'unused', 'unused')
    controller.tickets['ticket'] = {'expires':time.monotonic()+120, 'confirmed':False, 'password':bytearray(b'chosen password')}
    monkeypatch.setattr(controller, '_activate', lambda pin: None)
    monkeypatch.setattr(controller, '_agent', lambda device: SimpleNamespace(check_presence=lambda **kw: {'verified':True}))
    with pytest.raises(PermissionError): controller.unlock('ticket')
    controller.confirm('ticket')
    with pytest.raises(PermissionError): controller.confirm('ticket')
    monkeypatch.setattr(controller, 'connection', lambda: None)
    monkeypatch.setattr(controller, '_agent', lambda device: SimpleNamespace(unlock=lambda **kw: b'payload'))
    assert controller.unlock('ticket') == b'payload'
    controller.tickets['ticket']['expires'] = 0
    with pytest.raises(PermissionError): controller.unlock('ticket')


def test_password_expiry_discards_ephemeral_copy(tmp_path):
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    password = bytearray(b'only in memory')
    c.tickets['pending'] = {'expires':time.monotonic()+120, 'confirmed':False, 'password':password}
    c._expire_password('pending')
    assert not c.tickets and password == b'\0'*14


def test_byo_is_released_for_fido_and_restored_only_after_confirmation(tmp_path, monkeypatch):
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    calls = []
    monkeypatch.setattr(c, '_activate', lambda pin: calls.append(('activate',pin)))
    monkeypatch.setattr(c, '_agent', lambda device: SimpleNamespace(check_presence=lambda **kw: calls.append('verify')))
    monkeypatch.setattr(c, 'connection', lambda: SimpleNamespace(rpc=lambda cmd,**kw: calls.append(cmd)))
    ticket = c.authenticate('chosen password')['ticket']
    assert calls == [('activate','chosen password'),0x15]
    with pytest.raises(PermissionError): c.unlock(ticket)
    c.confirm(ticket)
    assert calls == [('activate','chosen password'),0x15,('activate','chosen password'),'verify']
    assert 'password' not in c.tickets[ticket]


@pytest.mark.parametrize('outcome', ['success', 'signature', 'uv', 'expired', 'cancelled'])
def test_real_controller_defers_all_payload_access_until_verified_fido(flow, tmp_path, monkeypatch, outcome):
    # Exercise the real gateway/controller sequence. Only the USB device and
    # payload decryptor are doubles; WebAuthn signatures are verified normally.
    g, _, auth = flow
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    bridge = TestClient(create_hardware_app(c, 'B'*32))
    g.hardware = RemoteHardware('http://bridge', 'B'*32)
    def local_call(path, body=None):
        response = bridge.post(path, json=body or {}, headers={'Authorization': 'Bearer '+'B'*32})
        response.raise_for_status()
        return response.json()
    monkeypatch.setattr(g.hardware, 'call', local_call)
    operations = []
    monkeypatch.setattr(c, '_activate', lambda pin: operations.append('password'))
    monkeypatch.setattr(c, 'connection', lambda: SimpleNamespace(rpc=lambda cmd, **kw: operations.append(cmd)))
    def agent(device):
        operations.append('load_release')
        return SimpleNamespace(check_presence=lambda **kw: operations.append('proof'),
                               unlock=lambda **kw: operations.append('decrypt'))
    monkeypatch.setattr(c, '_agent', agent)
    enroll(g, auth)
    assert operations == ['password', 0x15]  # Enrollment must not decrypt either.
    begin, binding = g.begin('authenticate', password_binding=g.password('chosen password'))
    ticket = g.pending[begin['transaction']]['hardware_ticket']
    assert operations == ['password', 0x15, 'password', 0x15]
    with pytest.raises(PermissionError): c.unlock(ticket)
    if outcome == 'cancelled':
        c._expire_password(ticket)
        with pytest.raises(PermissionError): c.unlock(ticket)
    else:
        response = auth.response(begin, uv=outcome != 'uv')
        if outcome == 'signature': response['response']['signature'] = 'aW52YWxpZA'
        if outcome == 'expired': g.pending[begin['transaction']]['expires'] = 0
        if outcome == 'success':
            session = g.complete('authenticate', begin['transaction'], binding, response)
            assert g.authenticated(session)
            assert operations == ['password', 0x15, 'password', 0x15, 'password', 'load_release', 'proof']
            c.unlock(ticket)
            assert operations[-2:] == ['load_release', 'decrypt']
            assert 'password' not in c.tickets[ticket]
            return
        with pytest.raises(Exception):
            g.complete('authenticate', begin['transaction'], binding, response)
    assert not g.sessions
    assert operations == ['password', 0x15, 'password', 0x15]


def test_failed_byo_release_issues_no_password_ticket(tmp_path, monkeypatch):
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    monkeypatch.setattr(c, '_activate', lambda pin: None)
    def failed_release(command, **kwargs):
        assert command == 0x15
        raise TimeoutError('Disconnected')
    monkeypatch.setattr(c, 'connection', lambda: SimpleNamespace(rpc=failed_release))
    with pytest.raises(TimeoutError): c.authenticate('chosen password')
    assert not c.tickets


def test_new_password_requires_reconnect_before_first_activation(tmp_path, monkeypatch):
    c = HardwareController('fake', tmp_path, tmp_path/'payload', 'unused')
    (tmp_path/'payload').write_bytes(b'sample')
    monkeypatch.setattr('ankhor_secure.hardware.private_key', lambda path: object())
    calls = []
    class Transport:
        def rpc(self, command, data=b'', **kwargs):
            calls.append(command)
            if command == 0x10: return 1,b'\0'
            assert command == 0x11
            return b''
        def close(self): calls.append('close')
    monkeypatch.setattr(c, '_select_secure_byo', lambda: Transport())
    result = c.prepare('chosen password','chosen password',True)
    assert result['reconnect_required'] and not result['ready']
    assert calls == [0x10,0x11,'close']


def test_existing_active_key_must_verify_password_exactly_once(tmp_path, monkeypatch):
    calls = []
    class Transport:
        def rpc(self, command, data=b'', **kwargs):
            calls.append(command)
            if command == 0x10: return 0, b'\x05'
            if command == 0x13: return b'\0'
            if command == 0x14: raise DeviceRejected('wrong password')
            return b''
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    c.tickets['old'] = {'expires':time.monotonic()+900, 'confirmed':True}
    monkeypatch.setattr(c, '_select_secure_byo', lambda: Transport())
    with pytest.raises(DeviceRejected): c._activate('wrong password')
    assert calls == [0x10,0x13,0x15,0x14] and not c.tickets


def test_final_password_attempt_is_not_spent(tmp_path, monkeypatch):
    calls = []
    class Transport:
        def rpc(self, command, data=b'', **kwargs):
            calls.append(command)
            assert command == 0x10
            return 0, b'\x01'
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    monkeypatch.setattr(c, '_select_secure_byo', lambda: Transport())
    with pytest.raises(HardwareError, match='Too few'): c._activate('guessed password')
    assert calls == [0x10]


def test_trng_uses_cdc_and_never_falls_back(tmp_path):
    calls = []
    class Transport:
        value = bytes(range(32))
        def rpc(self, command, **kwargs):
            calls.append((command,kwargs)); return self.value
    c = HardwareController('fake', tmp_path, 'unused', 'unused'); c.transport = Transport()
    assert base64.urlsafe_b64decode(c.trng_token()+'=') == bytes(range(32))
    assert calls == [(1,{'length':32})]
    c.transport.value = b'\0'*32
    with pytest.raises(ValueError): c.trng_token()


def test_setup_validates_before_device_access(tmp_path):
    c = HardwareController('must-not-open', tmp_path, 'missing-payload', 'missing-vendor')
    with pytest.raises(HardwareError): c.prepare('password-one','password-two',True)
    (tmp_path/'hardware.ankhor').write_bytes(b'existing')
    with pytest.raises(HardwareError, match='local service logs'): c.prepare('password-one','password-one',True)
    assert c.transport is None


def test_bridge_rejects_browsers_missing_auth_and_oversize(flow):
    _, hardware, _ = flow
    c = TestClient(create_hardware_app(hardware,'B'*32))
    assert c.post('/v1/status', json={}).status_code == 401
    headers = {'Authorization':'Bearer '+'B'*32}
    assert c.post('/v1/status', json={}, headers={**headers,'Origin':'http://localhost:8080'}).status_code == 401
    assert c.post('/v1/status', json={'data':'x'*5000},headers=headers).status_code == 413
    assert c.post('/v1/status', json={},headers=headers).status_code == 200
