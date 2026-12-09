import time
from types import SimpleNamespace
import pytest
from fastapi.testclient import TestClient
from ankhor_secure.demo_state import DemoState
from ankhor_secure.errors import HardwareError
from ankhor_secure.gateway import create_app
from ankhor_secure.hardware import HardwareController, RemoteHardware, create_hardware_app
from ankhor_secure.serial_device import DeviceRejected
from test_hardware_flow import flow, enroll


class Offline:
    def __getattr__(self, name):
        raise AssertionError('Offline reset must not contact hardware: ' + name)


def test_offline_reset_forgets_local_state_and_restores_original_code(flow, tmp_path):
    g, _, auth = flow
    enroll(g, auth)
    g.hardware = Offline()
    g.hardware_state = DemoState(tmp_path / 'hardware')
    g.hardware_state.directory.mkdir()
    for name in ('hardware.ankhor', 'hardware-license.json'):
        (g.hardware_state.directory / name).write_text('old release')
    with g.db:
        g.db.execute("UPDATE settings SET value=? WHERE name='enrollment_hash'", (g.token_hash('old rotated code'),))
    client = TestClient(create_app(g), base_url=g.origin)
    status = client.get('/demo/status?check_hardware=false').json()
    assert status['reset_available'] and status['enrolled']
    for _ in range(2):
        response = client.post('/demo/reset', json={'enrollment_token':'T'*32, 'confirmation':'RESET DEMO'}, headers={'Origin':g.origin})
        assert response.status_code == 200 and response.json()['setup_code_unchanged']
        assert g.valid_token('T'*32) and not g.credential()
    assert not (g.hardware_state.directory / 'hardware.ankhor').exists()
    assert not (g.hardware_state.directory / 'hardware-license.json').exists()
    assert g.hardware_state.generation() != 'initial'


def test_old_hardware_ticket_cannot_unlock_after_offline_reset(tmp_path):
    c = HardwareController('never-open', tmp_path, 'unused', 'unused')
    c.tickets['old'] = {'confirmed':True, 'expires':time.monotonic()+900, 'generation':'initial'}
    DemoState(tmp_path).clear()
    with pytest.raises(PermissionError): c.unlock('old')
    assert c.transport is None


def test_no_pin_status_overrides_existing_bundle(tmp_path):
    for name in ('hardware.ankhor', 'hardware-license.json'):
        (tmp_path / name).write_text('stale')
    calls = []
    def rpc(cmd, *args, **kwargs):
        calls.append(cmd)
        if cmd == 0: return b'Ankhor\0' + b'Demo'.ljust(32, b'\0') + bytes(32) + bytes([1, 2, 3])
        if cmd == 3: return b'\x04'
        if cmd == 0x13: return b'\x01'
        if cmd == 0x10: return 1, b'\0'
        raise AssertionError('No provisioning or password attempt expected')
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    c.transport = SimpleNamespace(rpc=rpc)
    c.tickets['stale'] = {'confirmed':True}
    result = c.status()
    assert result['connected'] and result['pin_configured'] is False
    assert result['state'] == 'pin_not_set' and not result['bundle_ready']
    assert not c.tickets and calls == [0, 3, 0x13, 0x10]


def test_status_discards_stale_secure_session_and_requires_refresh(tmp_path, monkeypatch):
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    closed = []
    def fail(*args, **kwargs): raise TimeoutError('Stale secure session')
    c.transport = SimpleNamespace(rpc=fail, close=lambda:closed.append(True))
    result = c.status()
    assert result['state'] == 'reconnect_required' and not result['connected']
    assert c.transport is None and closed == [True]
    with pytest.raises(HardwareError, match='Unplug'): c._activate('known PIN')
    assert c.transport is None


def test_setup_with_no_pin_discards_stale_release_without_activation(tmp_path, monkeypatch):
    (tmp_path / 'payload').write_bytes(b'payload')
    for name in ('hardware.ankhor', 'hardware-license.json'):
        (tmp_path / name).write_text('stale')
    monkeypatch.setattr('ankhor_secure.hardware.private_key', lambda path: object())
    calls = []
    def rpc(cmd, data=b'', **kwargs):
        calls.append(cmd)
        if cmd == 0x10: return 1, b'\0'
        assert cmd == 0x11
        return b''
    c = HardwareController('fake', tmp_path, tmp_path / 'payload', 'unused')
    t = SimpleNamespace(rpc=rpc, close=lambda:calls.append('close'))
    monkeypatch.setattr(c, '_select_secure_byo', lambda:t)
    result = c.prepare('new known PIN', 'new known PIN', True)
    assert result['password_created'] and result['reconnect_required']
    assert calls == [0x10, 0x11, 'close']
    assert not (tmp_path / 'hardware.ankhor').exists()


@pytest.fixture
def controller(tmp_path, monkeypatch):
    c = HardwareController('fake', tmp_path, 'unused', 'unused')
    c.tickets['signed-in'] = {'confirmed':True, 'expires':time.monotonic()+900, 'generation':'initial'}
    calls = []
    def rpc(cmd, data=b'', **kwargs):
        calls.append((cmd, data))
        if cmd == 0x10: return 0, b'\x05'
        return b''
    t = SimpleNamespace(rpc=rpc, close=lambda:calls.append(('close', b'')))
    c.transport = t
    monkeypatch.setattr(c, '_select_secure_byo', lambda:t)
    return c, t, calls


def test_pin_change_uses_one_firmware_command_and_expires_tickets(controller):
    c, _, calls = controller
    result = c.change_pin('signed-in', 'old PIN', 'new known PIN', 'new known PIN')
    assert result['pin_changed'] and result['reconnect_required']
    assert calls == [(0x10, b''), (0x12, b'\x07old PIN\x0dnew known PIN'), ('close', b'')]
    assert not c.tickets and c.reconnect_required and c.local_state.generation() != 'initial'


@pytest.mark.parametrize('problem', ['no-session', 'pending-mfa', 'expired', 'mismatch', 'short', 'last-attempt'])
def test_pin_change_rejects_unsafe_requests_without_pin_attempt(controller, problem):
    c, t, calls = controller
    ticket, confirm = 'signed-in', 'new known PIN'
    if problem == 'no-session': ticket = 'unknown'
    if problem == 'pending-mfa': c.tickets[ticket]['confirmed'] = False
    if problem == 'expired': c.tickets[ticket]['expires'] = 0
    if problem == 'mismatch': confirm = 'different'
    if problem == 'last-attempt': t.rpc = lambda *a, **k: (0, b'\x01')
    with pytest.raises((PermissionError, HardwareError)):
        c.change_pin(ticket, 'old PIN', 'short' if problem == 'short' else 'new known PIN', confirm)
    assert not calls


def test_failed_pin_change_is_never_retried(controller):
    c, t, calls = controller
    def rejected(cmd, data=b'', **kwargs):
        calls.append((cmd, data))
        if cmd == 0x10: return 0, b'\x05'
        raise DeviceRejected('Ankhor command 0x12 rejected')
    t.rpc = rejected
    with pytest.raises(DeviceRejected): c.change_pin('signed-in', 'old PIN', 'new known PIN', 'new known PIN')
    assert [cmd for cmd, _ in calls] == [0x10, 0x12, 'close']
    assert not c.tickets and c.reconnect_required


def test_byo_reset_requires_confirmation_and_uses_no_pin(controller):
    c, _, calls = controller
    with pytest.raises(ValueError): c.reset_byo('RESET DEMO')
    assert not calls
    assert c.reset_byo('ERASE BYO')['byo_erased']
    assert calls == [(0x16, b''), ('close', b'')]


def test_pin_management_http_authorization_and_session_cleanup(flow, monkeypatch):
    g, hardware, auth = flow
    enroll(g, auth)
    calls = []
    monkeypatch.setattr(hardware, 'change_pin', lambda *args: calls.append(args) or {'pin_changed':True}, raising=False)
    client = TestClient(create_app(g), base_url=g.origin)
    body = {'old_pin':'old PIN','new_pin':'new known PIN','confirm_pin':'new known PIN'}
    assert client.post('/demo/change-pin', json=body).status_code == 403
    assert client.post('/demo/change-pin', json=body, headers={'Origin':g.origin}).status_code == 401
    assert not calls
    begin, binding = g.begin('authenticate', password_binding=g.password('chosen password'))
    session = g.complete('authenticate', begin['transaction'], binding, auth.response(begin))
    client.cookies.set('ankhor_session', session)
    response = client.post('/demo/change-pin', json=body, headers={'Origin':g.origin})
    assert response.status_code == 200
    assert calls == [('internal-hardware-ticket', 'old PIN', 'new known PIN', 'new known PIN')]
    assert not g.sessions and g.credential()


def test_byo_reset_http_requires_operator_and_explicit_erase(flow, monkeypatch):
    g, hardware, auth = flow
    enroll(g, auth)
    calls = []
    monkeypatch.setattr(hardware, 'reset_byo', lambda confirmation:calls.append(confirmation) or {'byo_erased':True}, raising=False)
    client = TestClient(create_app(g), base_url=g.origin)
    for token, confirmation in [('wrong', 'ERASE BYO'), ('T'*32, 'RESET DEMO')]:
        assert client.post('/demo/reset-byo', json={'enrollment_token':token,'confirmation':confirmation}, headers={'Origin':g.origin}).status_code == 403
    assert not calls
    response = client.post('/demo/reset-byo', json={'enrollment_token':'T'*32,'confirmation':'ERASE BYO'}, headers={'Origin':g.origin})
    assert response.status_code == 200 and calls == ['ERASE BYO']
    assert not g.credential() and g.valid_token('T'*32)


def test_bridge_returns_specific_reconnect_error_without_secrets(controller):
    c, _, _ = controller
    c.reconnect_required = True
    c._select_secure_byo = lambda: (_ for _ in ()).throw(HardwareError('reconnect_required'))
    client = TestClient(create_hardware_app(c, 'B'*32))
    response = client.post('/v1/password', json={'pin':'private PIN'}, headers={'Authorization':'Bearer '+'B'*32})
    assert response.status_code == 409
    assert response.json()['detail']['code'] == 'reconnect_required'
    assert 'Unplug' in response.json()['detail']['message'] and 'private PIN' not in response.text


def test_missing_pin_revokes_gateway_session(flow, monkeypatch):
    g, hardware, _ = flow
    g.sessions['old'] = time.monotonic()+900
    monkeypatch.setattr(hardware, 'status', lambda:{'connected':True, 'pin_configured':False,'bundle_ready':False,'state':'pin_not_set'})
    client = TestClient(create_app(g), base_url=g.origin)
    client.cookies.set('ankhor_session', 'old')
    result = client.get('/demo/status').json()
    assert not result['authenticated'] and not g.sessions
