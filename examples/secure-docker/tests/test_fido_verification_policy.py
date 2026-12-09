import pytest
from fastapi.testclient import TestClient
from ankhor_secure.gateway import Gateway, create_app
from test_gateway import Authenticator
from test_hardware_flow import Hardware


def make(path, **kwargs):
    return Gateway(path, rp_id='example.test', origin='https://example.test', enrollment_token='T'*32, upstream='http://unused', **kwargs)


@pytest.mark.parametrize('required', [False, True])
def test_registration_policy_survives_restart_and_controls_login(tmp_path, required):
    path = tmp_path / 'state.sqlite'
    g = make(path)
    auth = Authenticator()
    begin, binding = g.begin('register', 'T'*32, require_user_verification=required)
    policy = 'required' if required else 'discouraged'
    selection = begin['options']['publicKey']['authenticatorSelection']
    assert selection['userVerification'] == policy
    assert selection['residentKey'] == 'discouraged'
    assert not g.credential()
    g.complete('register', begin['transaction'], binding, auth.response(begin, kind='register', uv=required, counter=0))
    g.db.close()
    g = make(path)
    try:
        # An authentication request cannot alter the saved enrollment policy.
        begin, binding = g.begin('authenticate', require_user_verification=not required)
        assert begin['options']['publicKey']['userVerification'] == policy
        if required:
            with pytest.raises(ValueError): g.complete('authenticate', begin['transaction'], binding, auth.response(begin, uv=False))
            begin, binding = g.begin('authenticate')
        session = g.complete('authenticate', begin['transaction'], binding, auth.response(begin, uv=required))
        assert g.authenticated(session)
    finally: g.db.close()


@pytest.mark.parametrize('required', [False, True])
def test_user_presence_always_required(tmp_path, required):
    g = make(tmp_path / 'state.sqlite')
    auth = Authenticator()
    try:
        begin, binding = g.begin('register', 'T'*32, require_user_verification=required)
        with pytest.raises(ValueError):
            g.complete('register', begin['transaction'], binding, auth.response(begin, kind='register', up=False, counter=0))
        assert not g.credential()
        begin, binding = g.begin('register', 'T'*32, require_user_verification=required)
        g.complete('register', begin['transaction'], binding, auth.response(begin, kind='register', counter=0))
        begin, binding = g.begin('authenticate')
        with pytest.raises(ValueError):
            g.complete('authenticate', begin['transaction'], binding, auth.response(begin, up=False))
        assert not g.sessions
    finally: g.db.close()


def test_checked_registration_rejects_missing_verification_without_saving_policy(tmp_path):
    g = make(tmp_path / 'state.sqlite')
    try:
        begin, binding = g.begin('register', 'T'*32, require_user_verification=True)
        with pytest.raises(ValueError):
            g.complete('register', begin['transaction'], binding, Authenticator().response(begin, kind='register', uv=False))
        assert not g.credential()
        assert g.db.execute("SELECT value FROM settings WHERE name='fido_user_verification'").fetchone() is None
    finally: g.db.close()


def test_legacy_enrollment_keeps_required_policy(tmp_path):
    path = tmp_path / 'state.sqlite'
    g = make(path)
    auth = Authenticator()
    begin, binding = g.begin('register', 'T'*32, require_user_verification=True)
    g.complete('register', begin['transaction'], binding, auth.response(begin, kind='register', counter=0))
    with g.db: g.db.execute("DELETE FROM settings WHERE name='fido_user_verification'")
    g.db.close()
    g = make(path)
    try:
        begin, binding = g.begin('authenticate', require_user_verification=False)
        assert begin['options']['publicKey']['userVerification'] == 'required'
        with pytest.raises(ValueError): g.complete('authenticate', begin['transaction'], binding, auth.response(begin, uv=False))
    finally: g.db.close()


def test_default_without_uv_still_requires_byo_and_valid_assertion(tmp_path):
    hardware = Hardware()
    g = make(tmp_path / 'state.sqlite', hardware=hardware, enable_demo_reset=True)
    auth = Authenticator()
    try:
        with pytest.raises(ValueError): g.begin('register', 'T'*32)
        begin, binding = g.begin('register', 'T'*32, g.password('chosen password'))
        g.complete('register', begin['transaction'], binding, auth.response(begin, kind='register', uv=False, counter=0))
        with pytest.raises(ValueError): g.begin('authenticate')
        begin, binding = g.begin('authenticate', password_binding=g.password('chosen password'))
        invalid = auth.response(begin, uv=False)
        invalid['response']['signature'] = 'aW52YWxpZA'
        with pytest.raises(ValueError): g.complete('authenticate', begin['transaction'], binding, invalid)
        assert not hardware.confirmed
        begin, binding = g.begin('authenticate', password_binding=g.password('chosen password'))
        assert g.authenticated(g.complete('authenticate', begin['transaction'], binding, auth.response(begin, uv=False)))
        assert hardware.confirmed == ['internal-hardware-ticket']
        g.reset_demo('T'*32, 'RESET DEMO')
        status = TestClient(create_app(g), base_url=g.origin).get('/demo/status?check_hardware=false').json()
        assert not status['enrolled'] and status['fido_user_verification'] == 'discouraged'
    finally: g.db.close()


@pytest.mark.parametrize('choice', [False, True, 'false', 0, None])
def test_http_requires_boolean_registration_choice(tmp_path, choice):
    g = make(tmp_path / 'state.sqlite')
    try:
        client = TestClient(create_app(g), base_url=g.origin)
        response = client.post('/auth/register/begin', json={'enrollment_token':'T'*32, 'require_user_verification':choice}, headers={'Origin':g.origin})
        assert response.status_code == (200 if type(choice) is bool else 403)
        if type(choice) is bool:
            assert response.json()['options']['publicKey']['authenticatorSelection']['userVerification'] == ('required' if choice else 'discouraged')
    finally: g.db.close()
