import pytest
from fastapi.testclient import TestClient
from ankhor_secure.gateway import Gateway, create_app
from test_gateway import Authenticator, enroll


def gateway(path, token):
    return Gateway(path, rp_id='example.test', origin='https://example.test', enrollment_token=token, upstream='http://unused')


def test_recovered_folder_code_replaces_stale_code_only_when_unenrolled(tmp_path):
    path = tmp_path / 'gateway.sqlite'
    old = gateway(path, 'T'*32)
    old.db.close()
    recovered = gateway(path, 'R'*32)
    try:
        assert recovered.valid_token('R'*32)
        assert not recovered.valid_token('T'*32)
        begin, _ = recovered.begin('register', 'R'*32)
        assert begin['transaction']
    finally: recovered.db.close()


def test_existing_enrollment_and_code_are_preserved(tmp_path):
    path = tmp_path / 'gateway.sqlite'
    old = gateway(path, 'T'*32)
    auth = Authenticator()
    enroll(old, auth)
    old.db.close()
    recovered = gateway(path, 'R'*32)
    try:
        assert recovered.credential()
        assert recovered.valid_token('T'*32)
        assert not recovered.valid_token('R'*32)
        assert recovered.operator_token('R'*32)
        assert recovered.begin('authenticate')[0]['transaction']
    finally: recovered.db.close()


@pytest.mark.parametrize('kind,body,expected', [
    ('register', {'enrollment_token':'wrong'}, 'Setup code rejected'),
    ('authenticate', {}, 'No security key is enrolled'),
])
def test_known_begin_failure_has_actionable_message(tmp_path, kind, body, expected):
    g = gateway(tmp_path / 'gateway.sqlite', 'T'*32)
    try:
        client = TestClient(create_app(g), base_url=g.origin)
        response = client.post('/auth/'+kind+'/begin', json=body, headers={'Origin':g.origin})
        assert response.status_code == 403
        assert expected in response.json()['detail']
    finally: g.db.close()


def test_missing_password_cookie_does_not_contact_hardware(tmp_path):
    g = gateway(tmp_path / 'gateway.sqlite', 'T'*32)
    class Offline:
        def __getattr__(self, name): pytest.fail('Unexpected USB access: '+name)
    g.hardware = Offline()
    try:
        client = TestClient(create_app(g), base_url=g.origin)
        response = client.post('/auth/register/begin', json={'enrollment_token':'T'*32}, headers={'Origin':g.origin})
        assert response.status_code == 403
        assert 'authorization is missing or expired' in response.json()['detail']
    finally: g.db.close()
