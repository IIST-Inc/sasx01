import json
import sys
import time
import pytest
from ankhor_secure import manufacturing_cli as cli
from ankhor_secure.agent import Agent
from ankhor_secure.crypto import b64, unb64, verify_record
from ankhor_secure.manufacturer import demo_issuer, load_issuer
from ankhor_secure.recovery import save_archive, open_archive, totp
from test_manufactured import HardwareDouble


@pytest.mark.parametrize('algorithm', ['P-256', 'ML-DSA-65'])
def test_saved_issuer_reloads_without_changing_identity(tmp_path, algorithm):
    directory = tmp_path / 'issuer'
    original = demo_issuer(directory, algorithm)
    saved = (directory / 'vendor.key').read_bytes()
    restored = demo_issuer(directory, algorithm)
    assert restored.public_key().public_bytes_raw() == original.public_key().public_bytes_raw()
    original.public_key().verify(restored.sign(b'recovery issuer roundtrip'), b'recovery issuer roundtrip')
    assert (directory / 'vendor.key').read_bytes() == saved


@pytest.mark.parametrize('algorithm', ['P-256', 'ML-DSA-65'])
@pytest.mark.parametrize('replacement_key', [False, True])
def test_complete_recovery_with_real_archive_and_signatures(tmp_path, monkeypatch, algorithm, replacement_key):
    directory = tmp_path / 'manufacturer'
    issuer = demo_issuer(directory, algorithm)
    device = HardwareDouble(algorithm)
    secret, uid, payload = b'recovery test secret', 'a'*32, b'private test calculation'
    record = {'image_uid':uid, 'issuer_algorithm':algorithm, 'issuer_private':b64(issuer.private_bytes_raw()),
              'totp_secret':b64(secret), 'device_uid':'12'*32 if replacement_key else device.info['uid'],
              'payload':b64(payload), 'hours':24, 'mac':None}
    save_archive(directory, record)
    (directory / 'otp-stage.json').write_text(json.dumps({'state':'complete','uid':uid}))
    output = tmp_path / 'recovered'
    monkeypatch.setattr(sys, 'argv', ['manufacturer', 'recover', '--port', 'fake', '--record', str(directory), '--output', str(output)])
    events = []
    def restore(*args):
        events.append('issuer_loaded')
        return load_issuer(*args)
    monkeypatch.setattr(cli, 'load_issuer', restore)
    def prompt(label):
        if 'recovery code' in label: return totp(secret, int(time.time()) // 30)
        assert events == ['issuer_loaded']
        events.append('pin_prompt')
        return 'known test PIN'
    monkeypatch.setattr(cli.getpass, 'getpass', prompt)
    def provision(port, pin, slot, profile):
        assert events == ['issuer_loaded', 'pin_prompt']
        assert profile == algorithm and pin == b'known test PIN'
        events.append('provision')
        return device
    monkeypatch.setattr(cli, 'provision', provision)
    device.close = lambda:events.append('close')
    cli.main()
    assert events == ['issuer_loaded', 'pin_prompt', 'provision', 'close']
    public = (output / 'vendor.pub').read_bytes()
    assert public == issuer.public_key().public_bytes_raw()
    bundle = json.loads((output / 'release.ankhor').read_text())
    license_record = json.loads((output / 'license.json').read_text())
    assert Agent(device, public, bundle, license_record).unlock() == payload
    assert verify_record(bundle['manifest'], public, 'ankhor-release')['metadata']['image_uid'] == uid
    updated = open_archive(directory / 'recovery.json', directory / 'recovery.key')
    assert updated['device_uid'] == device.info['uid']
    assert updated['issuer_private'] == record['issuer_private']
    assert (directory / 'otp-stage.json').exists() is not replacement_key


def test_invalid_issuer_stops_before_pin_and_provisioning(tmp_path, monkeypatch, capsys):
    secret = b'recovery test secret'
    save_archive(tmp_path, {'image_uid':'a'*32, 'issuer_algorithm':'ML-DSA-65',
                          'issuer_private':b64(b'bad seed'), 'totp_secret':b64(secret)})
    monkeypatch.setattr(sys, 'argv', ['manufacturer', 'recover', '--port', 'fake', '--record', str(tmp_path), '--output', str(tmp_path/'new')])
    prompts = []
    def prompt(label):
        prompts.append(label)
        assert 'recovery code' in label
        return totp(secret, int(time.time()) // 30)
    monkeypatch.setattr(cli.getpass, 'getpass', prompt)
    monkeypatch.setattr(cli, 'provision', lambda *args:pytest.fail('Device accessed before issuer validation'))
    with pytest.raises(SystemExit) as error: cli.main()
    assert error.value.code == 2 and len(prompts) == 1
    assert 'No BYO PIN was requested' in capsys.readouterr().err
