import sys
import pytest
from ankhor_secure import manufacturing_cli as cli
from ankhor_secure.crypto import b64
from ankhor_secure.recovery import save_archive, validate_recovery_files


def test_default_private_key_and_custom_location(tmp_path):
    save_archive(tmp_path, {'image_uid':'a'*32, 'totp_secret':b64(b'test secret')})
    assert validate_recovery_files(tmp_path) == tmp_path / 'recovery.key'
    moved = tmp_path / 'separate.key'
    (tmp_path / 'recovery.key').rename(moved)
    assert validate_recovery_files(tmp_path, moved) == moved


@pytest.mark.parametrize('problem', ['missing', 'wrong-key', 'damaged-archive'])
def test_file_problem_is_reported_before_any_prompt(tmp_path, monkeypatch, capsys, problem):
    record = tmp_path / 'record'; record.mkdir()
    if problem != 'missing':
        save_archive(record, {'image_uid':'a'*32, 'totp_secret':b64(b'test secret')})
        if problem == 'wrong-key': (record / 'recovery.key').write_bytes(b'x'*32)
        else: (record / 'recovery.json').write_text('broken')
    monkeypatch.setattr(sys, 'argv', ['manufacturer', 'recover', '--port', 'unused', '--record', str(record), '--output', str(tmp_path / 'new')])
    monkeypatch.setattr(cli.getpass, 'getpass', lambda *args:pytest.fail('Unexpected prompt'))
    monkeypatch.setattr(cli, 'provision', lambda *args:pytest.fail('Unexpected hardware operation'))
    with pytest.raises(SystemExit) as error: cli.main()
    assert error.value.code == 2
    assert 'No recovery code or PIN was requested' in capsys.readouterr().err


def test_invalid_totp_does_not_request_byo_pin(tmp_path, monkeypatch, capsys):
    record = tmp_path / 'record'; record.mkdir()
    save_archive(record, {'image_uid':'a'*32, 'totp_secret':b64(b'test secret')})
    monkeypatch.setattr(sys, 'argv', ['manufacturer', 'recover', '--port', 'unused', '--record', str(record), '--output', str(tmp_path / 'new')])
    prompts = []
    def prompt(text): prompts.append(text); return 'not a valid TOTP'
    monkeypatch.setattr(cli.getpass, 'getpass', prompt)
    monkeypatch.setattr(cli, 'provision', lambda *args:pytest.fail('Unexpected hardware operation'))
    with pytest.raises(SystemExit): cli.main()
    assert len(prompts) == 1 and 'recovery code' in prompts[0]
    assert 'invalid or expired' in capsys.readouterr().err
