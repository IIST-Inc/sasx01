import json
import sys
from pathlib import Path
import zipfile
import pytest
from ankhor_secure import reset_demo as reset
from ankhor_secure import serial_device


class Channel:
    def __init__(self, mode=4, active=False, failure=None):
        self.mode, self.active, self.failure = mode, active, failure
        self.calls, self.closed = [], False
    def secure(self):
        if self.failure == 'secure': raise OSError('Expected ACK')
    def rpc(self, command, data=b'', **kwargs):
        self.calls.append((command, data))
        if command == 3: return bytes([self.mode])
        if command == 0x13: return bytes([0 if self.active else 1])
        if command == 4:
            assert data == b'\x04'
            if self.failure != 'selection': self.mode = 4
            return b''
        if command == 0x16:
            assert self.mode == 4
            if self.failure == 'reset': raise TimeoutError()
            return b''
        raise AssertionError('Unexpected device command')
    def close(self): self.closed = True


@pytest.mark.parametrize('mode', [3, 4])
def test_erase_verifies_byo_and_never_submits_pin(monkeypatch, mode):
    channel = Channel(mode=mode)
    monkeypatch.setattr(serial_device, 'Transport', lambda *args, **kwargs:channel)
    reset.erase_byo('test')
    commands = [command for command, _ in channel.calls]
    assert commands.count(0x16) == 1
    assert commands[-2:] == [3, 0x16]
    assert all(command not in commands for command in (0x11, 0x12, 0x14, 0x15))
    assert channel.closed


@pytest.mark.parametrize('failure,mode,active', [('secure',4,False),('selection',3,False),(None,3,True)])
def test_ambiguous_channel_or_other_app_never_erased(monkeypatch, failure, mode, active):
    channel = Channel(mode, active, failure)
    monkeypatch.setattr(serial_device, 'Transport', lambda *args, **kwargs:channel)
    with pytest.raises(RuntimeError, match='before sending erase'): reset.erase_byo('test')
    assert 0x16 not in [cmd for cmd, _ in channel.calls]
    assert channel.closed


def test_uncertain_reset_is_not_retried(monkeypatch):
    channel = Channel(failure='reset')
    monkeypatch.setattr(serial_device, 'Transport', lambda *args, **kwargs:channel)
    with pytest.raises(RuntimeError, match='could not be confirmed'): reset.erase_byo('test')
    assert [cmd for cmd, _ in channel.calls].count(0x16) == 1


@pytest.fixture
def root(tmp_path):
    root = tmp_path / 'example'; root.mkdir()
    (root / 'compose.customer.yaml').write_text('services: {}')
    for name in ('.demo/manufacturer/test', '.demo/runtime', '.demo/customer', 'work', '.venv'):
        (root / name).mkdir(parents=True, exist_ok=True)
    (root / '.demo/manufacturer/test/recovery.key').write_text('private test record')
    (root / '.demo/customer/customer-image.tar').write_text('large generated archive')
    (root / '.demo/runtime/enrollment-token.txt').write_text('test setup code')
    (root / 'source.py').write_text('keep source')
    return root


def test_verified_backup_and_cleanup_preserve_source_and_environment(root, monkeypatch):
    reset.checked_targets(root)
    archive = reset.backup_records(root)
    assert archive.parent.parent == root.parent
    with zipfile.ZipFile(archive) as saved:
        assert saved.read('.demo/manufacturer/test/recovery.key') == b'private test record'
        assert '.demo/customer/customer-image.tar' not in saved.namelist()
    monkeypatch.setattr(reset, 'run', lambda *args, **kwargs:'')
    reset.clear_local(root, [])
    assert not (root / '.demo').exists() and not (root / 'work').exists()
    assert (root / 'source.py').exists() and (root / '.venv').exists() and archive.exists()


def test_reset_refuses_linked_state(root, tmp_path):
    external = tmp_path / 'outside'; external.mkdir()
    try: (root / 'work/link').symlink_to(external, target_is_directory=True)
    except OSError: pytest.skip('Symlink creation unavailable')
    with pytest.raises(ValueError, match='linked'): reset.checked_targets(root)
    assert (root / '.demo').exists() and external.exists()


def test_cancellation_never_stops_or_erases(root, monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['reset', '--directory', str(root), '--erase-byo', '--port', 'test'])
    monkeypatch.chdir(root)
    monkeypatch.setattr(reset, 'run', lambda *args, **kwargs:'linux')
    monkeypatch.setattr('builtins.input', lambda prompt:'cancel')
    for method in ('stop_local', 'backup_records', 'erase_byo', 'clear_local'):
        monkeypatch.setattr(reset, method, lambda *args:pytest.fail('Mutation after cancellation'))
    reset.main()
    assert (root / '.demo').exists()


def test_local_reset_never_opens_usb(root, monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['reset', '--directory', str(root)])
    monkeypatch.chdir(root)
    monkeypatch.setattr('builtins.input', lambda prompt:'RESET DEMO FILES')
    monkeypatch.setattr(reset, 'run', lambda *args, **kwargs:'')
    monkeypatch.setattr(reset, 'stop_local', lambda *args:None)
    monkeypatch.setattr(reset, 'erase_byo', lambda *args:pytest.fail('Unexpected USB erase'))
    reset.main()
    assert not (root / '.demo').exists()


def test_unknown_project_is_not_guessed(root):
    assert reset.project_names(root) == []
    (root / '.demo/runtime/image.json').write_text(json.dumps({'image_uid':'a'*32}))
    assert reset.project_names(root) == ['ankhor-'+'a'*32]
