import pytest
from ankhor_secure import manufacturing_cli as cli


class Channel:
    def __init__(self, mode=4, active=False, status=0, failure=None):
        self.mode, self.active, self.status, self.failure = mode, active, status, failure
        self.calls, self.closed = [], False

    def secure(self):
        if self.failure == 'secure': raise OSError('Expected Ankhor ACK')

    def rpc(self, command, data=b'', **kwargs):
        self.calls.append(command)
        if command == 3: return bytes([self.mode])
        if command == 0x13: return bytes([0 if self.active else 1])
        if command == 4: return b''
        if command == 0x10: return self.status, b'\x05'
        if command == 0x11:
            if self.failure == 'write': raise TimeoutError('Timed out')
            return b''
        raise AssertionError(f'Unexpected device operation {command}')

    def close(self): self.closed = True


def install(monkeypatch, channel):
    monkeypatch.setattr(cli, 'Transport', lambda *args, **kwargs: channel)
    monkeypatch.setattr(cli.getpass, 'getpass', lambda *args: pytest.fail('Unexpected PIN prompt'))


def test_stale_channel_does_not_claim_pin_status(monkeypatch, capsys):
    channel = Channel(failure='secure')
    install(monkeypatch, channel)
    assert cli.initialize_byo('COM221') == 1
    error = capsys.readouterr().err
    assert 'previous secure channel' in error
    assert 'status could not be determined' in error
    assert 'No PIN was submitted or changed' in error
    assert channel.calls == [] and channel.closed


@pytest.mark.parametrize('active', [False, True])
def test_existing_pin_is_reported_without_activation_or_write(monkeypatch, capsys, active):
    channel = Channel(active=active)
    install(monkeypatch, channel)
    assert cli.initialize_byo('COM221') == 0
    assert 'already has a PIN' in capsys.readouterr().out
    assert channel.calls == [3, 0x13, 0x10] and channel.closed


def test_active_other_application_is_not_changed(monkeypatch, capsys):
    channel = Channel(mode=3, active=True)
    install(monkeypatch, channel)
    assert cli.initialize_byo('COM221') == 1
    assert 'Another key application is active' in capsys.readouterr().err
    assert channel.calls == [3, 0x13] and channel.closed


@pytest.mark.parametrize('failure', [None, 'write'])
def test_new_pin_written_once_and_uncertain_result_reported(monkeypatch, capsys, failure):
    channel = Channel(mode=3, status=1, failure=failure)
    install(monkeypatch, channel)
    monkeypatch.setattr(cli.getpass, 'getpass', lambda *args: 'test PIN only')
    assert cli.initialize_byo('COM221') == (1 if failure else 0)
    output = capsys.readouterr()
    if failure:
        assert 'creation could not be confirmed' in output.err
        assert 'No PIN was submitted' not in output.err
    else: assert 'BYO PIN created' in output.out
    assert channel.calls == [3, 0x13, 4, 0x10, 0x11] and channel.closed
