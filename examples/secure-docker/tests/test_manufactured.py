import json
import os
import time
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from ankhor_secure.agent import Agent
from ankhor_secure.crypto import ec_public, sign_digest, b64, unb64, canonical, verify_record
from ankhor_secure.customer_tools import initialize
from ankhor_secure.hardware import LicensedHardwareController
from ankhor_secure.licensed_device import signature_profile, LicensedDevice, provision
from ankhor_secure.manufacturer import demo_issuer, customer_release
from ankhor_secure.recovery import save_archive, open_archive, totp, provision_totp, install_totp


class HardwareDouble:
    simulated = False
    wrap_algorithm = 'ANKHOR-SLOT-CBC-v1'
    slot, wrap_slot = 2, 3

    def __init__(self, algorithm):
        self.algorithm = algorithm
        self.key = mldsa.MLDSA65PrivateKey.generate() if algorithm == 'ML-DSA-65' else ec.generate_private_key(ec.SECP256R1())
        self.wrapping_key = os.urandom(32)
        self.info = {'uid':'ab'*32, 'firmware':'2.17.0' if algorithm == 'ML-DSA-65' else '2.16.9'}
        self.transport = self
        self.present = True

    def public_key(self):
        if not self.present: raise ConnectionError('Key removed')
        return self.key.public_key().public_bytes_raw() if self.algorithm == 'ML-DSA-65' else ec_public(self.key)

    def sign(self, message):
        if not self.present: raise ConnectionError('Key removed')
        return self.key.sign(message) if self.algorithm == 'ML-DSA-65' else sign_digest(self.key, message)

    def wrap(self, value, iv):
        encryptor = Cipher(algorithms.AES(self.wrapping_key), modes.CBC(iv)).encryptor()
        return encryptor.update(value) + encryptor.finalize()

    def unwrap(self, value, iv):
        if not self.present: raise ConnectionError('Key removed')
        decryptor = Cipher(algorithms.AES(self.wrapping_key), modes.CBC(iv)).decryptor()
        return decryptor.update(value) + decryptor.finalize()

    def rpc(self, command, data=b'', **kwargs):
        if command == 0x33: self.iv = data; return b''
        if command in (0x45, 0x65): return self.public_key()
        if command in (0x41, 0x61): return self.sign(data[1:])
        if command == 0x34: return self.wrap(data[1:], self.iv)
        if command == 0x35: return self.unwrap(data[1:], self.iv)
        raise AssertionError(f'Unexpected USB operation {command}')


@pytest.fixture(params=['P-256', 'ML-DSA-65'])
def release(tmp_path, request):
    device = HardwareDouble(request.param)
    issuer_dir = tmp_path / 'manufacturer'
    issuer = demo_issuer(issuer_dir, request.param)
    output = tmp_path / 'customer'
    report = customer_release(b'secret calculation', device, issuer, output, release='1', deployment='test', image_uid='a'*32)
    return device, issuer, output, report


def test_customer_contains_one_key_and_only_public_material(release, tmp_path):
    device, issuer, output, report = release
    controller = LicensedHardwareController('never-open', tmp_path / 'state', output)
    assert controller._agent(device).unlock() == b'secret calculation'
    assert report['algorithm'] == device.algorithm
    assert report['image_uid'] == 'a'*32
    assert not (output / 'vendor.key').exists() and not (output / 'recovery.key').exists()
    assert initialize(output, tmp_path / 'runtime') == 'a'*32
    token = (tmp_path / 'runtime/enrollment-token.txt').read_text()
    initialize(output, tmp_path / 'runtime')
    assert (tmp_path / 'runtime/enrollment-token.txt').read_text() == token
    assert controller.metadata['wrapping_slot'] == 3
    controller.local_state.clear()
    assert controller._agent(device).unlock() == b'secret calculation'


def test_wrong_key_reset_and_removal_lock_release(release, tmp_path):
    device, _, output, _ = release
    controller = LicensedHardwareController('never-open', tmp_path / 'state', output)
    other = HardwareDouble(device.algorithm)
    with pytest.raises(PermissionError): controller._agent(other).unlock()
    device.present = False
    with pytest.raises(ConnectionError): controller._agent(device).unlock()
    device.present = True
    # Model a BYO reset that invalidates signing material even on the same USB device.
    device.key = other.key
    with pytest.raises(PermissionError): controller._agent(device).unlock()


def test_pin_change_preserves_manufactured_assets(release, tmp_path, monkeypatch):
    device, _, output, _ = release
    controller = LicensedHardwareController('never-open', tmp_path / 'state', output)
    controller.tickets['session'] = {'confirmed':True, 'expires':time.monotonic()+900, 'generation':'initial'}
    calls = []
    class Channel:
        def rpc(self, command, data=b'', **kwargs):
            calls.append(command)
            if command == 0x10: return 0, b'\x05'
            assert command == 0x12
            return b''
        def close(self): pass
    channel = Channel()
    controller.transport = channel
    monkeypatch.setattr(controller, '_select_secure_byo', lambda:channel)
    assert controller.change_pin('session', 'old known PIN', 'new known PIN', 'new known PIN')['binding_preserved']
    assert calls == [0x10, 0x12]
    assert controller._agent(device).unlock() == b'secret calculation'
    assert (output / 'release.ankhor').exists()


def test_host_mac_is_checked_by_host_agent(tmp_path):
    device = HardwareDouble('P-256')
    issuer = demo_issuer(tmp_path / 'issuer')
    output = tmp_path / 'customer'
    customer_release(b'payload', device, issuer, output, release='1', deployment='test', image_uid='b'*32, mac='AA-BB-CC-DD-EE-FF')
    bundle = json.loads((output / 'release.ankhor').read_text())
    license_record = json.loads((output / 'license.json').read_text())
    agent = Agent(device, issuer.public_key().public_bytes_raw(), bundle, license_record, host_addresses={'11:22:33:44:55:66'})
    with pytest.raises(PermissionError, match='MAC'): agent.unlock()
    agent.host_addresses = {'aa:bb:cc:dd:ee:ff'}
    assert agent.unlock() == b'payload'


def test_pqc_issuer_cannot_downgrade_to_classical(release):
    _, issuer, output, _ = release
    record = json.loads((output / 'license.json').read_text())
    record['body']['signature_algorithm'] = 'Ed25519' if len(issuer.public_key().public_bytes_raw()) == 1952 else 'ML-DSA-65'
    with pytest.raises(ValueError): verify_record(record, issuer.public_key().public_bytes_raw(), 'ankhor-license')


@pytest.mark.parametrize('version,expected', [('2.16.9','P-256'),('2.17.0','ML-DSA-65'),('1.18.1','ML-DSA-65'),('99.16.99','P-256')])
def test_firmware_selection(version, expected): assert signature_profile(version) == expected


@pytest.mark.parametrize('version', ['unknown','2.17','2.-1.0',''])
def test_unknown_firmware_stops(version):
    with pytest.raises(ValueError): signature_profile(version)


def test_recovery_requires_correct_private_key_and_current_totp(tmp_path):
    secret = b'12345678901234567890'
    assert totp(secret, 1) == '287082'
    record = {'image_uid':'c'*32, 'totp_secret':b64(secret), 'payload':b64(b'secret')}
    save_archive(tmp_path, record)
    code = totp(secret, int(time.time()) // 30)
    assert open_archive(tmp_path / 'recovery.json', tmp_path / 'recovery.key', code) == record
    with pytest.raises(PermissionError): open_archive(tmp_path / 'recovery.json', tmp_path / 'recovery.key', 'invalid')
    wrong = tmp_path / 'wrong.key'; wrong.write_bytes(os.urandom(32))
    with pytest.raises(InvalidTag): open_archive(tmp_path / 'recovery.json', wrong, code)
    assert b'secret' not in (tmp_path / 'recovery.json').read_bytes()


def test_otp_setup_refuses_existing_configuration_without_pin_attempt():
    calls = []
    class Channel:
        def rpc(self, command, data=b'', **kwargs):
            calls.append((command, data))
            if command == 0x13: return b'\x01'
            if command == 4: return b''
            if command == 0x10: return 0, b'\x05'
            raise AssertionError('No credential attempt or erase is permitted')
    with pytest.raises(ValueError, match='preserved'): provision_totp(Channel(), 'c'*32, b'x'*20)
    assert calls == [(0x13,b''),(4,b'\x03'),(0x10,b'')]


def test_otp_uses_uid_for_activation_and_a_separate_secret():
    calls = []
    secret = b'x'*20
    class Channel:
        def rpc(self, command, data=b'', **kwargs):
            calls.append((command,data))
            if command == 0x13: return b'\x01'
            if command == 0x10: return 0,b'\x05'
            if command == 0x31: return totp(secret, int(time.time()) // 30).encode()+b'\0'
            assert command in (4,0x14,0x32,0x15)
            return b''
    install_totp(Channel(), 'd'*32, secret)
    assert (0x14,b'd'*32) in calls
    assert next(data for cmd,data in calls if cmd == 0x32).endswith(secret)
    assert all(cmd != 0x16 for cmd,_ in calls)


@pytest.mark.parametrize('version', ['2.16.9', '2.17.0'])
def test_provisioning_uses_only_free_slots_and_selected_algorithm(monkeypatch, version):
    calls = []
    class Channel:
        def rpc(self, command, data=b'', **kwargs):
            calls.append((command, data))
            if command == 0x40: return b'\x01'
            if command == 0x60: return b'\x02'
            if command == 0x30: return b'\x01'
            if command in (0x42, 0x62): return b''
            if command in (0x31, 0x45): return b'P'*64
            if command == 0x65: return b'P'*1952
            raise AssertionError('Unexpected provisioning command')
        def close(self): pass
    monkeypatch.setattr('ankhor_secure.licensed_device.open_byo', lambda *args:(Channel(), {'firmware':version, 'uid':'ab'*32}))
    device = provision('fake', b'known PIN')
    assert device.slot == (2 if version == '2.17.0' else 1)
    assert device.wrap_slot == 1
    commands = [command for command,_ in calls]
    assert (0x62 in commands) == (version == '2.17.0')
    assert (0x42 in commands) == (version != '2.17.0')
    assert (0x60 in commands) == (version == '2.17.0')
    assert all(command not in commands for command in (0x16,0x43,0x63,0x32))


def test_failed_pqc_provisioning_never_downgrades(monkeypatch):
    calls = []
    class Channel:
        def rpc(self, command, data=b'', **kwargs):
            calls.append(command)
            if command in (0x40, 0x60, 0x30): return b'\0'
            if command == 0x62: raise PermissionError('ML DSA generation failed')
            raise AssertionError('No classical fallback or further writes permitted')
        def close(self): calls.append('close')
    monkeypatch.setattr('ankhor_secure.licensed_device.open_byo', lambda *args:(Channel(), {'firmware':'2.17.0'}))
    with pytest.raises(PermissionError): provision('fake', b'known PIN')
    assert calls == [0x40, 0x60, 0x30, 0x62, 'close']
