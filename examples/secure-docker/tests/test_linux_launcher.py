import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import pytest
from ankhor_secure import linux_launcher as launcher


def test_default_port_and_recovery_arguments():
    assert launcher.parser().parse_args(['start']).port == '/dev/ttyUSB0'
    args = launcher.parser().parse_args(['build', '--port', '/dev/ttyACM0', '--slot', '2', '--mac', 'AA-BB-CC-DD-EE-FF'])
    assert args.port == '/dev/ttyACM0' and args.slot == 2
    args = launcher.parser().parse_args(['recover', '--uid', 'a'*32, '--private-key', '/private/key', '--output', 'new'])
    assert args.private_key == '/private/key' and args.output == Path('new')


def test_port_checks_without_opening_device(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match='absolute'): launcher.serial_port('ttyUSB0')
    absent = str(tmp_path / 'missing')
    with pytest.raises(ValueError, match='absent'): launcher.serial_port(absent)
    launcher.serial_port(absent, required=False)
    file = tmp_path / 'regular-file'; file.write_text('not a device')
    with pytest.raises(ValueError, match='character device'): launcher.serial_port(str(file))


@pytest.mark.parametrize('info,endpoint', [
    ({'OSType':'linux','OperatingSystem':'Docker Desktop'}, 'unix:///var/run/docker.sock'),
    ({'OSType':'linux','OperatingSystem':'Ubuntu','SecurityOptions':['name=rootless']}, 'unix:///var/run/docker.sock'),
    ({'OSType':'linux','OperatingSystem':'Ubuntu'}, 'ssh://remote'),
])
def test_unsupported_docker_profiles_stop_before_usb(monkeypatch, info, endpoint):
    monkeypatch.delenv('DOCKER_HOST', raising=False)
    monkeypatch.setattr(launcher, 'run', lambda *args, **kw: endpoint if args[1] == 'context' else json.dumps(info))
    with pytest.raises(ValueError): launcher.native_docker()


def test_native_docker_accepted(monkeypatch):
    monkeypatch.delenv('DOCKER_HOST', raising=False)
    monkeypatch.setattr(launcher, 'run', lambda *args, **kw: 'unix:///var/run/docker.sock' if args[1] == 'context' else json.dumps({'OSType':'linux','OperatingSystem':'Ubuntu'}))
    launcher.native_docker()


def test_process_identity_requires_pid_generation_cwd_and_full_command(tmp_path, monkeypatch):
    args = ['/venv/python', '-m', 'ankhor_secure.desktop_service', 'serve']
    record = {'pid': 12, 'start':'42', 'args':args}
    current = {'start':'42', 'args':[os.fsencode(arg) for arg in args], 'directory':str(tmp_path)}
    monkeypatch.setattr(launcher, 'process_record', lambda pid: current)
    assert launcher.same_process(record, tmp_path)
    current['start'] = '43'
    assert not launcher.same_process(record, tmp_path)
    current['start'] = '42'; current['directory'] = str(tmp_path / 'other')
    assert not launcher.same_process(record, tmp_path)
    current['directory'] = str(tmp_path); current['args'][-1] = b'other'
    assert not launcher.same_process(record, tmp_path)


def test_stale_record_never_signals_other_process(tmp_path, monkeypatch):
    marker = tmp_path / 'work/hardware-service-linux.json'
    marker.parent.mkdir(); marker.write_text(json.dumps({'pid':12,'start':'42','args':[]}))
    monkeypatch.setattr(launcher, 'same_process', lambda *args:False)
    monkeypatch.setattr(os, 'pidfd_open', lambda *args:pytest.fail('Opened unrelated PID'), raising=False)
    launcher.stop_bridge(tmp_path)
    assert not marker.exists()


def test_compose_uses_uid_project_and_host_file_owner(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(os, 'getuid', lambda:1000, raising=False)
    monkeypatch.setattr(os, 'getgid', lambda:1001, raising=False)
    monkeypatch.setattr(launcher, 'run', lambda *args, **kw:calls.append((args,kw)))
    launcher.compose(tmp_path, 'example:licensed', 'a'*32, 'up', '-d')
    args, kw = calls[0]
    assert args[3] == 'ankhor-'+'a'*32
    assert kw['env']['ANKHOR_UID'] == '1000' and kw['env']['ANKHOR_GID'] == '1001'
    assert kw['env']['ANKHOR_CUSTOMER_IMAGE'] == 'example:licensed'


def test_existing_output_stops_before_provisioning(tmp_path, monkeypatch):
    args = launcher.parser().parse_args(['build', '--output', str(tmp_path)])
    monkeypatch.setattr(launcher, 'run', lambda *args, **kw:pytest.fail('Unexpected provisioning'))
    with pytest.raises(ValueError, match='new output'): launcher.manufacture(tmp_path, args)


def test_manufacturer_failure_does_not_retry_or_export(tmp_path, monkeypatch):
    args = launcher.parser().parse_args(['build', '--output', str(tmp_path / 'new')])
    monkeypatch.setattr(launcher, 'native_docker', lambda:None)
    monkeypatch.setattr(launcher, 'stop_bridge', lambda *args:None)
    monkeypatch.setattr(launcher, 'serial_port', lambda *args:None)
    calls = []
    def run(*args, **kw):
        calls.append(args)
        if 'ankhor_secure.manufacturing_cli' in args: raise RuntimeError('USB failure')
    monkeypatch.setattr(launcher, 'run', run)
    with pytest.raises(RuntimeError, match='USB failure'): launcher.manufacture(tmp_path, args)
    assert sum('ankhor_secure.manufacturing_cli' in call for call in calls) == 1
    assert not any('save' in call for call in calls)


def test_image_name_from_bundle(tmp_path):
    (tmp_path / '.env').write_text('ANKHOR_CUSTOMER_IMAGE=vendor:customer\n')
    assert launcher.image_name(None, tmp_path) == 'vendor:customer'
    assert launcher.image_name('override:tag', tmp_path) == 'override:tag'
