"""Native Linux orchestration. USB stays on the host and PINs stay interactive."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import platform
import select
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid


def run(*args, capture=False, env=None):
    return subprocess.run(list(map(str, args)), check=True, text=True,
                          stdout=subprocess.PIPE if capture else None, env=env).stdout


def serial_port(port, required=True):
    path = Path(port)
    if not path.is_absolute(): raise ValueError('Use an absolute serial device path, such as /dev/ttyUSB0.')
    if not path.exists():
        message = f'{port} is absent. Connect the key and check /dev/serial/by-id, /dev/ttyUSB* or /dev/ttyACM*.'
        if required: raise ValueError(message)
        print(message)
        return
    if not stat.S_ISCHR(path.stat().st_mode): raise ValueError('The serial port must be a character device.')
    if not os.access(path, os.R_OK | os.W_OK):
        import grp
        group = grp.getgrgid(path.stat().st_gid).gr_name
        raise PermissionError(f'No serial access to {port}. Ask your administrator to grant access through group {group}, then log out and back in. Do not run the demo with sudo to bypass this.')


def native_docker():
    run('docker', 'compose', 'version')
    endpoint = os.environ.get('DOCKER_HOST') or run('docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}', capture=True).strip()
    if not endpoint.startswith('unix://'): raise ValueError('Use a local native Docker Engine with a Unix socket.')
    info = json.loads(run('docker', 'info', '--format', '{{json .}}', capture=True))
    if info.get('OSType') != 'linux' or 'desktop' in info.get('OperatingSystem', '').lower():
        raise ValueError('The Linux launcher requires native Docker Engine, not Docker Desktop.')
    if any('rootless' in item for item in info.get('SecurityOptions', [])):
        raise ValueError('This loopback networking profile requires native Docker Engine without rootless networking.')


def process_record(pid):
    try:
        proc = Path('/proc') / str(pid)
        fields = (proc / 'stat').read_text().rsplit(') ', 1)[1].split()
        if fields[0] == 'Z': return None
        return {'start': fields[19], 'args': (proc / 'cmdline').read_bytes().split(b'\0')[:-1],
                'directory': str((proc / 'cwd').resolve())}
    except (FileNotFoundError, ProcessLookupError): return None


def same_process(record, root):
    current = process_record(record['pid'])
    return bool(current and current['start'] == record['start'] and current['directory'] == str(root)
                and current['args'] == [os.fsencode(arg) for arg in record['args']]
                and record['args'][1:3] == ['-m', 'ankhor_secure.desktop_service'])


def stop_bridge(root):
    marker = root / 'work/hardware-service-linux.json'
    if not marker.exists(): return
    record = json.loads(marker.read_text())
    if same_process(record, root):
        # A pidfd prevents a reused PID from receiving our signal.
        try: fd = os.pidfd_open(record['pid'])
        except ProcessLookupError: fd = None
        if fd is not None:
            try:
                if same_process(record, root):
                    signal.pidfd_send_signal(fd, signal.SIGTERM)
                    if not select.select([fd], [], [], 10)[0]:
                        raise RuntimeError('The bridge is still stopping. Check work/hardware-service-linux.err.log before continuing.')
            finally: os.close(fd)
    marker.unlink(missing_ok=True)


def image_name(value, root):
    if value: return value
    env_file = root / '.env'
    if env_file.exists():
        for line in env_file.read_text(encoding='utf-8-sig').splitlines():
            if line.startswith('ANKHOR_CUSTOMER_IMAGE='): return line.split('=', 1)[1].strip()
    return 'ankhor-delivery:licensed'


def compose(root, image, uid, *args):
    env = {**os.environ, 'ANKHOR_CUSTOMER_IMAGE': image,
           'ANKHOR_UID': str(os.getuid()), 'ANKHOR_GID': str(os.getgid())}
    run('docker', 'compose', '-p', 'ankhor-' + uid, '-f', root / 'compose.customer.linux.yaml', *args, env=env)


def start(root, port, image):
    from .customer_tools import initialize
    native_docker()
    serial_port(port, required=False)
    marker = root / 'work/hardware-service-linux.json'
    if marker.exists() and same_process(json.loads(marker.read_text()), root):
        raise ValueError('The demo bridge is already running. Use bash Stop-Demo.sh before restarting.')
    # Check before spawning so an unrelated server cannot be mistaken for our bridge.
    for number in (8080, 8092, 8093):
        with socket.socket() as probe:
            try: probe.bind(('127.0.0.1', number))
            except OSError: raise ValueError(f'Local port {number} is in use. Stop the other demo or service first.') from None
    release = root / 'work/customer-release'
    release.mkdir(parents=True, exist_ok=True)
    container = 'ankhor-export-' + uuid.uuid4().hex
    run('docker', 'create', '--name', container, image)
    try:
        for name in ('release.ankhor', 'license.json', 'vendor.pub'):
            run('docker', 'cp', f'{container}:/release/{name}', release / name)
    finally: run('docker', 'rm', container)
    uid = initialize(release, root / '.demo/runtime')
    (root / '.demo/runtime/gateway-linux').mkdir(exist_ok=True)
    args = [sys.executable, '-m', 'ankhor_secure.desktop_service', 'serve', '--port', port,
            '--directory', '.demo/runtime/hardware', '--release-directory', 'work/customer-release',
            '--access-token-file', '.demo/runtime/hardware-api-token.txt']
    with (root / 'work/hardware-service-linux.out.log').open('a') as out, (root / 'work/hardware-service-linux.err.log').open('a') as err:
        child = subprocess.Popen(args, cwd=root, stdout=out, stderr=err, stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        record = process_record(child.pid)
        if record is None: raise RuntimeError('Bridge exited. Check work/hardware-service-linux.err.log.')
        marker.write_text(json.dumps({'pid': child.pid, 'start': record['start'], 'args': args, 'image': image, 'uid': uid}))
        deadline = time.monotonic() + 15
        while True:
            if child.poll() is not None: raise RuntimeError('Bridge exited. Check work/hardware-service-linux.err.log.')
            try:
                with socket.create_connection(('127.0.0.1', 8093), timeout=.2): break
            except OSError:
                if time.monotonic() >= deadline: raise RuntimeError('Bridge startup timed out. Check its log.')
                time.sleep(.1)
        compose(root, image, uid, 'up', '-d', '--remove-orphans', '--wait', '--wait-timeout', '30')
    except BaseException:
        with contextlib.suppress(Exception): compose(root, image, uid, 'down')
        child.terminate()
        try: child.wait(timeout=10)
        except subprocess.TimeoutExpired: child.kill(); child.wait()
        marker.unlink(missing_ok=True)
        raise
    print('Open http://localhost:8080. Read the setup code in .demo/runtime/enrollment-token.txt.')
    print('Use the existing BYO PIN and browser FIDO2 prompt. Reconnect if a previous secure session was active.')


def stop(root):
    marker = root / '.demo/runtime/image.json'
    try:
        if marker.exists():
            uid = json.loads(marker.read_text())['image_uid']
            from .recovery import uid_bytes
            uid_bytes(uid)
            compose(root, image_name(None, root), uid, 'down', '--remove-orphans')
    finally: stop_bridge(root)
    print('Demo stopped. Enrollment, setup code, licensed files and key data were preserved.')


def manufacture(root, args):
    from .export_customer import export
    if args.command == 'recover':
        from .recovery import validate_recovery_files
        args.private_key = validate_recovery_files(root / '.demo/manufacturer' / args.uid, args.private_key)
    if args.command in ('build', 'recover'):
        if args.output.exists(): raise ValueError('Use a new output directory. Existing releases are preserved.')
        native_docker()
    stop_bridge(root)
    serial_port(args.port)
    print('Close other key tools. If a previous secure session was active, unplug and reconnect before entering any PIN.')
    base = [sys.executable, '-m', 'ankhor_secure.manufacturing_cli']
    if args.command == 'build':
        run('docker', 'build', '-t', 'ankhor-runtime:0.1.0', '.')
        run('docker', 'build', '-f', 'Dockerfile.manufacturer', '-t', 'ankhor-manufacturer:demo', '.')
        (root / 'work/compiled').mkdir(parents=True, exist_ok=True)
        container = 'ankhor-manufacturer-export-' + uuid.uuid4().hex
        run('docker', 'create', '--name', container, 'ankhor-manufacturer:demo')
        try: run('docker', 'cp', f'{container}:/manufacturer/libworkload.so', 'work/compiled/libworkload.so')
        finally: run('docker', 'rm', container)
        command = [*base, 'build', '--port', args.port, '--payload', 'work/compiled/libworkload.so',
                   '--output', args.output, '--hours', args.hours]
        if args.slot is not None: command += ['--slot', args.slot]
    elif args.command == 'recover':
        command = [*base, 'recover', '--port', args.port, '--record', '.demo/manufacturer/' + args.uid,
                   '--private-key', args.private_key, '--output', args.output]
    elif args.command == 'setup-recovery':
        command = [*base, 'setup-recovery', '--port', args.port, '--record', '.demo/manufacturer/' + args.uid]
    else: command = [*base, 'init-byo', '--port', args.port]
    if getattr(args, 'mac', None): command += ['--mac', args.mac]
    run(*command)
    if args.command in ('build', 'recover'):
        export(args.output, args.image, root)
        print('Configure recovery with Setup-Recovery.sh before delivery. Keep the private manufacturer folder.')


def parser():
    p = argparse.ArgumentParser(description='Ankhor Linux demo. Do not use in production.')
    p.add_argument('--directory', type=Path, default=Path.cwd())
    sub = p.add_subparsers(dest='command', required=True)
    for name in ('start', 'stop', 'build', 'init-byo', 'setup-recovery', 'recover', 'export'):
        cmd = sub.add_parser(name)
        if name not in ('stop', 'export'): cmd.add_argument('--port', default='/dev/ttyUSB0')
        if name in ('start', 'build', 'recover', 'export'): cmd.add_argument('--image')
        if name in ('build', 'recover'):
            cmd.add_argument('--output', type=Path, default=Path('.demo/customer') if name == 'build' else None, required=name == 'recover')
            cmd.add_argument('--mac')
        if name == 'build':
            cmd.add_argument('--slot', type=int)
            cmd.add_argument('--hours', type=int, default=8760)
        if name in ('recover', 'setup-recovery'): cmd.add_argument('--uid', required=True)
        if name == 'recover': cmd.add_argument('--private-key', help='Defaults to recovery.key in the UID manufacturer folder')
        if name == 'export': cmd.add_argument('--release', required=True, type=Path)
    return p


def main():
    args = parser().parse_args()
    if sys.platform != 'linux' or platform.machine() != 'x86_64':
        raise SystemExit('Use native Linux x86_64 for these scripts.')
    import fcntl
    os.umask(0o077)
    root = args.directory.resolve()
    os.chdir(root)
    (root / 'work').mkdir(exist_ok=True)
    print('DEMO ONLY. DO NOT USE IN PRODUCTION.')
    try:
        with (root / 'work/linux-launcher.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if getattr(args, 'uid', None):
                from .recovery import uid_bytes
                uid_bytes(args.uid)
            if args.command == 'start': start(root, args.port, image_name(args.image, root))
            elif args.command == 'stop': stop(root)
            elif args.command == 'export':
                from .export_customer import export
                native_docker()
                export(args.release, args.image or 'ankhor-delivery:licensed', root)
            else:
                if hasattr(args, 'image'): args.image = args.image or 'ankhor-delivery:licensed'
                manufacture(root, args)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'Stopped: {error}', file=sys.stderr)
        print('No automatic PIN retry was made. If provisioning succeeded but export failed, use Export-Customer.sh with the existing release directory.', file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__': main()
