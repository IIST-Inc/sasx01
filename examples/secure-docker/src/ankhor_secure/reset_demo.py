"""Explicit developer reset. Never reset FIDO2 or OTP, or submit a PIN."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import uuid
import zipfile


def checked_targets(root):
    root = Path(root).resolve()
    if not (root / 'compose.customer.yaml').is_file():
        raise ValueError('Run reset from an Ankhor example or customer folder.')
    targets = [root / '.demo', root / 'work']
    # Refuse symlinks and Windows junctions, including nested ones, before deletion.
    for target in targets:
        if not target.resolve().is_relative_to(root) or target.resolve() == root:
            raise ValueError('Reset path is outside the example folder.')
        if target.exists() and not target.is_dir(): raise ValueError('Generated state path is not a directory.')
        stack = [target]
        while stack:
            path = stack.pop()
            if not path.exists() and not path.is_symlink(): continue
            details = path.lstat()
            if path.is_symlink() or getattr(details, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError('Reset refuses linked paths: ' + str(path))
            if path.is_dir(): stack.extend(path.iterdir())
    return targets


def backup_records(root):
    directory = root.parent / (root.name + '-reset-backups')
    if directory.resolve().parent != root.parent or directory.is_symlink():
        raise ValueError('Backup directory must be a real sibling directory.')
    if directory.exists() and getattr(directory.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError('Backup directory must not be a junction.')
    directory.mkdir(exist_ok=True)
    archive = directory / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8] + '.zip')
    files = []
    demo = root / '.demo'
    for name in ('manufacturer', 'runtime', 'vendor', 'delivery'):
        folder = demo / name
        if folder.is_dir(): files.extend(p for p in folder.rglob('*') if p.is_file())
    # Save small release assets, not image archives, wheels or virtual environments.
    if demo.exists():
        for folder in demo.iterdir():
            if folder.is_dir() and folder.name.startswith('customer'):
                for name in ('release.ankhor', 'license.json', 'vendor.pub', 'binding.json'):
                    if (folder / name).is_file(): files.append(folder / name)
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as output:
        for file in files: output.write(file, file.relative_to(root))
        output.writestr('RESET-INFO.txt', 'Private demo backup. Keep manufacturer recovery keys private.\nUSB key contents are not backed up by this archive.\n')
    with zipfile.ZipFile(archive) as saved:
        if saved.testzip() is not None or len(saved.namelist()) != len(files) + 1:
            raise RuntimeError('Backup verification failed. Nothing was deleted.')
    print('Verified private record backup:', archive)
    return archive


def run(*args, capture=False):
    return subprocess.run(list(map(str, args)), check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def project_names(root):
    projects = set()
    marker = root / '.demo/runtime/image.json'
    if marker.exists():
        uid = json.loads(marker.read_text())['image_uid']
        if len(uid) != 32 or any(c not in '0123456789abcdef' for c in uid):
            raise ValueError('Invalid local image UID. Reset stopped.')
        projects.add('ankhor-' + uid)
    legacy = root / 'work/hardware-service.json'
    if legacy.exists() and json.loads(legacy.read_text(encoding='utf-8-sig')).get('project') == 'ankhor-secure-docker':
        projects.add('ankhor-secure-docker')
    return sorted(projects)


def stop_local(root, projects):
    if sys.platform == 'win32':
        run('powershell.exe', '-NoProfile', '-File', root / 'Stop-Demo.ps1', '-BridgeOnly')
    else:
        from .linux_launcher import stop_bridge
        stop_bridge(root)
    for project in projects:
        # Only containers launched from this folder are within this reset's scope.
        ids = run('docker', 'ps', '-aq', '--filter', 'label=com.docker.compose.project=' + project, capture=True).split()
        for container in ids:
            record = json.loads(run('docker', 'inspect', container, capture=True))[0]
            folder = record.get('Config', {}).get('Labels', {}).get('com.docker.compose.project.working_dir')
            if not folder or Path(folder).resolve() != root:
                raise ValueError('A matching Docker project belongs to another folder. Its containers were preserved.')
        if ids: run('docker', 'rm', '-f', *ids)


def erase_byo(port):
    from .serial_device import Transport
    t = None
    reset_sent = False
    try:
        t = Transport(port, timeout=30)
        t.secure()
        mode = t.rpc(3, length=1)[0]
        active = t.rpc(0x13, length=1)[0] == 0
        if mode != 4 and active:
            raise ValueError('Another key application is active. Close it and reconnect before reset.')
        if mode != 4: t.rpc(4, b'\x04', length=0)
        if t.rpc(3, length=1) != b'\x04':
            raise ValueError('BYO selection could not be verified. No erase was sent.')
        print('Touch and release the key now to approve erasing all BYO PIN, keys and secrets.')
        reset_sent = True
        t.rpc(0x16, length=0)
        print('BYO erase accepted. Unplug and reconnect before creating a new BYO PIN.')
        print('FIDO2 and OTP recovery were not reset. Old image bindings to erased BYO keys no longer work.')
    except (OSError, ValueError) as error:
        if reset_sent:
            raise RuntimeError('BYO erase could not be confirmed. Local files were preserved. Reconnect, then use Initialize-Key to check whether a PIN is set. Do not guess a PIN.') from error
        raise RuntimeError('BYO reset stopped before sending erase. A previous secure channel may still be active. Close other key tools, unplug and reconnect, and verify the port. No PIN was submitted. ' + str(error)) from error
    finally:
        if t is not None: t.close()


def clear_local(root, projects):
    for project in projects:
        volume = project + '_gateway-state'
        existing = run('docker', 'volume', 'ls', '--filter', 'name=^' + volume + '$', '--format', '{{.Name}}', capture=True).split()
        if volume in existing: run('docker', 'volume', 'rm', volume)
    for image in ('ankhor-delivery:licensed', 'ankhor-manufacturer:demo', 'ankhor-runtime:0.1.0'):
        existing = run('docker', 'image', 'ls', '--filter', 'reference=' + image, '--format', '{{.Repository}}:{{.Tag}}', capture=True).split()
        if image in existing:
            try: run('docker', 'image', 'rm', image)
            except subprocess.CalledProcessError:
                print('Image retained because Docker could not remove it:', image)
    for target in checked_targets(root):
        if target.exists(): shutil.rmtree(target)
    print('Local .demo and work directories cleared. Source code and the Python environment remain ready.')
    print('Custom output folders, custom image tags and shared Docker build cache are not removed.')


def main():
    parser = argparse.ArgumentParser(description='Delete generated demo state, optionally erase BYO. FIDO2 and OTP are preserved.')
    parser.add_argument('--directory', type=Path, default=Path.cwd())
    parser.add_argument('--erase-byo', action='store_true')
    parser.add_argument('--port')
    args = parser.parse_args()
    if args.erase_byo and not args.port: parser.error('--erase-byo requires the actual --port')
    root = args.directory.resolve()
    os.chdir(root)
    os.umask(0o077)
    try:
        checked_targets(root)
        projects = project_names(root)
        run('docker', 'info', '--format', '{{.OSType}}', capture=True)
        print('This clears .demo, work, local enrollment, standard demo images and this folder\'s demo containers.')
        print('Manufacturer records and runtime state are backed up outside this folder first. Source and the Python environment remain.')
        phrase = 'RESET DEMO FILES'
        if args.erase_byo:
            phrase = 'RESET DEMO AND ERASE BYO'
            print('This ALSO erases ALL BYO keys and secrets on the connected key, including unrelated BYO data. The forgotten PIN is not needed.')
            print('Existing image bindings will stop working. FIDO2 and OTP are unchanged. Preserved OTP may still belong to an old image UID.')
        if input('Type ' + phrase + ' to continue: ').strip() != phrase:
            print('Cancelled. Nothing was changed.')
            return
        backup_records(root)
        stop_local(root, projects)
        if args.erase_byo:
            input('Close other key tools, unplug and reconnect the key, then press Enter here. ')
            erase_byo(args.port)
        clear_local(root, projects)
        print('For a new image: initialize BYO only if erased, reconnect, then run Build-Demo.')
        print('If OTP recovery was already configured, use the saved UID and manufacturer recovery record. A new UID requires an unused OTP application; this reset does not erase OTP.')
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print('Reset stopped: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
    except (KeyboardInterrupt, EOFError):
        print('Reset interrupted. Check the last reported step before continuing.', file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__': main()
