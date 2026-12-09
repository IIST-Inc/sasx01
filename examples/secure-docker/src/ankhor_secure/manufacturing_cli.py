"""Interactive manufacturer tools. PINs never enter command arguments."""
import argparse
import getpass
import json
import secrets
import sys
from pathlib import Path
from .crypto import b64, unb64, canonical
from .licensed_device import provision
from .manufacturer import DEMO_WARNING, demo_issuer, customer_release, load_issuer
from .recovery import save_archive, open_archive, update_archive, provision_totp, install_totp, validate_recovery_files
from .serial_device import Transport, parse_info


def initialize_byo(port):
    t = None
    phase = 'opening the serial port'
    write_started = False
    try:
        t = Transport(port, timeout=30)
        phase = 'opening the secure channel'
        t.secure()
        phase = 'checking the active application'
        mode = t.rpc(3, length=1)[0]
        active = t.rpc(0x13, length=1)[0] == 0
        if mode != 4:
            if active:
                print('Another key application is active. Close it, unplug and reconnect the key, then run this command again. No PIN was submitted or changed.', file=sys.stderr)
                return 1
            t.rpc(4, b'\x04', length=0)
        phase = 'reading BYO PIN status'
        status, _ = t.rpc(0x10, return_status=True)
        if status == 0:
            print('BYO already has a PIN. Nothing was changed. Skip initialization and use your existing BYO PIN when building. Unplug and reconnect the key before building.')
            return 0
        if status != 1:
            raise ValueError('Unknown BYO status')
        pin = getpass.getpass('Choose a BYO PIN: ')
        if pin != getpass.getpass('Confirm BYO PIN: ') or not 8 <= len(pin.encode()) <= 32:
            print('Use matching PINs containing 8 to 32 UTF8 bytes. No PIN was submitted or changed.', file=sys.stderr)
            return 1
        phase = 'creating the BYO PIN'
        print('Touch and release the key when requested.')
        write_started = True
        t.rpc(0x11, pin.encode(), length=0)
        print('BYO PIN created. Unplug the key and reconnect before building. FIDO2 was not changed.')
        return 0
    except (OSError, ValueError):
        print(f'BYO initialization stopped while {phase}.', file=sys.stderr)
        if write_started:
            print('PIN creation could not be confirmed. Do not guess a PIN. Reconnect and run initialization again to check whether a PIN is now set.', file=sys.stderr)
        else:
            print('The BYO PIN status could not be determined. No PIN was submitted or changed.', file=sys.stderr)
        if phase == 'opening the secure channel':
            print('A previous secure channel may still be active on the key. Unplugging and reconnecting clears that session.', file=sys.stderr)
        print(f'Close other programs using the key, unplug it, reconnect it, and confirm that {port} is still its port. No automatic retry was made. FIDO2 was not changed.', file=sys.stderr)
        return 1
    finally:
        if t is not None: t.close()


def main():
    parser = argparse.ArgumentParser(description=DEMO_WARNING)
    commands = parser.add_subparsers(dest='command', required=True)
    build = commands.add_parser('build')
    build.add_argument('--port', required=True)
    build.add_argument('--payload', type=Path, required=True)
    build.add_argument('--output', type=Path, required=True)
    build.add_argument('--manufacturer', type=Path, default=Path('.demo/manufacturer'))
    build.add_argument('--slot', type=int)
    build.add_argument('--mac')
    build.add_argument('--hours', type=int, default=8760)
    initialize = commands.add_parser('init-byo')
    initialize.add_argument('--port', required=True)
    otp = commands.add_parser('setup-recovery')
    otp.add_argument('--port', required=True)
    otp.add_argument('--record', type=Path, required=True)
    recover = commands.add_parser('recover')
    recover.add_argument('--port', required=True)
    recover.add_argument('--record', type=Path, required=True)
    recover.add_argument('--private-key', type=Path, help='Defaults to recovery.key in the manufacturer record directory')
    recover.add_argument('--output', type=Path, required=True)
    recover.add_argument('--mac', help='New host MAC, if the manufacturer approves a host change')
    args = parser.parse_args()
    print(DEMO_WARNING)
    if args.command == 'init-byo':
        raise SystemExit(initialize_byo(args.port))
    if args.command == 'setup-recovery':
        record = open_archive(args.record / 'recovery.json', args.record / 'recovery.key')
        t = Transport(args.port, timeout=30)
        try:
            if parse_info(t.rpc(0))['uid'] != record['device_uid']:
                raise ValueError('Connect the original image key. No activation was attempted.')
            t.secure()
            stage = args.record / 'otp-stage.json'
            if not stage.exists():
                provision_totp(t, record['image_uid'], unb64(record['totp_secret']))
                stage.write_bytes(canonical({'uid': record['image_uid'], 'state': 'pin-created'}))
                print('OTP activation UID installed. Unplug and reconnect, then run this same command again.')
            else:
                saved = json.loads(stage.read_text())
                if saved['uid'] != record['image_uid']: raise ValueError('OTP stage UID mismatch')
                if saved['state'] == 'complete':
                    print('Recovery was already configured. No OTP data was changed. Reconnect before another device session.')
                    return
                install_totp(t, record['image_uid'], unb64(record['totp_secret']))
                stage.write_bytes(canonical({'uid': record['image_uid'], 'state': 'complete'}))
                print('Hardware recovery code verified. Reconnect before customer sign in. FIDO2 was not changed.')
        finally: t.close()
        return
    if args.output.exists(): parser.error('Use a new output directory. Existing releases are preserved.')
    if args.command == 'recover':
        try: args.private_key = validate_recovery_files(args.record, args.private_key)
        except (OSError, ValueError) as error: parser.error(str(error))
        code = getpass.getpass('Current recovery code from the original key: ').strip()
        try: record = open_archive(args.record / 'recovery.json', args.private_key, code)
        except PermissionError: parser.error('Recovery code is invalid or expired. Obtain a fresh code. No BYO PIN was requested and no key provisioning was attempted.')
        # Restore the issuer before asking for a BYO PIN or allocating device slots.
        try: issuer = load_issuer(unb64(record['issuer_private']), record['issuer_algorithm'])
        except (ValueError, KeyError, TypeError) as error:
            parser.error('The saved manufacturer signing identity could not be loaded. No BYO PIN was requested and no key provisioning was attempted.')
        uid, payload = record['image_uid'], unb64(record['payload'])
        mac, hours = args.mac or record.get('mac'), record['hours']
        issuer_directory = args.record
    else:
        if args.hours <= 0: raise ValueError('Use a positive license duration')
        if args.payload.stat().st_size > 16 * 1024 * 1024: raise ValueError('Payload exceeds 16 MiB')
        uid, payload = secrets.token_hex(16), args.payload.read_bytes()
        mac, hours = args.mac, args.hours
        issuer_directory = args.manufacturer / uid
    if mac:
        from .host_binding import normalize_mac
        mac = normalize_mac(mac)
    print('Connect the licensed key. Only BYO signing and encryption slots are provisioned.')
    device = provision(args.port, getpass.getpass('Existing BYO PIN (one attempt, no default): ').encode(),
                       getattr(args, 'slot', None), record['issuer_algorithm'] if args.command == 'recover' else None)
    try:
        if args.command == 'recover':
            if (device.algorithm == 'ML-DSA-65') != (record['issuer_algorithm'] == 'ML-DSA-65'):
                raise ValueError('Recovery requires a key with the original signature profile')
        else:
            issuer = demo_issuer(issuer_directory, device.algorithm)
            save_archive(issuer_directory, {'image_uid': uid, 'payload': b64(payload), 'mac': mac, 'hours': hours,
                         'device_uid': device.info['uid'], 'issuer_algorithm': device.algorithm,
                         'issuer_private': b64(issuer.private_bytes_raw()), 'totp_secret': b64(secrets.token_bytes(20))})
        report = customer_release(payload, device, issuer, args.output, release='licensed-demo-1',
                                  deployment=uid, image_uid=uid, mac=mac, hours=hours)
        if args.command == 'recover':
            changed_device = record['device_uid'] != device.info['uid']
            record.update(device_uid=device.info['uid'], mac=mac)
            update_archive(args.record / 'recovery.json', args.private_key, record)
            if changed_device: (args.record / 'otp-stage.json').unlink(missing_ok=True)
        print(json.dumps(report, indent=2))
        print('Manufacturer record:', issuer_directory)
        print('Customer release:', args.output)
        print('Unplug and reconnect the key. Keep manufacturer records private.')
    finally: device.close()


if __name__ == '__main__': main()
