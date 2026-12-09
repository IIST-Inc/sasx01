"""Manufacturer packaging for the customer demo. Never include private keys."""
import json
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from .agent import Agent
from .builder import build, issue_license
from .crypto import canonical, digest

DEMO_WARNING = 'DEMO ONLY. DO NOT USE IN PRODUCTION.'


def load_issuer(private_bytes, algorithm):
    """Restore the exact saved issuer identity using its declared profile."""
    if algorithm == 'ML-DSA-65':
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(private_bytes)
    if algorithm in ('P-256', 'Ed25519'):
        return ed25519.Ed25519PrivateKey.from_private_bytes(private_bytes)
    raise ValueError('Unknown manufacturer signature profile')


def demo_issuer(directory, algorithm='P-256'):
    """Create a unique local test issuer or reuse it without replacing its keys."""
    directory = Path(directory)
    if algorithm not in ('P-256', 'ML-DSA-65'): raise ValueError('Unknown manufacturer signature profile')
    if directory.exists():
        key = load_issuer((directory / 'vendor.key').read_bytes(), algorithm)
        if (directory / 'vendor.pub').read_bytes() != key.public_key().public_bytes_raw():
            raise ValueError('Issuer public key does not match its private key')
        return key
    directory.mkdir(parents=True)
    key = mldsa.MLDSA65PrivateKey.generate() if algorithm == 'ML-DSA-65' else ed25519.Ed25519PrivateKey.generate()
    (directory / 'vendor.key').write_bytes(key.private_bytes_raw())
    (directory / 'vendor.pub').write_bytes(key.public_key().public_bytes_raw())
    (directory / 'WARNING.txt').write_text(
        DEMO_WARNING + '\nThis is a local test signing identity. Keep vendor.key on the manufacturer machine.\n'
        'Never distribute this directory with the customer image.\n', encoding='utf-8')
    return key


def customer_release(payload, device, issuer, output, *, release, deployment, hours=24, image_uid=None, mac=None):
    if device.simulated:
        raise ValueError('The customer image requires a physical Ankhor key')
    output = Path(output)
    if output.exists():
        raise FileExistsError('Use a new output directory. Existing releases are never overwritten.')
    if type(hours) is not int or hours <= 0:
        raise ValueError('License hours must be a positive integer')
    bundle = build(payload, device, issuer, release=release, deployment=deployment, image_uid=image_uid, mac=mac)
    now = int(time.time())
    license_record = issue_license(bundle, issuer, not_before=now, expires_at=now + hours * 3600)
    from .host_binding import normalize_mac
    agent = Agent(device, issuer.public_key().public_bytes_raw(), bundle, license_record,
                  host_addresses={normalize_mac(mac)} if mac else None)
    if agent.unlock() != payload:
        raise ValueError('Hardware verification failed')
    report = agent.check_presence()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='manufacturer-', dir=output.parent) as staging:
        prepared = Path(staging) / 'release'
        prepared.mkdir()
        for name, data in {
            'release.ankhor': canonical(bundle),
            'license.json': canonical(license_record),
            'vendor.pub': issuer.public_key().public_bytes_raw(),
            'Dockerfile': b'FROM ankhor-runtime:0.1.0\nCOPY release.ankhor license.json vendor.pub /release/\n',
            '.dockerignore': b'**\n!Dockerfile\n!.dockerignore\n!release.ankhor\n!license.json\n!vendor.pub\n',
        }.items():
            (prepared / name).write_bytes(data)
        (prepared / 'README.txt').write_text(
            DEMO_WARNING + '\nThis release requires the original licensed Ankhor key and its existing BYO PIN.\n'
            'There is no default password. Customer enrollment uses FIDO2.\n'
            'Reset demo cannot authorize another key. Root can patch checks and capture plaintext.\n'
            'Expiry uses the host clock. This example does not enforce concurrent seat limits or prevent key relaying.\n',
            encoding='utf-8')
        (prepared / 'binding.json').write_bytes(canonical({**report, 'demo_only': True,
                                                        'payload_sha256': digest(payload).hex()}))
        prepared.rename(output)
    return report
