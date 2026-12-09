"""Initialize customer state from a signed image without USB access."""
import argparse
import json
import secrets
from pathlib import Path
from .builder import release_id
from .crypto import verify_record


def initialize(release_directory, runtime):
    release, runtime = Path(release_directory), Path(runtime)
    public = (release / 'vendor.pub').read_bytes()
    bundle = json.loads((release / 'release.ankhor').read_text())
    metadata = verify_record(bundle['manifest'], public, 'ankhor-release')['metadata']
    license_body = verify_record(json.loads((release / 'license.json').read_text()), public, 'ankhor-license')
    if metadata.get('simulated') is not False or not metadata.get('image_uid'):
        raise ValueError('Use a manufactured customer image, not an old simulation image')
    from .recovery import uid_bytes
    uid_bytes(metadata['image_uid'])
    if license_body['release_id'] != release_id(bundle): raise ValueError('License does not match the image')
    runtime.mkdir(parents=True, exist_ok=True)
    marker = runtime / 'image.json'
    if marker.exists() and json.loads(marker.read_text())['image_uid'] != metadata['image_uid']:
        raise ValueError('This folder belongs to another image UID. Use a separate customer folder.')
    for name in ('enrollment-token.txt', 'hardware-api-token.txt'):
        path = runtime / name
        if not path.exists():
            with path.open('x', encoding='ascii') as stream: stream.write(secrets.token_urlsafe(32))
        elif len(path.read_text().strip()) < 32: raise ValueError('Invalid local access token: ' + name)
    (runtime / 'hardware').mkdir(exist_ok=True)
    marker.write_text(json.dumps({'image_uid': metadata['image_uid'], 'release_id': release_id(bundle)}))
    return metadata['image_uid']


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--release-directory', required=True)
    parser.add_argument('--runtime', required=True)
    args = parser.parse_args()
    print('Customer image UID:', initialize(args.release_directory, args.runtime))
