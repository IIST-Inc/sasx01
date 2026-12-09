"""Customer packaging shared by Windows and Linux manufacturers."""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def export(release, image, root):
    release, root = Path(release).resolve(), Path(root).resolve()
    # Only the encrypted release context is sent to this Docker build.
    for name in ('release.ankhor', 'license.json', 'vendor.pub', 'Dockerfile', '.dockerignore'):
        if not (release / name).is_file(): raise ValueError('Incomplete customer release: ' + name)
    def run(*args): subprocess.run(list(args), cwd=root, check=True)
    run('docker', 'build', '-t', image, str(release))
    files = ['Start-Demo.ps1', 'Stop-Demo.ps1', 'Setup-Environment.ps1', 'compose.customer.yaml',
             'Start-Demo.sh', 'Stop-Demo.sh', 'Setup-Environment.sh', 'linux-common.sh',
             'compose.customer.linux.yaml', 'requirements.lock', 'LICENSE', 'THIRD-PARTY.md',
             'QUICKSTART-CUSTOMER-WINDOWS.md', 'QUICKSTART-CUSTOMER-LINUX.md']
    for name in files: shutil.copyfile(root / name, release / name)
    for name in ('CUSTOMER-SETUP.md', 'LINUX-SETUP.md'):
        shutil.copyfile(root / 'docs' / name, release / name)
    windows, linux = release / 'tools/wheels', release / 'tools/wheels-linux'
    for directory in (windows, linux):
        directory.mkdir(parents=True, exist_ok=True)
        for old in directory.glob('ankhor_secure_docker-*.whl'): old.unlink()
    run(sys.executable, '-m', 'pip', 'wheel', '--no-deps', '--wheel-dir', str(windows), str(root))
    wheel, = windows.glob('ankhor_secure_docker-*.whl')
    shutil.copyfile(wheel, linux / wheel.name)
    for directory, platforms in ((windows, ['win_amd64']),
                                 (linux, ['manylinux2014_x86_64', 'manylinux_2_28_x86_64', 'manylinux_2_34_x86_64'])):
        options = [option for platform in platforms for option in ('--platform', platform)]
        run(sys.executable, '-m', 'pip', 'download', '--only-binary=:all:', '--python-version', '312',
            '--implementation', 'cp', '--abi', 'cp312', *options, '--dest', str(directory), '-r', 'requirements.lock')
    run('docker', 'save', '--output', str(release / 'customer-image.tar'), image)
    (release / '.env').write_text('ANKHOR_CUSTOMER_IMAGE=' + image + '\n', encoding='ascii')
    print('Customer folder ready:', release)
    print('Windows and Linux x86_64 offline wheels included. Send only this folder and the licensed key.')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--release', required=True)
    p.add_argument('--image', default='ankhor-delivery:licensed')
    args = p.parse_args()
    export(args.release, args.image, Path.cwd())
