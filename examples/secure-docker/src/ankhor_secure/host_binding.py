"""Optional legacy MAC restriction, evaluated on the host bridge."""
import os
import re
import subprocess
from pathlib import Path


def normalize_mac(value):
    compact = value.replace(':', '').replace('-', '').lower()
    if not re.fullmatch(r'[0-9a-f]{12}', compact) or compact == '000000000000':
        raise ValueError('Expected a nonzero MAC address with six hexadecimal pairs')
    return ':'.join(compact[i:i+2] for i in range(0, 12, 2))


def host_macs():
    if os.name == 'nt':
        result = subprocess.run(['getmac', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                                check=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
        values = re.findall(r'(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}', result.stdout)
    else:
        values = [p.read_text().strip() for p in Path('/sys/class/net').glob('*/address')]
    return {normalize_mac(value) for value in values if value.replace(':', '').replace('-', '') != '000000000000'}
