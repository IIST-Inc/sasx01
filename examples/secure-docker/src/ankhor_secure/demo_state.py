"""Local release state shared with the desktop bridge, independent of USB."""
import secrets
from pathlib import Path


class DemoState:
    def __init__(self, directory):
        self.directory = Path(directory)

    def generation(self):
        try:
            return (self.directory / 'generation').read_text(encoding='ascii')
        except FileNotFoundError:
            return 'initial'

    def clear(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        pending = self.directory / ('generation.' + secrets.token_hex(8) + '.tmp')
        try:
            pending.write_text(secrets.token_hex(32), encoding='ascii')
            pending.replace(self.directory / 'generation')
        finally:
            pending.unlink(missing_ok=True)
        for name in ('hardware.ankhor', 'hardware-license.json'):
            (self.directory / name).unlink(missing_ok=True)
