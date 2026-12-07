"""Module entry point used by the Windows start script (one tracked Python process)."""
from .cli import cdc_main

if __name__ == '__main__':
    cdc_main()
