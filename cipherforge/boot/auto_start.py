import os
import platform
from pathlib import Path


def get_autostart_instructions() -> dict:
    root = Path(__file__).resolve().parents[2]
    main_file = root / 'main.py'
    if platform.system() == 'Windows':
        startup = Path(os.getenv('APPDATA', '')) / 'Microsoft' / 'Windows' / 'Start Menu' / 'Programs' / 'Startup'
        return {
            'platform': 'Windows',
            'launcher': str(main_file),
            'startup_folder': str(startup),
            'notes': 'Create a shortcut to main.py or a packaged executable in the Startup folder for kiosk-style boot mode.',
        }
    return {
        'platform': 'Linux',
        'launcher': str(main_file),
        'systemd_unit_example': '/etc/systemd/system/cipherforge.service',
        'notes': 'Use a systemd unit or desktop autostart entry to launch CipherForge at boot in offline wipe environments.',
    }
