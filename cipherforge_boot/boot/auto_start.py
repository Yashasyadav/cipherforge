import os
from pathlib import Path


SYSTEMD_TEMPLATE = """[Unit]
Description=CipherForge Boot Console
After=graphical.target

[Service]
Type=simple
WorkingDirectory={working_directory}
ExecStart=/usr/bin/env bash {launcher_script}
Restart=on-failure
User=root
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=graphical.target
"""

DESKTOP_TEMPLATE = """[Desktop Entry]
Type=Application
Name=CipherForge Boot Console
Exec={launcher_script}
X-GNOME-Autostart-enabled=true
Terminal=false
"""


def generate_systemd_service(root: str | None = None) -> str:
    base = Path(root) if root else Path(__file__).resolve().parents[1]
    script = base / 'start_cipherforge.sh'
    return SYSTEMD_TEMPLATE.format(working_directory=base, launcher_script=script)


def generate_desktop_entry(root: str | None = None) -> str:
    base = Path(root) if root else Path(__file__).resolve().parents[1]
    script = base / 'start_cipherforge.sh'
    return DESKTOP_TEMPLATE.format(launcher_script=script)


def write_autostart_files(output_dir: str | None = None) -> dict:
    base = Path(output_dir) if output_dir else Path(__file__).resolve().parents[1] / 'generated_autostart'
    base.mkdir(parents=True, exist_ok=True)
    service_file = base / 'cipherforge-boot.service'
    desktop_file = base / 'cipherforge-boot.desktop'
    service_file.write_text(generate_systemd_service(), encoding='utf-8')
    desktop_file.write_text(generate_desktop_entry(), encoding='utf-8')
    return {
        'systemd_service': str(service_file),
        'desktop_entry': str(desktop_file),
    }


def get_boot_preparation_steps() -> list[str]:
    return [
        'Prepare a Linux live image with Python 3, Tk support, and offline package wheels.',
        'Copy the cipherforge_boot and cipherforge directories onto the bootable USB image.',
        'Install dependencies from requirements.txt into the offline image before sealing the USB.',
        'Place start_cipherforge.sh in the image and mark it executable.',
        'Install the generated systemd service or desktop autostart file so CipherForge launches on boot.',
        'Test on both UEFI and legacy BIOS hardware with representative SSD, HDD, NVMe, and Android devices.',
    ]
