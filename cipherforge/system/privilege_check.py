import ctypes
import os
import platform


def is_admin_or_root() -> bool:
    try:
        if platform.system() == "Windows":
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return os.geteuid() == 0
    except AttributeError:
        return False

