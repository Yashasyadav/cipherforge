from typing import Any, Dict

from cipherforge.certificates.certificate_generator import CertificateGenerator
from cipherforge.core.android_wipe import AndroidWipeEngine
from cipherforge.core.disk_wipe_engine import DiskWipeEngine
from cipherforge.core.secure_delete import SecureDeleteService


def initialize_services() -> Dict[str, Any]:
    return {
        "certificate_generator": CertificateGenerator(),
        "android_wipe": AndroidWipeEngine(),
        "disk_wipe_engine_cls": DiskWipeEngine,
        "secure_delete_service_cls": SecureDeleteService,
    }


def create_application():
    from cipherforge.ui.main_window import SecureWipeApp

    services = initialize_services()
    return SecureWipeApp(services=services)


def main() -> None:
    app = create_application()
    app.mainloop()


if __name__ == "__main__":
    main()
