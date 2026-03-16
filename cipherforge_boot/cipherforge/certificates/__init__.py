from pathlib import Path
from pkgutil import extend_path

__path__ = extend_path(__path__, __name__)
_root = Path(__file__).resolve().parents[3] / 'cipherforge' / 'certificates'
if str(_root) not in __path__:
    __path__.append(str(_root))
