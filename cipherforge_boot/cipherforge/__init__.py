from pathlib import Path
from pkgutil import extend_path

__path__ = extend_path(__path__, __name__)
_root_cipherforge = Path(__file__).resolve().parents[2] / 'cipherforge'
if str(_root_cipherforge) not in __path__:
    __path__.append(str(_root_cipherforge))
