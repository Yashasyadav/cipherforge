from typing import Optional, Tuple

from cryptography.fernet import Fernet


def encrypt_bytes(data: bytes, key: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    active_key = key or Fernet.generate_key()
    token = Fernet(active_key).encrypt(data)
    return token, active_key


def encrypt_file_in_place(path: str) -> bytes:
    with open(path, "rb+") as handle:
        plaintext = handle.read()
        ciphertext, key = encrypt_bytes(plaintext)
        handle.seek(0)
        handle.write(ciphertext)
        handle.truncate()

    plaintext = b"\x00" * len(plaintext)
    del plaintext
    return key

