from __future__ import annotations

from config import TOKEN_ENCRYPTION_KEY
from cryptography.fernet import Fernet

_fernet = Fernet(
    TOKEN_ENCRYPTION_KEY.encode()
    if isinstance(TOKEN_ENCRYPTION_KEY, str)
    else TOKEN_ENCRYPTION_KEY
)


def encrypt_token(token: str) -> str:
    return _fernet.encrypt(token.encode()).decode()


def decrypt_token(enc: str) -> str:
    return _fernet.decrypt(enc.encode()).decode()
