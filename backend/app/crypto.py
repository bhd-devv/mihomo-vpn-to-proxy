import base64
import hashlib
import json
import secrets
import string

from cryptography.fernet import Fernet, InvalidToken


class Cipher:
    """Symmetric encryption for secrets at rest, keyed from SECRET_KEY."""

    def __init__(self, secret_key: str) -> None:
        digest = hashlib.sha256(b"vpn-proxy-at-rest:" + secret_key.encode()).digest()
        self._fernet = Fernet(base64.urlsafe_b64encode(digest))

    def encrypt(self, value: str) -> str:
        return self._fernet.encrypt(value.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken:
            raise ValueError("Stored secret cannot be decrypted (SECRET_KEY changed?)") from None

    def encrypt_json(self, value: dict[str, object]) -> str:
        return self.encrypt(json.dumps(value, sort_keys=True, separators=(",", ":")))

    def decrypt_json(self, token: str) -> dict[str, object]:
        return json.loads(self.decrypt(token))


_ALPHABET = string.ascii_letters + string.digits


def random_token(length: int) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))
