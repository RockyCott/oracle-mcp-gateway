from __future__ import annotations

from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from oracle_mcp.domain.errors import OracleMCPError


@dataclass(frozen=True, slots=True)
class EncryptedValue:
    key_id: str
    ciphertext: str


class CredentialCipher:
    """Versioned authenticated encryption with current-key-first rotation."""

    def __init__(self, encoded_keys: str) -> None:
        keys: list[tuple[str, Fernet]] = []
        for entry in encoded_keys.split(","):
            if not entry.strip():
                continue
            key_id, separator, value = entry.strip().partition(":")
            if not separator or not key_id or not value:
                raise ValueError("encryption keys must use key-id:fernet-key entries")
            keys.append((key_id, Fernet(value.encode("ascii"))))
        if not keys:
            raise ValueError("at least one encryption key is required")
        if len({key_id for key_id, _ in keys}) != len(keys):
            raise ValueError("encryption key identifiers must be unique")
        self._keys = dict(keys)
        self._current_id = keys[0][0]
        self._multi = MultiFernet([fernet for _, fernet in keys])

    @property
    def current_id(self) -> str:
        return self._current_id

    def encrypt(self, plaintext: str) -> EncryptedValue:
        token = self._keys[self._current_id].encrypt(plaintext.encode("utf-8"))
        return EncryptedValue(self._current_id, token.decode("ascii"))

    def decrypt(self, value: EncryptedValue) -> str:
        try:
            key = self._keys[value.key_id]
            return key.decrypt(value.ciphertext.encode("ascii")).decode("utf-8")
        except (KeyError, InvalidToken, UnicodeDecodeError) as exc:
            raise OracleMCPError(
                "CREDENTIAL_DECRYPTION_FAILED",
                "Stored Oracle credential cannot be decrypted.",
                status_code=503,
            ) from exc

    def rotate(self, value: EncryptedValue) -> EncryptedValue:
        plaintext = self.decrypt(value)
        return self.encrypt(plaintext)
