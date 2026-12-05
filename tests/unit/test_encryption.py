from cryptography.fernet import Fernet

from oracle_mcp.infrastructure.encryption import CredentialCipher


def test_cipher_round_trip_and_rotation() -> None:
    old = Fernet.generate_key().decode()
    original = CredentialCipher(f"old:{old}").encrypt("not-a-real-password")
    new = Fernet.generate_key().decode()
    rotating = CredentialCipher(f"new:{new},old:{old}")

    assert rotating.decrypt(original) == "not-a-real-password"
    rotated = rotating.rotate(original)
    assert rotated.key_id == "new"
    assert rotating.decrypt(rotated) == "not-a-real-password"
