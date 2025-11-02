"""
Cryptographic operations module.
Handles encryption and decryption of messages.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, ed25519, ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import base64
import os
from typing import Optional

try:
    import pgpy
except Exception:
    pgpy = None


class CryptoOperations:
    """Handles encryption and decryption operations."""

    @staticmethod
    def encrypt_rsa(message: str, public_key) -> str:
        message_bytes = message.encode('utf-8')
        aes_key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(aes_key)
        nonce = os.urandom(12)
        encrypted_message = aesgcm.encrypt(nonce, message_bytes, None)
        encrypted_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        combined = len(encrypted_key).to_bytes(4, 'big') + encrypted_key + nonce + encrypted_message
        return base64.b64encode(combined).decode('utf-8')

    @staticmethod
    def decrypt_rsa(encrypted_message: str, private_key) -> str:
        combined = base64.b64decode(encrypted_message)
        key_length = int.from_bytes(combined[:4], 'big')
        encrypted_key = combined[4:4+key_length]
        nonce = combined[4+key_length:4+key_length+12]
        encrypted_data = combined[4+key_length+12:]
        aes_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        aesgcm = AESGCM(aes_key)
        decrypted_message = aesgcm.decrypt(nonce, encrypted_data, None)
        return decrypted_message.decode('utf-8')

    @staticmethod
    def encrypt_ec(message: str, public_key) -> str:
        message_bytes = message.encode('utf-8')
        curve = public_key.curve if hasattr(public_key, 'curve') else ec.SECP256R1()
        ephemeral_private_key = ec.generate_private_key(curve, default_backend())
        ephemeral_public_key = ephemeral_private_key.public_key()
        shared_key = ephemeral_private_key.exchange(ec.ECDH(), public_key)
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        derived_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'encryption', backend=default_backend()).derive(shared_key)
        aesgcm = AESGCM(derived_key)
        nonce = os.urandom(12)
        encrypted_message = aesgcm.encrypt(nonce, message_bytes, None)
        from cryptography.hazmat.primitives import serialization
        ephemeral_public_bytes = ephemeral_public_key.public_bytes(encoding=serialization.Encoding.X962, format=serialization.PublicFormat.UncompressedPoint)
        combined = len(ephemeral_public_bytes).to_bytes(2, 'big') + ephemeral_public_bytes + nonce + encrypted_message
        return base64.b64encode(combined).decode('utf-8')

    @staticmethod
    def decrypt_ec(encrypted_message: str, private_key) -> str:
        from cryptography.hazmat.primitives import serialization
        combined = base64.b64decode(encrypted_message)
        ephemeral_key_length = int.from_bytes(combined[:2], 'big')
        ephemeral_public_bytes = combined[2:2+ephemeral_key_length]
        nonce = combined[2+ephemeral_key_length:2+ephemeral_key_length+12]
        encrypted_data = combined[2+ephemeral_key_length+12:]
        ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(private_key.curve, ephemeral_public_bytes)
        shared_key = private_key.exchange(ec.ECDH(), ephemeral_public_key)
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        derived_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'encryption', backend=default_backend()).derive(shared_key)
        aesgcm = AESGCM(derived_key)
        decrypted_message = aesgcm.decrypt(nonce, encrypted_data, None)
        return decrypted_message.decode('utf-8')

    @staticmethod
    def encrypt_message(message: str, public_key) -> str:
        if isinstance(public_key, rsa.RSAPublicKey):
            return CryptoOperations.encrypt_rsa(message, public_key)
        elif isinstance(public_key, (ec.EllipticCurvePublicKey,)):
            return CryptoOperations.encrypt_ec(message, public_key)
        elif isinstance(public_key, ed25519.Ed25519PublicKey):
            raise ValueError("Ed25519 keys are designed for signing, not encryption. Use RSA or ECDSA keys for encryption.")
        else:
            raise ValueError(f"Unsupported key type: {type(public_key)}")

    @staticmethod
    def decrypt_message(encrypted_message: str, private_key) -> str:
        if isinstance(private_key, rsa.RSAPrivateKey):
            return CryptoOperations.decrypt_rsa(encrypted_message, private_key)
        elif isinstance(private_key, (ec.EllipticCurvePrivateKey,)):
            return CryptoOperations.decrypt_ec(encrypted_message, private_key)
        elif isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise ValueError("Ed25519 keys are designed for signing, not encryption. Use RSA or ECDSA keys for encryption.")
        else:
            raise ValueError(f"Unsupported key type: {type(private_key)}")

    # ----------------- PGP SUPPORT -----------------
    @staticmethod
    def pgp_available() -> bool:
        return pgpy is not None

    @staticmethod
    def encrypt_pgp(message: str, key_text: str) -> str:
        if not CryptoOperations.pgp_available():
            raise ValueError("PGP support requires 'pgpy' package. Add it to requirements and install it.")
        pub_or_priv, _ = pgpy.PGPKey.from_blob(key_text)
        if not pub_or_priv.is_public:
            # derive public part if a private key was provided
            pubkey = pub_or_priv.pubkey
        else:
            pubkey = pub_or_priv
        msg = pgpy.PGPMessage.new(message)
        enc = pubkey.encrypt(msg)
        return str(enc)

    @staticmethod
    def decrypt_pgp(armored_message: str, key_text: str, passphrase: Optional[str] = None) -> str:
        if not CryptoOperations.pgp_available():
            raise ValueError("PGP support requires 'pgpy' package. Add it to requirements and install it.")
        priv, _ = pgpy.PGPKey.from_blob(key_text)
        if priv.is_public:
            raise ValueError("A PGP private key is required to decrypt.")
        msg = pgpy.PGPMessage.from_blob(armored_message)
        if priv.is_protected and not passphrase:
            raise ValueError("This PGP private key is passphrase-protected. Please provide the passphrase.")
        if passphrase:
            with priv.unlock(passphrase):
                dec = priv.decrypt(msg)
        else:
            dec = priv.decrypt(msg)
        return dec.message


