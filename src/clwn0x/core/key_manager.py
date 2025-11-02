"""
Key generation and management module.
Handles generation of various cryptographic key pairs.
"""

from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from typing import Tuple, Dict, Any, Optional

try:
    import pgpy
    from pgpy.constants import PubKeyAlgorithm, KeyFlags, HashAlgorithm, SymmetricKeyAlgorithm, CompressionAlgorithm
except Exception:
    pgpy = None


class KeyManager:
    """Manages cryptographic key generation and serialization."""

    @staticmethod
    def generate_rsa_keys(key_size: int = 2048) -> Tuple[bytes, bytes]:
        """
        Generate RSA key pair.

        Args:
            key_size: Size of the RSA key (2048 or 4096)

        Returns:
            Tuple of (private_key_pem, public_key_pem)
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return private_pem, public_pem

    @staticmethod
    def generate_ed25519_keys() -> Tuple[bytes, bytes]:
        """
        Generate Ed25519 key pair.

        Returns:
            Tuple of (private_key_pem, public_key_pem)
        """
        private_key = ed25519.Ed25519PrivateKey.generate()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return private_pem, public_pem

    @staticmethod
    def generate_ecdsa_keys(curve_name: str = "secp256r1") -> Tuple[bytes, bytes]:
        """
        Generate ECDSA key pair.

        Args:
            curve_name: Name of the elliptic curve (secp256r1 or secp384r1)

        Returns:
            Tuple of (private_key_pem, public_key_pem)
        """
        if curve_name == "secp256r1":
            curve = ec.SECP256R1()
        elif curve_name == "secp384r1":
            curve = ec.SECP384R1()
        else:
            raise ValueError(f"Unsupported curve: {curve_name}")

        private_key = ec.generate_private_key(curve, default_backend())

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return private_pem, public_pem

    @staticmethod
    def serialize_keys_in_format(private_key, public_key, key_format: str, password: Optional[str] = None) -> Tuple[bytes, bytes]:
        """
        Serialize keys in the specified format.

        Args:
            private_key: Private key object
            public_key: Public key object
            key_format: Format to serialize to ("PEM" or "OpenSSH")

        Returns:
            Tuple of (private_key_bytes, public_key_bytes)
        """
        if key_format == "OpenSSH":
            enc = serialization.NoEncryption() if not password else serialization.BestAvailableEncryption(password.encode("utf-8"))
            private_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=enc
            )
            public_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.OpenSSH,
                format=serialization.PublicFormat.OpenSSH
            )
            return private_bytes, public_bytes
        else:
            enc = serialization.NoEncryption() if not password else serialization.BestAvailableEncryption(password.encode("utf-8"))
            private_bytes = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=enc
            )
            public_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            return private_bytes, public_bytes

    @staticmethod
    def generate_keys(algorithm_config: Dict[str, Any], key_format: str = "PEM", password: Optional[str] = None) -> Tuple[bytes, bytes]:
        """
        Generate key pair based on algorithm configuration.

        Args:
            algorithm_config: Configuration dictionary from config.ALGORITHMS
            key_format: Format to serialize keys ("PEM" or "OpenSSH")

        Returns:
            Tuple of (private_key_bytes, public_key_bytes)
        """
        algo_type = algorithm_config["type"]

        if algo_type == "PGP":
            if pgpy is None:
                raise ValueError("PGP support requires 'pgpy' package. Install it to generate PGP keys.")
            key_size = algorithm_config.get("key_size", 4096)
            key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, key_size)
            uid = pgpy.PGPUID.new("CLWN0x", comment="Generated by CLWN0x", email="user@local")
            key.add_uid(
                uid,
                usage={KeyFlags.Sign, KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage},
                hashes=[HashAlgorithm.SHA256],
                ciphers=[SymmetricKeyAlgorithm.AES256],
                compression=[CompressionAlgorithm.ZLIB]
            )
            if password:
                key.protect(password, SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)
            pub = key.pubkey
            private_armored = bytes(str(key), encoding="utf-8")
            public_armored = bytes(str(pub), encoding="utf-8")
            return private_armored, public_armored

        if algo_type == "RSA":
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=algorithm_config["key_size"],
                backend=default_backend()
            )
        elif algo_type == "Ed25519":
            private_key = ed25519.Ed25519PrivateKey.generate()
        elif algo_type == "ECDSA":
            curve_name = algorithm_config["curve"]
            if curve_name == "secp256r1":
                curve = ec.SECP256R1()
            elif curve_name == "secp384r1":
                curve = ec.SECP384R1()
            else:
                raise ValueError(f"Unsupported curve: {curve_name}")
            private_key = ec.generate_private_key(curve, default_backend())
        else:
            raise ValueError(f"Unsupported algorithm type: {algo_type}")

        public_key = private_key.public_key()
        return KeyManager.serialize_keys_in_format(private_key, public_key, key_format, password=password)

    @staticmethod
    def is_key_encrypted(key_data: bytes) -> bool:
        """Check if a private key is encrypted (password-protected)."""
        try:
            decoded = key_data.decode('utf-8')
            if 'ENCRYPTED' in decoded:
                return True
            try:
                KeyManager.load_private_key(key_data, password=None)
                return False
            except TypeError:
                return False
            except Exception as e:
                error_msg = str(e).lower()
                if 'password' in error_msg or 'passphrase' in error_msg or 'encrypted' in error_msg:
                    return True
                return False
        except:
            return False

    @staticmethod
    def load_private_key(key_data: bytes, password: Optional[str] = None):
        """Load a private key from PEM or OpenSSH format."""
        password_bytes = password.encode('utf-8') if password else None
        try:
            return serialization.load_pem_private_key(key_data, password=password_bytes, backend=default_backend())
        except TypeError as e:
            if password is None:
                raise ValueError("Key is password-protected. Please provide a password.")
            raise ValueError(f"Incorrect password or invalid key format: {str(e)}")
        except ValueError as e:
            error_msg = str(e).lower()
            if 'password' in error_msg or 'could not deserialize' in error_msg:
                if password is None:
                    raise ValueError("Key is password-protected. Please provide a password.")
                else:
                    raise ValueError("Incorrect password.")
            try:
                return serialization.load_ssh_private_key(key_data, password=password_bytes, backend=default_backend())
            except TypeError as e:
                if password is None:
                    raise ValueError("Key is password-protected. Please provide a password.")
                raise ValueError(f"Incorrect password or invalid key format: {str(e)}")
            except Exception as e:
                error_msg = str(e).lower()
                if 'bcrypt' in error_msg:
                    raise ValueError("Missing required dependency 'bcrypt' for OpenSSH keys with passphrase.\nInstall it with: pip install bcrypt")
                if 'password' in error_msg:
                    if password is None:
                        raise ValueError("Key is password-protected. Please provide a password.")
                    else:
                        raise ValueError("Incorrect password.")
                raise ValueError(f"Unable to load private key: {str(e)}")

    @staticmethod
    def load_public_key(key_data: bytes):
        """Load a public key from PEM or OpenSSH format."""
        try:
            return serialization.load_pem_public_key(key_data, backend=default_backend())
        except ValueError:
            try:
                return serialization.load_ssh_public_key(key_data, backend=default_backend())
            except Exception as e:
                raise ValueError(f"Unable to load public key. Format not recognized: {str(e)}")


