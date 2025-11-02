"""
File management module.
Handles reading and writing of keys and encrypted messages.
"""

from pathlib import Path
from .. import config


class FileManager:
    """Manages file operations for keys and encrypted data."""

    @staticmethod
    def ensure_directory_exists(directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def save_keys(
        private_key: bytes,
        public_key: bytes,
        directory: Path,
        key_name: str,
        key_format: str = "PEM"
    ) -> tuple[Path, Path]:
        FileManager.ensure_directory_exists(directory)
        if key_format == "OpenSSH":
            private_ext = config.OPENSSH_PRIVATE_EXT if config.OPENSSH_PRIVATE_EXT else ""
            public_ext = config.OPENSSH_PUBLIC_EXT
        elif key_format == "PGP":
            private_ext = config.PGP_PRIVATE_EXT
            public_ext = config.PGP_PUBLIC_EXT
        else:
            private_ext = config.PRIVATE_KEY_EXT
            public_ext = config.PUBLIC_KEY_EXT
        private_key_path = directory / f"{key_name}{private_ext}"
        public_key_path = directory / f"{key_name}{public_ext}"
        with open(private_key_path, 'wb') as f:
            f.write(private_key)
        with open(public_key_path, 'wb') as f:
            f.write(public_key)
        return private_key_path, public_key_path

    @staticmethod
    def load_key_from_file(file_path: Path) -> bytes:
        if not file_path.exists():
            raise FileNotFoundError(f"Key file not found: {file_path}")
        with open(file_path, 'rb') as f:
            return f.read()

    @staticmethod
    def save_encrypted_message(encrypted_message: str, file_path: Path) -> Path:
        FileManager.ensure_directory_exists(file_path.parent)
        with open(file_path, 'w', encoding=config.ENCODING) as f:
            f.write(encrypted_message)
        return file_path

    @staticmethod
    def load_encrypted_message(file_path: Path) -> str:
        if not file_path.exists():
            raise FileNotFoundError(f"Encrypted message file not found: {file_path}")
        with open(file_path, 'r', encoding=config.ENCODING) as f:
            return f.read().strip()

    @staticmethod
    def list_keys_in_directory(directory: Path) -> dict:
        if not directory.exists():
            return {}
        keys = {}
        # PEM pairs
        for private_key_file in directory.glob(f"*{config.PRIVATE_KEY_EXT}"):
            key_name = private_key_file.stem
            public_key_file = directory / f"{key_name}{config.PUBLIC_KEY_EXT}"
            if public_key_file.exists():
                keys[key_name] = {"private": private_key_file, "public": public_key_file}
        # PGP pairs
        for private_key_file in directory.glob(f"*{config.PGP_PRIVATE_EXT}"):
            key_name = private_key_file.name.replace(config.PGP_PRIVATE_EXT, "")
            public_key_file = directory / f"{key_name}{config.PGP_PUBLIC_EXT}"
            if public_key_file.exists():
                keys[key_name] = {"private": private_key_file, "public": public_key_file}
        return keys

    @staticmethod
    def detect_key_format(key_data: bytes) -> str | None:
        try:
            decoded = key_data.decode('utf-8').strip()
            if decoded.startswith('-----BEGIN') and '-----END' in decoded:
                # PGP armored blocks
                if 'BEGIN PGP ' in decoded:
                    return "PGP"
                return "PEM"
            if decoded.startswith(('ssh-rsa ', 'ssh-ed25519 ', 'ecdsa-sha2-')):
                return "OpenSSH"
            if 'OPENSSH PRIVATE KEY' in decoded:
                return "OpenSSH"
            if decoded.startswith('-----BEGIN PGP '):
                return "PGP"
            return None
        except:
            return None

    @staticmethod
    def validate_key_format(key_data: bytes) -> bool:
        return FileManager.detect_key_format(key_data) is not None


