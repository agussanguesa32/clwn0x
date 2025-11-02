"""
Configuration constants for the CLWN0x tool.
"""

from pathlib import Path

# Supported encryption algorithms
ALGORITHMS = {
    "1": {"name": "RSA-2048", "description": "RSA 2048-bit (Recommended for general use)", "key_size": 2048, "type": "RSA"},
    "2": {"name": "RSA-4096", "description": "RSA 4096-bit (Maximum security)", "key_size": 4096, "type": "RSA"},
    "3": {"name": "Ed25519", "description": "Ed25519 (Modern, fast, secure elliptic curve)", "type": "Ed25519"},
    "4": {"name": "ECDSA-P256", "description": "ECDSA P-256 (NIST standard elliptic curve)", "curve": "secp256r1", "type": "ECDSA"},
    "5": {"name": "ECDSA-P384", "description": "ECDSA P-384 (High-security elliptic curve)", "curve": "secp384r1", "type": "ECDSA"},
    "6": {"name": "PGP RSA-4096", "description": "OpenPGP RSA 4096-bit (armored, encrypt/sign)", "key_size": 4096, "type": "PGP"}
}

# Project root (repo): src/clwn0x/config.py -> parents[2]
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_KEYS_DIR = PROJECT_ROOT / "keys"

# Key formats
KEY_FORMATS = {
    "1": {"name": "PEM", "description": "PEM - Universal format (OpenSSL, browsers, apps)", "value": "PEM"},
    "2": {"name": "OpenSSH", "description": "OpenSSH - Standard SSH format (GitHub, servers)", "value": "OpenSSH"},
    "3": {"name": "PGP", "description": "PGP - ASCII armored (GnuPG, OpenPGP)", "value": "PGP"}
}

# File extensions
PRIVATE_KEY_EXT = ".pem"
PUBLIC_KEY_EXT = ".pub"
OPENSSH_PRIVATE_EXT = ""
OPENSSH_PUBLIC_EXT = ".pub"

# PGP extensions
PGP_PRIVATE_EXT = ".priv.asc"
PGP_PUBLIC_EXT = ".pub.asc"

# Encoding
ENCODING = "utf-8"

# UI Colors
COLOR_PRIMARY = "cyan"
COLOR_SUCCESS = "green"
COLOR_ERROR = "red"
COLOR_WARNING = "yellow"
COLOR_INFO = "blue"


