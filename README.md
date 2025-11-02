# 🔐 CLWN0x - Cryptography Tool (GUI)

Modern desktop app (Python + Flet) to generate key pairs, encrypt and decrypt messages, and manage keys. Cross‑platform: Windows and Linux.

## ✨ Features

- Key generation: RSA‑2048, RSA‑4096, Ed25519 (signing only), ECDSA P‑256, ECDSA P‑384, and OpenPGP (PGP RSA‑4096)
- Formats: PEM, OpenSSH, PGP (ASCII armored)
- Encryption/Decryption:
  - Hybrid crypto (RSA/ECDH + AES‑256‑GCM)
  - PGP encryption/decryption (armored)
  - Base64 output for easy transport
- Modern GUI (Flet): dark/light theme, progress indicators, file pickers
- Keys from file or pasted text, passphrase support, saved keys list with quick copy

## 📦 Requirements

- Python 3.10+
- pip
- Linux only: clipboard helper (`xclip` or `xsel`) for pyperclip

## ▶️ Quickstart (Windows & Linux)

Create a virtual environment and install dependencies.

```bash
# 1) Clone the repository
git clone https://github.com/agussanguesa32/clwn0x && cd clwn0x

# 2) Create and activate a virtual env
python -m venv venv
# Windows PowerShell
./venv/Scripts/Activate
# Linux / macOS (bash/zsh)
source venv/bin/activate

# 3) Install deps
pip install -r requirements.txt

# 4) Run the app (same command on Windows/Linux)
python -m clwn0x
```

Optional alternative entry (if needed):

```bash
python app.py
```

## 🧭 How to Use

- Generate Keys: choose algorithm and format, optional passphrase, destination folder, then “Generate Keys”.
- Encrypt: provide a public key (or a private key to derive the public), paste or select from file, type your message, “Encrypt Message”.
- Decrypt: provide the private key (text or file), paste the ciphertext, “Decrypt Message”.
- My Keys: list of saved keys with compact previews and Copy buttons.

Supported algorithms and formats:

- RSA‑2048 / RSA‑4096 (PEM, OpenSSH, PGP)
- ECDSA P‑256 / P‑384 (PEM)
- Ed25519 (signing only, not for encryption)
- PGP RSA‑4096 (armored public/private keys, PGP messages)

## 🧰 Capabilities

- Automatic detection of key/message types (PEM/OpenSSH/PGP)
- Passphrase‑protected keys (PEM/OpenSSH/PGP)
- Hybrid encryption (RSA‑OAEP or ECIES + AES‑GCM)
- PGP encryption/decryption using `pgpy`

## 🖼️ Screenshots

![Generate keys](screenshots/flet_4jCf8A5Rpk.png)

![Encrypt](screenshots/flet_4LF9iNJImo.png)

![Decrypt / Keys](screenshots/flet_fcvLpdSGG4.png)

## 🗂 Project Structure

```
CLWN0x/
├── src/
│   └── clwn0x/
│       ├── __main__.py           # python -m clwn0x
│       ├── gui.py                # Flet GUI
│       ├── config.py             # Constants & formats
│       └── core/
│           ├── key_manager.py    # Key generation & serialization
│           ├── crypto_operations.py # Crypto (hybrid + PGP)
│           └── file_manager.py   # File IO & detection helpers
├── app.py
├── requirements.txt
└── README.md
```

## 🔒 Notes on Security

- Never share your private key; back it up securely.
- On Linux, restrict private key permissions:

```bash
chmod 600 private_key.pem
```

- Prefer RSA‑4096 or ECDSA P‑384 for high‑sensitivity data.

## 🧪 Tips & Troubleshooting

- Ed25519 is for signatures only; use RSA/ECDSA/PGP to encrypt.
- If clipboard copy doesn’t work on Linux, install `xclip` or `xsel`.
- If OpenSSH passphrase errors appear, ensure `bcrypt` is installed (already in requirements).

## 📚 Dependencies

- cryptography, flet, pyperclip, bcrypt, pgpy

## 📄 License

MIT

## 🙌 Contributing

Issues and PRs are welcome. Please propose improvements and bug fixes.

## ⚠️ Disclaimer

This tool is for educational and personal use. For production‑grade sensitive data, seek a professional security review.
