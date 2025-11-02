"""
Modern GUI for Cryptography Tool using Flet.
"""

import flet as ft
import binascii
from cryptography.exceptions import InvalidTag
from pathlib import Path
import pyperclip
import re
import threading
from . import config
from .core.key_manager import KeyManager
from .core.crypto_operations import CryptoOperations
from .core.file_manager import FileManager


class CryptoGUI:
    """Modern GUI application for cryptography operations."""

    def __init__(self, page: ft.Page):
        self.page = page
        self.key_manager = KeyManager()
        self.crypto_ops = CryptoOperations()
        self.file_manager = FileManager()

        self.page.title = "CLWN0x"
        self.page.window_width = 520
        self.page.window_height = 760
        self.page.window_min_width = 480
        self.page.window_min_height = 640
        self.page.window_maximized = True
        self.page.theme_mode = ft.ThemeMode.DARK
        self.page.padding = 20

        # Top App Bar
        self.page.appbar = ft.AppBar(
            leading=ft.Icon("lock"),
            title=ft.Text("CLWN0x"),
            center_title=False,
            bgcolor="#111111",
            actions=[
                ft.IconButton(icon="brightness_6", tooltip="Toggle theme", on_click=self.toggle_theme)
            ],
        )

        self.build_ui()

    def build_ui(self):
        """Build the main user interface."""
        self.content_container = ft.Container(expand=True)

        self.current_view = "generate"
        self._nav_buttons = {}

        def set_view(name: str):
            self.current_view = name
            if name == "generate":
                self.content_container.content = self.build_generate_tab()
            elif name == "encrypt":
                self.content_container.content = self.build_encrypt_tab()
            elif name == "decrypt":
                self.content_container.content = self.build_decrypt_tab()
            elif name == "keys":
                self.content_container.content = self.build_keys_tab()
            update_nav_styles()
            self.page.update()

        def make_nav_button(text: str, icon: str, key: str) -> ft.TextButton:
            btn = ft.TextButton(text=text, icon=icon, on_click=lambda e, k=key: set_view(k))
            self._nav_buttons[key] = btn
            return btn

        def update_nav_styles():
            for key, btn in self._nav_buttons.items():
                selected = key == self.current_view
                btn.style = ft.ButtonStyle(
                    color="#FFFFFF" if selected else "#BDBDBD",
                    bgcolor="#2A2A2A" if selected else None,
                )
                btn.disabled = selected

        nav = ft.Container(
            width=140,
            bgcolor="#151515",
            padding=8,
            border_radius=8,
            content=ft.Column([
                ft.Text("CLWN0x", size=16, weight=ft.FontWeight.BOLD),
                ft.Divider(height=8, thickness=1),
                make_nav_button("Generate", "key", "generate"),
                make_nav_button("Encrypt", "lock_open", "encrypt"),
                make_nav_button("Decrypt", "lock", "decrypt"),
                make_nav_button("Keys", "folder_open", "keys"),
            ], spacing=4)
        )

        layout = ft.Row([
            nav,
            ft.Container(width=12),
            self.content_container,
        ], expand=True, vertical_alignment=ft.CrossAxisAlignment.START)

        self.page.add(layout)
        set_view("generate")

    def build_generate_tab(self) -> ft.Container:
        """Build the key generation tab."""
        algorithm_dropdown = ft.Dropdown(
            label="Algorithm",
            hint_text="Select encryption algorithm",
            options=[
                ft.dropdown.Option(key, value["description"])
                for key, value in config.ALGORITHMS.items()
            ],
            value="1",
            expand=1,
        )

        format_dropdown = ft.Dropdown(
            label="Key Format",
            hint_text="Select key format",
            options=[
                ft.dropdown.Option(key, value["description"])
                for key, value in config.KEY_FORMATS.items()
            ],
            value="1",
            expand=1,
        )

        key_name_input = ft.TextField(
            label="Key Name",
            hint_text="Enter a name for your keys",
            value="my_key",
            expand=1,
            height=40,
        )

        directory_input = ft.TextField(
            label="Save Directory",
            hint_text="Directory to save keys",
            value=str(config.DEFAULT_KEYS_DIR),
            expand=1,
            height=40,
        )

        passphrase_input = ft.TextField(
            label="Passphrase (optional)",
            hint_text="Leave empty for no passphrase",
            password=True,
            can_reveal_password=True,
            expand=1,
            height=40,
        )

        passphrase_confirm_input = ft.TextField(
            label="Confirm Passphrase",
            hint_text="Repeat passphrase",
            password=True,
            can_reveal_password=True,
            expand=1,
            height=40,
        )

        def pick_directory(e):
            def on_dir_picked(e: ft.FilePickerResultEvent):
                if getattr(e, "path", None):
                    directory_input.value = e.path
                    self.page.update()

            dir_picker = ft.FilePicker(on_result=on_dir_picked)
            self.page.overlay.append(dir_picker)
            self.page.update()
            dir_picker.get_directory_path()

        result_area = ft.Column(visible=False, expand=True)

        def paste_private_key(e):
            try:
                content = pyperclip.paste()
                private_key_text.value = content.strip()
                self.page.update()
            except Exception as ex:
                self.show_error(result_area, f"Failed to read clipboard: {str(ex)}")

        def generate_keys(e):
            result_area.controls.clear()
            result_area.visible = False
            self.page.update()

            algo = config.ALGORITHMS[algorithm_dropdown.value]
            selected_format = config.KEY_FORMATS[format_dropdown.value]["value"]
            key_format = "PGP" if algo["type"] == "PGP" else selected_format
            key_name = key_name_input.value
            save_dir = Path(directory_input.value)

            password = None
            if passphrase_input.value or passphrase_confirm_input.value:
                if passphrase_input.value != passphrase_confirm_input.value:
                    self.show_error(result_area, "Passphrases do not match")
                    return
                password = passphrase_input.value

            progress = ft.ProgressRing()
            progress_text = ft.Text(f"Generating {algo['name']} keys in {key_format} format...")
            result_area.controls.extend([
                ft.Row([progress, progress_text], alignment=ft.MainAxisAlignment.CENTER)
            ])
            result_area.visible = True
            self.page.update()

            try:
                private_key, public_key = self.key_manager.generate_keys(algo, key_format, password=password)

                private_path, public_path = self.file_manager.save_keys(
                    private_key,
                    public_key,
                    save_dir,
                    key_name,
                    key_format
                )

                result_area.controls.clear()
                result_area.controls.extend([
                    self.status_banner("Keys generated successfully!"),
                    ft.Divider(),
                    ft.Text("Keys saved:", size=16, weight=ft.FontWeight.BOLD),
                    ft.Container(
                        content=ft.Column([
                            ft.Row([
                                ft.Icon("vpn_key", color="#F44336"),
                                ft.Text(f"Private: {private_path}", selectable=True)
                            ]),
                            ft.Row([
                                ft.Icon("vpn_key_outlined", color="#4CAF50"),
                                ft.Text(f"Public: {public_path}", selectable=True)
                            ]),
                        ]),
                        padding=10,
                        bgcolor="#2B2B2B",
                        border_radius=10
                    )
                ])

            except Exception as ex:
                result_area.controls.clear()
                result_area.controls.append(
                    ft.Container(
                        content=ft.Row(
                            [
                                ft.Icon("error", color="#F44336", size=30),
                                ft.Text(f"Error: {str(ex)}", color="#F44336")
                            ]
                        ),
                        padding=10
                    )
                )

            self.page.update()

        generate_button = ft.ElevatedButton(
            "Generate Keys",
            icon="key",
            on_click=generate_keys,
            style=ft.ButtonStyle(
                color="#FFFFFF",
                bgcolor="#2E7D32",
            ),
            height=44
        )

        generate_form = ft.Container(
            bgcolor="#181818",
            border_radius=12,
            padding=12,
            content=ft.Column(
                [
                    ft.Text("Generate new key pair", size=16, weight=ft.FontWeight.BOLD),
                    ft.Container(height=6),
                    ft.Column([algorithm_dropdown, format_dropdown], spacing=8),
                    key_name_input,
                    ft.Row([directory_input, ft.IconButton(icon="folder_open", tooltip="Choose directory", on_click=pick_directory)], spacing=6),
                    ft.Column([passphrase_input, passphrase_confirm_input], spacing=8),
                    ft.Row([ft.Container(expand=True), generate_button]),
                ],
                spacing=8,
            ),
        )

        return ft.Container(
            expand=True,
            content=ft.Column(
                [
                    generate_form,
                    ft.Container(height=16),
                    result_area,
                ],
                scroll=ft.ScrollMode.AUTO,
                expand=True,
            ),
            padding=12,
        )

    def build_encrypt_tab(self) -> ft.Container:
        """Build the encryption tab."""
        public_key_file = ft.TextField(
            label="Public Key File Path",
            hint_text="Path to public key file",
            expand=1,
            height=40,
        )

        public_key_text = ft.TextField(
            label="Public Key (PEM/OpenSSH)",
            hint_text="Paste public key content here",
            multiline=True,
            min_lines=3,
            max_lines=6,
            expand=1,
        )

        public_key_mode = ft.RadioGroup(
            value="file",
            content=ft.Row([
                ft.Radio(value="file", label="File"),
                ft.Radio(value="paste", label="Text"),
            ], spacing=12)
        )

        def pick_public_key(e):
            def on_file_picked(e: ft.FilePickerResultEvent):
                if e.files:
                    public_key_file.value = e.files[0].path
                    self.page.update()

            file_picker = ft.FilePicker(on_result=on_file_picked)
            self.page.overlay.append(file_picker)
            self.page.update()
            file_picker.pick_files()

        message_input = ft.TextField(
            label="Message to Encrypt",
            hint_text="Enter your message here",
            multiline=True,
            min_lines=5,
            max_lines=9,
            expand=1
        )

        encrypt_passphrase_input = ft.TextField(
            label="Passphrase (if private key is protected)",
            hint_text="Only needed if you provide a private key",
            password=True,
            can_reveal_password=True,
            expand=1,
            height=40,
        )

        result_area = ft.Column(visible=False, expand=True)

        def paste_public_key(e):
            try:
                content = pyperclip.paste()
                public_key_text.value = content.strip()
                self.page.update()
            except Exception as ex:
                self.show_error(result_area, f"Failed to read clipboard: {str(ex)}")

        public_browse_btn = ft.IconButton(icon="folder_open", tooltip="Browse")
        public_paste_btn = ft.IconButton(icon="content_paste", tooltip="Paste from clipboard")

        public_file_row = ft.Row([public_key_file, public_browse_btn], spacing=6)
        public_text_row = ft.Row([public_key_text, public_paste_btn], spacing=6)
        public_text_row.visible = False

        def on_public_mode_change(e):
            mode = public_key_mode.value
            public_file_row.visible = mode == "file"
            public_text_row.visible = mode == "paste"
            self.page.update()

        public_key_mode.on_change = on_public_mode_change

        def encrypt_message(e):
            result_area.controls.clear()
            result_area.visible = False
            self.page.update()

            if public_key_mode.value == "file" and not public_key_file.value:
                self.show_error(result_area, "Please select a public key file")
                return
            if public_key_mode.value == "paste" and not public_key_text.value:
                self.show_error(result_area, "Please paste a public key")
                return

            if not message_input.value:
                self.show_error(result_area, "Please enter a message")
                return

            progress = ft.ProgressRing()
            progress_text = ft.Text("Encrypting message...")
            result_area.controls.extend([
                ft.Row([progress, progress_text], alignment=ft.MainAxisAlignment.CENTER)
            ])
            result_area.visible = True
            self.page.update()

            if public_key_mode.value == "paste":
                key_data = public_key_text.value.encode('utf-8')
            else:
                try:
                    key_data = self.file_manager.load_key_from_file(Path(public_key_file.value))
                except FileNotFoundError:
                    self.show_error(result_area, "Public key file not found.")
                    return
                except PermissionError:
                    self.show_error(result_area, "Permission denied when reading public key file.")
                    return
                except IsADirectoryError:
                    self.show_error(result_area, "Selected path is a directory, not a file.")
                    return

            decoded = self._normalize_blob_text(key_data.decode('utf-8', errors='ignore'))
            if self.is_pgp_key(decoded):
                try:
                    encrypted = self.crypto_ops.encrypt_pgp(message_input.value, decoded)
                except Exception as ex:
                    self.show_error(result_area, f"PGP encryption failed: {str(ex)}")
                    return
            else:
                try:
                    public_key = self.key_manager.load_public_key(key_data)
                except ValueError:
                    # Try to interpret as private key and derive public key
                    password = encrypt_passphrase_input.value if encrypt_passphrase_input.value else None
                    try:
                        private_key = self.key_manager.load_private_key(key_data, password=password)
                        public_key = private_key.public_key()
                    except ValueError as ve:
                        msg = str(ve)
                        if "password-protected" in msg:
                            self.show_error(result_area, "This looks like a private key. Please enter its passphrase above to derive the public key.")
                            return
                        if "Incorrect password" in msg:
                            self.show_error(result_area, "Incorrect passphrase for the provided private key.")
                            return
                        if "Unable to load private key" in msg:
                            self.show_error(result_area, "Unable to load key: invalid or unsupported format. Provide a valid PEM/OpenSSH public or private key.")
                            return
                        if "Missing required dependency 'bcrypt'" in msg:
                            self.show_error(result_area, "Missing dependency 'bcrypt' for OpenSSH keys with passphrase. Install with: pip install bcrypt")
                            return
                        self.show_error(result_area, f"Failed to load key: {msg}")
                        return

                from cryptography.hazmat.primitives.asymmetric import ed25519
                if isinstance(public_key, ed25519.Ed25519PublicKey):
                    self.show_error(result_area, "Ed25519 keys support signatures only. Use an RSA or ECDSA public key for encryption.")
                    return
                try:
                    encrypted = self.crypto_ops.encrypt_message(message_input.value, public_key)
                except ValueError as e:
                    self.show_error(result_area, f"Encryption failed: {str(e)}")
                    return
                except Exception:
                    self.show_error(result_area, "Encryption failed due to an unexpected error.")
                    return

            result_area.controls.clear()
            result_area.controls.extend([
                self.status_banner("Message encrypted successfully!"),
                ft.Divider(),
                ft.Text("Encrypted Message (Base64):", size=16, weight=ft.FontWeight.BOLD),
                ft.Container(
                    content=ft.Column([
                        ft.TextField(
                            value=encrypted,
                            multiline=True,
                            min_lines=5,
                            max_lines=10,
                            read_only=True,
                            expand=1
                        ),
                        ft.Row([
                            ft.ElevatedButton(
                                "Copy to Clipboard",
                                icon="copy",
                                on_click=lambda _: self.copy_to_clipboard(encrypted)
                            ),
                        ])
                    ]),
                    padding=10,
                    bgcolor="#2B2B2B",
                    border_radius=10
                )
            ])

            self.page.update()

        encrypt_button = ft.ElevatedButton(
            "Encrypt Message",
            icon="lock_open",
            on_click=encrypt_message,
            style=ft.ButtonStyle(
                color="#FFFFFF",
                bgcolor="#F57C00",
            ),
            height=44
        )

        encrypt_form = ft.Container(
            bgcolor="#181818",
            border_radius=12,
            padding=12,
            content=ft.Column([
                ft.Text("Encrypt a message", size=16, weight=ft.FontWeight.BOLD),
                ft.Row([ft.Text("Public key input:"), public_key_mode], alignment=ft.MainAxisAlignment.START, spacing=12),
                public_file_row,
                public_text_row,
                message_input,
                encrypt_passphrase_input,
                ft.Row([ft.Container(expand=True), encrypt_button]),
            ], spacing=8),
        )

        public_browse_btn.on_click = pick_public_key
        public_paste_btn.on_click = paste_public_key

        return ft.Container(
            expand=True,
            content=ft.Column(
                [
                    encrypt_form,
                    ft.Container(height=16),
                    result_area,
                ],
                scroll=ft.ScrollMode.AUTO,
                expand=True
            ),
            padding=12
        )

    def build_decrypt_tab(self) -> ft.Container:
        """Build the decryption tab."""
        private_key_file = ft.TextField(
            label="Private Key File Path",
            hint_text="Path to private key file",
            expand=1,
            height=40,
        )

        private_key_text = ft.TextField(
            label="Private Key (PEM/OpenSSH)",
            hint_text="Paste private key content here",
            multiline=True,
            min_lines=3,
            max_lines=8,
            expand=1,
        )

        private_key_mode = ft.RadioGroup(
            value="file",
            content=ft.Row([
                ft.Radio(value="file", label="File"),
                ft.Radio(value="paste", label="Text"),
            ], spacing=12)
        )

        def pick_private_key(e):
            def on_file_picked(e: ft.FilePickerResultEvent):
                if e.files:
                    private_key_file.value = e.files[0].path
                    self.page.update()

            file_picker = ft.FilePicker(on_result=on_file_picked)
            self.page.overlay.append(file_picker)
            self.page.update()
            file_picker.pick_files()

        encrypted_input = ft.TextField(
            label="Encrypted Message (Base64)",
            hint_text="Paste the encrypted message here",
            multiline=True,
            min_lines=5,
            max_lines=9,
            expand=1
        )

        passphrase_input = ft.TextField(
            label="Passphrase (if key is protected)",
            hint_text="Leave empty if key has no passphrase",
            password=True,
            can_reveal_password=True,
            expand=1,
            height=40,
        )

        result_area = ft.Column(visible=False, expand=True)

        def paste_private_key(e):
            try:
                content = pyperclip.paste()
                private_key_text.value = content.strip()
                self.page.update()
            except Exception as ex:
                self.show_error(result_area, f"Failed to read clipboard: {str(ex)}")

        private_browse_btn = ft.IconButton(icon="folder_open", tooltip="Browse")
        private_paste_btn = ft.IconButton(icon="content_paste", tooltip="Paste from clipboard")

        private_file_row = ft.Row([private_key_file, private_browse_btn], spacing=6)
        private_text_row = ft.Row([private_key_text, private_paste_btn], spacing=6)
        private_text_row.visible = False

        def on_private_mode_change(e):
            mode = private_key_mode.value
            private_file_row.visible = mode == "file"
            private_text_row.visible = mode == "paste"
            self.page.update()

        private_key_mode.on_change = on_private_mode_change

        def decrypt_message(e):
            result_area.controls.clear()
            result_area.visible = False
            self.page.update()

            if private_key_mode.value == "file" and not private_key_file.value:
                self.show_error(result_area, "Please select a private key file")
                return
            if private_key_mode.value == "paste" and not private_key_text.value:
                self.show_error(result_area, "Please paste a private key")
                return

            if not encrypted_input.value:
                self.show_error(result_area, "Please enter an encrypted message")
                return

            progress = ft.ProgressRing()
            progress_text = ft.Text("Decrypting message...")
            result_area.controls.extend([
                ft.Row([progress, progress_text], alignment=ft.MainAxisAlignment.CENTER)
            ])
            result_area.visible = True
            self.page.update()

            if private_key_mode.value == "paste":
                key_data = private_key_text.value.encode('utf-8')
            else:
                try:
                    key_data = self.file_manager.load_key_from_file(Path(private_key_file.value))
                except FileNotFoundError:
                    self.show_error(result_area, "Private key file not found.")
                    return
                except PermissionError:
                    self.show_error(result_area, "Permission denied when reading private key file.")
                    return
                except IsADirectoryError:
                    self.show_error(result_area, "Selected path is a directory, not a file.")
                    return

            decoded_priv = key_data.decode('utf-8', errors='ignore').strip()
            is_pgp_private = decoded_priv.startswith('-----BEGIN PGP PRIVATE KEY BLOCK')

            password = passphrase_input.value if passphrase_input.value else None

            private_key = None
            if not is_pgp_private:
                try:
                    private_key = self.key_manager.load_private_key(key_data, password=password)
                except ValueError as ve:
                    msg = str(ve)
                    if "password-protected" in msg:
                        self.show_error(result_area, "This key is password-protected. Please enter the passphrase above.")
                        return
                    if "Incorrect password" in msg:
                        self.show_error(result_area, "Incorrect passphrase for the private key.")
                        return
                    if "Unable to load private key" in msg:
                        self.show_error(result_area, "Unable to load private key: invalid or unsupported format.")
                        return
                    if "Missing required dependency 'bcrypt'" in msg:
                        self.show_error(result_area, "Missing dependency 'bcrypt' for OpenSSH keys with passphrase. Install with: pip install bcrypt")
                        return
                    self.show_error(result_area, f"Failed to load private key: {msg}")
                    return

            from cryptography.hazmat.primitives.asymmetric import ed25519
            if private_key is not None and isinstance(private_key, ed25519.Ed25519PrivateKey):
                self.show_error(result_area, "Ed25519 keys support signatures only. Use an RSA or ECDSA private key for decryption.")
                return

            cipher_text = self._normalize_blob_text(encrypted_input.value)
            if self.is_pgp_message(cipher_text):
                # Use PGP path; need armored private key text
                try:
                    priv_text = self._normalize_blob_text(decoded_priv)
                except Exception as ex:
                    self.show_error(result_area, f"Failed to read private key for PGP: {str(ex)}")
                    return
                try:
                    decrypted = self.crypto_ops.decrypt_pgp(cipher_text, priv_text, passphrase=passphrase_input.value if passphrase_input.value else None)
                except Exception as ex:
                    self.show_error(result_area, f"PGP decryption failed: {str(ex)}")
                    return
            else:
                if is_pgp_private:
                    self.show_error(result_area, "A PGP private key can only decrypt PGP armored messages.")
                    return
                try:
                    decrypted = self.crypto_ops.decrypt_message(cipher_text, private_key)
                except binascii.Error:
                    self.show_error(result_area, "Invalid Base64-encoded ciphertext.")
                    return
                except InvalidTag:
                    self.show_error(result_area, "Decryption failed: authentication tag mismatch. The message is corrupted or the key does not match.")
                    return
                except ValueError as e:
                    self.show_error(result_area, f"Decryption failed: {str(e)}")
                    return
                except Exception:
                    self.show_error(result_area, "Decryption failed due to an unexpected error.")
                    return

            result_area.controls.clear()
            result_area.controls.extend([
                self.status_banner("Message decrypted successfully!"),
                ft.Divider(),
                ft.Text("Decrypted Message:", size=16, weight=ft.FontWeight.BOLD),
                ft.Container(
                    content=ft.Column([
                        ft.TextField(
                            value=decrypted,
                            multiline=True,
                            min_lines=5,
                            max_lines=10,
                            read_only=True,
                            expand=1
                        ),
                        ft.Row([
                            ft.ElevatedButton(
                                "Copy to Clipboard",
                                icon="copy",
                                on_click=lambda _: self.copy_to_clipboard(decrypted)
                            ),
                        ])
                    ]),
                    padding=10,
                    bgcolor="#2B2B2B",
                    border_radius=10
                )
            ])

            self.page.update()

        decrypt_button = ft.ElevatedButton(
            "Decrypt Message",
            icon="lock",
            on_click=decrypt_message,
            style=ft.ButtonStyle(
                color="#FFFFFF",
                bgcolor="#388E3C",
            ),
            height=44
        )

        decrypt_form = ft.Container(
            bgcolor="#181818",
            border_radius=12,
            padding=12,
            content=ft.Column([
                ft.Text("Decrypt a message", size=16, weight=ft.FontWeight.BOLD),
                ft.Text("Supports PEM/OpenSSH keys and PGP armored messages.", size=12, color="#BDBDBD"),
                ft.Row([ft.Text("Private key input:"), private_key_mode], alignment=ft.MainAxisAlignment.START, spacing=12),
                private_file_row,
                private_text_row,
                passphrase_input,
                encrypted_input,
                ft.Row([ft.Container(expand=True), decrypt_button]),
            ], spacing=8),
        )

        private_browse_btn.on_click = pick_private_key
        private_paste_btn.on_click = paste_private_key

        return ft.Container(
            expand=True,
            content=ft.Column(
                [
                    decrypt_form,
                    ft.Container(height=16),
                    result_area,
                ],
                scroll=ft.ScrollMode.AUTO,
                expand=True
            ),
            padding=12
        )

    def build_keys_tab(self) -> ft.Container:
        """Build the saved keys list tab."""
        keys_list = ft.Column(expand=True)

        def refresh_keys(e=None):
            keys_list.controls.clear()
            directory = config.DEFAULT_KEYS_DIR
            keys = self.file_manager.list_keys_in_directory(directory)

            if not keys:
                keys_list.controls.append(
                    ft.Container(
                        content=ft.Column(
                            [
                                ft.Icon("folder_open", size=64, color="#9E9E9E"),
                                ft.Text(f"No keys found in {directory}", size=14, color="#9E9E9E")
                            ],
                            horizontal_alignment=ft.CrossAxisAlignment.CENTER
                        ),
                        padding=40
                    )
                )
            else:
                keys_list.controls.append(
                    ft.Text(f"Keys in {directory}:", size=18, weight=ft.FontWeight.BOLD)
                )

                for key_name, paths in keys.items():
                    # Compact preview builder (does not reveal full key)
                    def make_preview(text: str) -> str:
                        s = text.strip()
                        lines = [ln for ln in s.splitlines() if ln.strip()]
                        if len(lines) >= 3 and lines[0].startswith("-----BEGIN") and lines[-1].startswith("-----END"):
                            first = lines[0]
                            last = lines[-1]
                            body_first = lines[1] if len(lines) > 1 else ""
                            body_last = lines[-2] if len(lines) > 2 else ""
                            mid = f"{body_first[:16]}...{body_last[-12:]}"
                            return f"{first}\n{mid}\n{last}"
                        parts = s.split()
                        if len(parts) >= 2 and parts[0].startswith("ssh-"):
                            typ, data = parts[0], parts[1]
                            comment = " ".join(parts[2:]) if len(parts) > 2 else ""
                            prev = f"{typ} {data[:10]}...{data[-8:]}"
                            return f"{prev}{(' ' + comment) if comment else ''}"
                        return (s[:28] + "..." + s[-12:]) if len(s) > 48 else s

                    priv_bytes = None
                    pub_bytes = None
                    try:
                        priv_bytes = self.file_manager.load_key_from_file(Path(paths['private']))
                        private_preview = make_preview(priv_bytes.decode('utf-8', errors='replace'))
                    except Exception:
                        private_preview = "<Unable to preview private key>"

                    try:
                        pub_bytes = self.file_manager.load_key_from_file(Path(paths['public']))
                        public_preview = make_preview(pub_bytes.decode('utf-8', errors='replace'))
                    except Exception:
                        public_preview = "<Unable to preview public key>"

                    # Rows with Copy button and inline static "Copied!" indicator
                    copied_priv_label = ft.Text("Copied!", size=11, color="#4CAF50", visible=False)
                    copied_pub_label = ft.Text("Copied!", size=11, color="#4CAF50", visible=False)

                    def do_copy_priv(e, pv=priv_bytes, lbl=copied_priv_label):
                        self.copy_to_clipboard(pv.decode('utf-8', errors='ignore'))
                        lbl.visible = True
                        self.page.update()
                        self.hide_label_after(lbl, 2.0)

                    def do_copy_pub(e, pb=pub_bytes, lbl=copied_pub_label):
                        self.copy_to_clipboard(pb.decode('utf-8', errors='ignore'))
                        lbl.visible = True
                        self.page.update()
                        self.hide_label_after(lbl, 2.0)

                    private_preview_row = ft.Column([
                        ft.Row([
                            ft.Text(private_preview, size=12, selectable=True, expand=True),
                            *( [ft.ElevatedButton(
                                "Copy",
                                icon="copy",
                                height=32,
                                on_click=do_copy_priv,
                              )] if isinstance(priv_bytes, (bytes, bytearray)) else [] ),
                        ], spacing=6),
                        copied_priv_label,
                    ], spacing=4)

                    public_preview_row = ft.Column([
                        ft.Row([
                            ft.Text(public_preview, size=12, selectable=True, expand=True),
                            *( [ft.ElevatedButton(
                                "Copy",
                                icon="copy",
                                height=32,
                                on_click=do_copy_pub,
                              )] if isinstance(pub_bytes, (bytes, bytearray)) else [] ),
                        ], spacing=6),
                        copied_pub_label,
                    ], spacing=4)

                    keys_list.controls.append(
                        ft.Container(
                            content=ft.Column([
                                ft.Row([
                                    ft.Icon("key", color="#BDBDBD", size=20),
                                    ft.Text(key_name, size=14, weight=ft.FontWeight.BOLD)
                                ]),
                                ft.Text("Private key", size=12, color="#BDBDBD"),
                                ft.Container(bgcolor="#1A1A1A", padding=8, border_radius=8, content=private_preview_row),
                                ft.Text("Public key", size=12, color="#BDBDBD"),
                                ft.Container(bgcolor="#1A1A1A", padding=8, border_radius=8, content=public_preview_row),
                            ], spacing=6),
                            padding=10,
                            margin=4,
                            bgcolor="#1E1E1E",
                            border_radius=10
                        )
                    )

            self.page.update()

        refresh_keys()

        refresh_button = ft.ElevatedButton(
            "Refresh",
            icon="refresh",
            on_click=refresh_keys,
            style=ft.ButtonStyle(
                color="#FFFFFF",
                bgcolor="#1976D2",
            ),
            height=40
        )

        keys_card = ft.Container(
            bgcolor="#181818",
            border_radius=12,
            padding=12,
            content=ft.Column([
                ft.Row([ft.Text("Saved keys", size=20, weight=ft.FontWeight.BOLD), ft.Container(expand=True), refresh_button]),
                ft.Container(height=10),
                keys_list,
            ], spacing=10),
        )

        return ft.Container(
            expand=True,
            content=ft.Column(
                [keys_card],
                scroll=ft.ScrollMode.AUTO,
                expand=True
            ),
            padding=12
        )

    def toggle_theme(self, e):
        """Toggle between light and dark theme."""
        if self.page.theme_mode == ft.ThemeMode.DARK:
            self.page.theme_mode = ft.ThemeMode.LIGHT
        else:
            self.page.theme_mode = ft.ThemeMode.DARK
        self.page.update()

    def copy_to_clipboard(self, text: str):
        """Copy text to clipboard."""
        try:
            pyperclip.copy(text)
            self.page.snack_bar = ft.SnackBar(
                content=ft.Text("Copied to clipboard!"),
                bgcolor="#4CAF50",
                behavior=ft.SnackBarBehavior.FLOATING,
            )
            self.page.snack_bar.open = True
            self.page.update()
        except Exception as e:
            self.page.snack_bar = ft.SnackBar(
                content=ft.Text(f"Failed to copy: {str(e)}"),
                bgcolor="#F44336",
                behavior=ft.SnackBarBehavior.FLOATING,
            )
            self.page.snack_bar.open = True
            self.page.update()

    def show_error(self, container: ft.Column, message: str):
        """Show error message in container."""
        container.controls.clear()
        container.controls.append(
            ft.Container(
                content=ft.Row(
                    [
                        ft.Icon("error", color="#F44336", size=30),
                        ft.Text(message, color="#F44336")
                    ]
                ),
                padding=10
            )
        )
        container.visible = True
        self.page.update()

    def status_banner(self, text: str, color: str = "#4CAF50", icon: str = "check_circle") -> ft.Container:
        return ft.Container(
            content=ft.Row([
                ft.Icon(icon, color=color, size=30),
                ft.Text(text, size=18, weight=ft.FontWeight.BOLD, color=color),
            ]),
            padding=10,
        )

    def hide_label_after(self, label: ft.Text, seconds: float = 2.0) -> None:
        def _hide():
            try:
                label.visible = False
                self.page.update()
            except Exception:
                pass
        threading.Timer(seconds, _hide).start()

    # --------- Lightweight detection helpers for robustness ---------
    @staticmethod
    def _normalize_blob_text(text: str) -> str:
        if text is None:
            return ""
        # Remove BOM, normalize newlines, trim
        s = text.lstrip('\ufeff')
        s = s.replace('\r\n', '\n')
        return s.strip()

    def is_pgp_message(self, text: str) -> bool:
        s = self._normalize_blob_text(text)
        return re.search(r"^\s*-{5}\s*BEGIN\s+PGP\s+MESSAGE\s*-{5}", s, re.IGNORECASE | re.MULTILINE) is not None

    def is_pgp_private_key(self, text: str) -> bool:
        s = self._normalize_blob_text(text)
        return re.search(r"^\s*-{5}\s*BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK\s*-{5}", s, re.IGNORECASE | re.MULTILINE) is not None

    def is_pgp_public_key(self, text: str) -> bool:
        s = self._normalize_blob_text(text)
        return re.search(r"^\s*-{5}\s*BEGIN\s+PGP\s+PUBLIC\s+KEY\s+BLOCK\s*-{5}", s, re.IGNORECASE | re.MULTILINE) is not None

    def is_pgp_key(self, text: str) -> bool:
        s = self._normalize_blob_text(text)
        return self.is_pgp_private_key(s) or self.is_pgp_public_key(s)


def main(page: ft.Page):
    """Main entry point for Flet app."""
    CryptoGUI(page)


if __name__ == "__main__":
    ft.app(target=main)


