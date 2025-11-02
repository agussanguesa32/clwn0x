import os
import sys
import flet as ft

# Ensure 'src' is on PYTHONPATH when running from repo root
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(CURRENT_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from clwn0x.main_gui import main


if __name__ == "__main__":
    ft.app(target=main, view=ft.AppView.FLET_APP)


