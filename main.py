"""Şifre Kasası - uygulamanın giriş noktası.

Kullanım:
    python main.py                       # Varsayılan kasa: ~/.sifre_kasasi/vault.db
    python main.py --vault test.db       # Farklı bir kasa dosyası
"""

import argparse
from pathlib import Path

from gui.app import App

# Kasa varsayılan olarak proje klasörünün DIŞINDA tutulur; böylece
# yanlışlıkla GitHub'a yüklenmez.
DEFAULT_VAULT = Path.home() / ".sifre_kasasi" / "vault.db"


def main() -> None:
    parser = argparse.ArgumentParser(description="Şifreli parola yöneticisi")
    parser.add_argument("--vault", type=Path, default=DEFAULT_VAULT,
                        help=f"Kasa dosyasının yolu (varsayılan: {DEFAULT_VAULT})")
    args = parser.parse_args()

    args.vault.parent.mkdir(parents=True, exist_ok=True)
    App(args.vault).mainloop()


if __name__ == "__main__":
    main()
