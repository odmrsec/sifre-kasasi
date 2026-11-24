"""Güçlü şifre üretici ve basit şifre gücü ölçer."""

import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
STRENGTH_LABELS = ["Çok zayıf", "Zayıf", "Orta", "Güçlü", "Çok güçlü"]


def generate_password(length: int = 20, use_upper: bool = True,
                      use_digits: bool = True, use_symbols: bool = True) -> str:
    """Kriptografik olarak güvenli rastgele şifre üretir.

    `random` modülü tahmin edilebilir olduğu için `secrets` kullanılır.
    Seçilen her karakter grubundan en az bir karakter bulunması garanti edilir.
    """
    if length < 8:
        raise ValueError("Şifre uzunluğu en az 8 olmalı.")

    pools = [string.ascii_lowercase]
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SYMBOLS)

    chars = [secrets.choice(pool) for pool in pools]
    alphabet = "".join(pools)
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def password_strength(password: str) -> tuple[int, str]:
    """0-4 arası puan ve etiket döndürür (uzunluk + karakter çeşitliliği)."""
    if not password:
        return 0, STRENGTH_LABELS[0]

    variety = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1
    if variety >= 3:
        score += 1
    if len(password) < 8:
        score = 0
    return min(score, 4), STRENGTH_LABELS[min(score, 4)]
