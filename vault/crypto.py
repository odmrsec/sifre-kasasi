"""Kriptografi katmanı: ana paroladan anahtar türetme ve AES-GCM şifreleme.

Bu modül uygulamanın güvenlik çekirdeğidir. Diğer modüller şifrelemeyi
doğrudan yapmaz, buradaki fonksiyonları kullanır.
"""

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

SALT_SIZE = 16   # bayt
NONCE_SIZE = 12  # bayt, AES-GCM için önerilen boyut
KEY_SIZE = 32    # bayt -> AES-256


class DecryptionError(Exception):
    """Anahtar yanlış ya da veri değiştirilmiş."""


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parametreleri. Değerler büyüdükçe kaba kuvvet saldırısı zorlaşır."""

    iterations: int = 3
    lanes: int = 4
    memory_cost: int = 64 * 1024  # KiB cinsinden -> 64 MiB


def generate_salt() -> bytes:
    """Her kasa için rastgele bir salt üretir. Salt gizli değildir."""
    return os.urandom(SALT_SIZE)


def derive_key(password: str, salt: bytes, params: KdfParams = KdfParams()) -> bytes:
    """Ana paroladan Argon2id ile 256 bitlik şifreleme anahtarı türetir.

    Argon2id bilerek yavaş ve bellek tüketen bir fonksiyondur: kullanıcı için
    birkaç yüz milisaniye, saldırgan için milyarlarca denemede çok büyük maliyet.
    """
    kdf = Argon2id(
        salt=salt,
        length=KEY_SIZE,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_cost,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """Veriyi AES-256-GCM ile şifreler ve `nonce + şifreli metin` döndürür.

    `aad` (ek doğrulanmış veri) şifrelenmez ama değiştirilirse çözme başarısız
    olur. Bunu bir kaydı kendi satır numarasına bağlamak için kullanıyoruz.
    """
    nonce = os.urandom(NONCE_SIZE)  # Aynı anahtarla aynı nonce asla tekrar kullanılmamalı
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes | None = None) -> bytes:
    """`encrypt` çıktısını çözer. Anahtar yanlışsa ya da veri bozulmuşsa hata verir."""
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("Şifre çözülemedi: anahtar yanlış veya veri değiştirilmiş.") from exc
