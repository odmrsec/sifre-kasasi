"""Kasa: kayıtları şifreli olarak SQLite veritabanında saklar.

Diske yazılanlar: salt, KDF parametreleri, doğrulayıcı ve şifreli kayıtlar.
Ana parola ve türetilen anahtar diske asla yazılmaz.
"""

import json
import os
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path

from . import crypto

# Bilinen bir metin şifrelenip saklanır. Açılışta bu metin çözülebiliyorsa
# parola doğrudur. Böylece parolanın kendisini ya da hash'ini saklamaya gerek kalmaz.
VERIFIER = b"sifre-kasasi:v1"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    data BLOB NOT NULL
);
"""


class VaultError(Exception):
    """Kasa ile ilgili hataların temel sınıfı."""


class WrongPasswordError(VaultError):
    """Ana parola yanlış."""


class VaultLockedError(VaultError):
    """Kasa kilitliyken işlem yapılmaya çalışıldı."""


@dataclass
class Entry:
    site: str
    username: str
    password: str
    notes: str = ""
    id: int | None = None

    def to_bytes(self) -> bytes:
        data = {"site": self.site, "username": self.username,
                "password": self.password, "notes": self.notes}
        return json.dumps(data, ensure_ascii=False).encode("utf-8")

    @classmethod
    def from_bytes(cls, raw: bytes, entry_id: int) -> "Entry":
        return cls(**json.loads(raw.decode("utf-8")), id=entry_id)


def _entry_aad(entry_id: int) -> bytes:
    # Kaydı satır numarasına bağlar: biri iki satırın şifreli verisini yer
    # değiştirirse çözme başarısız olur.
    return f"entry:{entry_id}".encode()


class Vault:
    def __init__(self, path: str | Path, kdf_params: crypto.KdfParams | None = None):
        self.path = Path(path)
        self._kdf_params = kdf_params or crypto.KdfParams()
        self._key: bytes | None = None
        self._conn: sqlite3.Connection | None = None

    # ---- Durum ----------------------------------------------------------
    @property
    def exists(self) -> bool:
        return self.path.exists()

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None

    def _require_unlocked(self) -> tuple[sqlite3.Connection, bytes]:
        if self._conn is None or self._key is None:
            raise VaultLockedError("Kasa kilitli.")
        return self._conn, self._key

    # ---- Oluşturma / açma / kilitleme -----------------------------------
    def create(self, master_password: str) -> None:
        if self.exists:
            raise VaultError(f"Kasa zaten var: {self.path}")
        salt = crypto.generate_salt()
        key = crypto.derive_key(master_password, salt, self._kdf_params)

        conn = sqlite3.connect(self.path)
        with conn:
            conn.executescript(SCHEMA)
            self._write_meta(conn, salt, self._kdf_params, key)
        try:
            os.chmod(self.path, 0o600)  # Dosyayı sadece sahibi okuyabilsin (Linux/macOS)
        except OSError:
            pass
        self._conn, self._key = conn, key

    def unlock(self, master_password: str) -> None:
        if not self.exists:
            raise VaultError(f"Kasa bulunamadı: {self.path}")
        conn = sqlite3.connect(self.path)
        meta = dict(conn.execute("SELECT key, value FROM meta"))
        params = crypto.KdfParams(**json.loads(meta["kdf"]))
        key = crypto.derive_key(master_password, meta["salt"], params)
        try:
            crypto.decrypt(key, meta["verifier"], b"verifier")
        except crypto.DecryptionError:
            conn.close()
            raise WrongPasswordError("Ana parola yanlış.") from None
        self._conn, self._key = conn, key

    def lock(self) -> None:
        # Not: Python'da bellekteki baytları güvenli şekilde silmek mümkün değil;
        # referansı bırakıp çöp toplayıcıya bırakıyoruz.
        self._key = None
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    @staticmethod
    def _write_meta(conn, salt: bytes, params: crypto.KdfParams, key: bytes) -> None:
        rows = {
            "salt": salt,
            "kdf": json.dumps(asdict(params)).encode(),
            "verifier": crypto.encrypt(key, VERIFIER, b"verifier"),
        }
        conn.executemany("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", rows.items())

    # ---- Kayıt işlemleri (CRUD) -----------------------------------------
    def add(self, entry: Entry) -> int:
        conn, key = self._require_unlocked()
        with conn:
            # Önce satırı açıp numarasını alıyoruz, sonra o numaraya bağlı şifreliyoruz.
            cur = conn.execute("INSERT INTO entries (data) VALUES (?)", (b"",))
            entry_id = cur.lastrowid
            blob = crypto.encrypt(key, entry.to_bytes(), _entry_aad(entry_id))
            conn.execute("UPDATE entries SET data = ? WHERE id = ?", (blob, entry_id))
        entry.id = entry_id
        return entry_id

    def update(self, entry: Entry) -> None:
        if entry.id is None:
            raise ValueError("Güncellenecek kaydın id'si yok.")
        conn, key = self._require_unlocked()
        blob = crypto.encrypt(key, entry.to_bytes(), _entry_aad(entry.id))
        with conn:
            conn.execute("UPDATE entries SET data = ? WHERE id = ?", (blob, entry.id))

    def delete(self, entry_id: int) -> None:
        conn, _ = self._require_unlocked()
        with conn:
            conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))

    def list_entries(self) -> list[Entry]:
        conn, key = self._require_unlocked()
        entries = [
            Entry.from_bytes(crypto.decrypt(key, blob, _entry_aad(entry_id)), entry_id)
            for entry_id, blob in conn.execute("SELECT id, data FROM entries")
        ]
        return sorted(entries, key=lambda e: e.site.lower())

    # ---- Ana parolayı değiştirme ----------------------------------------
    def change_master_password(self, old_password: str, new_password: str) -> None:
        """Yeni salt ve anahtar üretir, tüm kayıtları tek işlemde yeniden şifreler."""
        conn, key = self._require_unlocked()
        meta = dict(conn.execute("SELECT key, value FROM meta"))
        old_params = crypto.KdfParams(**json.loads(meta["kdf"]))
        if crypto.derive_key(old_password, meta["salt"], old_params) != key:
            raise WrongPasswordError("Mevcut ana parola yanlış.")

        new_salt = crypto.generate_salt()
        new_key = crypto.derive_key(new_password, new_salt, self._kdf_params)
        rows = list(conn.execute("SELECT id, data FROM entries"))
        with conn:  # Hata olursa hiçbir değişiklik kaydedilmez
            for entry_id, blob in rows:
                plaintext = crypto.decrypt(key, blob, _entry_aad(entry_id))
                new_blob = crypto.encrypt(new_key, plaintext, _entry_aad(entry_id))
                conn.execute("UPDATE entries SET data = ? WHERE id = ?", (new_blob, entry_id))
            self._write_meta(conn, new_salt, self._kdf_params, new_key)
        self._key = new_key
