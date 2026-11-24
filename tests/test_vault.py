import sqlite3

import pytest

from vault import crypto
from vault.generator import SYMBOLS, generate_password, password_strength
from vault.storage import Entry, Vault, VaultLockedError, WrongPasswordError

# Testlerin hızlı çalışması için düşük Argon2 parametreleri (gerçek kullanımda değil!)
FAST_KDF = crypto.KdfParams(iterations=1, lanes=1, memory_cost=8 * 1024)
MASTER = "dogru-ana-parola-123"


@pytest.fixture
def vault(tmp_path):
    v = Vault(tmp_path / "vault.db", kdf_params=FAST_KDF)
    v.create(MASTER)
    yield v
    v.lock()


# ---- crypto ----------------------------------------------------------------
def test_encrypt_decrypt_roundtrip():
    key = crypto.derive_key("parola", crypto.generate_salt(), FAST_KDF)
    blob = crypto.encrypt(key, b"gizli veri")
    assert b"gizli veri" not in blob
    assert crypto.decrypt(key, blob) == b"gizli veri"


def test_same_plaintext_gives_different_ciphertext():
    key = crypto.derive_key("parola", crypto.generate_salt(), FAST_KDF)
    assert crypto.encrypt(key, b"ayni") != crypto.encrypt(key, b"ayni")  # rastgele nonce


def test_tampered_data_is_rejected():
    key = crypto.derive_key("parola", crypto.generate_salt(), FAST_KDF)
    blob = bytearray(crypto.encrypt(key, b"gizli veri"))
    blob[-1] ^= 0x01
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, bytes(blob))


def test_wrong_key_is_rejected():
    salt = crypto.generate_salt()
    blob = crypto.encrypt(crypto.derive_key("dogru", salt, FAST_KDF), b"veri")
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(crypto.derive_key("yanlis", salt, FAST_KDF), blob)


# ---- storage ---------------------------------------------------------------
def test_add_list_update_delete(vault):
    entry_id = vault.add(Entry("github.com", "ali", "S1fre!", "not"))
    [saved] = vault.list_entries()
    assert (saved.site, saved.username, saved.password, saved.notes) == \
        ("github.com", "ali", "S1fre!", "not")

    saved.password = "Yeni-S1fre!"
    vault.update(saved)
    assert vault.list_entries()[0].password == "Yeni-S1fre!"

    vault.delete(entry_id)
    assert vault.list_entries() == []


def test_reopen_with_correct_password(vault):
    vault.add(Entry("site", "kullanici", "sifre"))
    vault.lock()
    vault.unlock(MASTER)
    assert vault.list_entries()[0].site == "site"


def test_wrong_password_is_rejected(vault):
    vault.lock()
    with pytest.raises(WrongPasswordError):
        vault.unlock("yanlis-parola")
    assert not vault.is_unlocked


def test_locked_vault_refuses_access(vault):
    vault.lock()
    with pytest.raises(VaultLockedError):
        vault.list_entries()


def test_nothing_readable_on_disk(vault):
    vault.add(Entry("gizlisite.com", "gizlikullanici", "GizliSifre123"))
    raw = vault.path.read_bytes()
    for secret in (b"gizlisite", b"gizlikullanici", b"GizliSifre123", MASTER.encode()):
        assert secret not in raw


def test_swapping_rows_is_detected(vault):
    vault.add(Entry("a", "a", "a"))
    vault.add(Entry("b", "b", "b"))
    conn = sqlite3.connect(vault.path)
    (blob1,), (blob2,) = conn.execute("SELECT data FROM entries ORDER BY id")
    with conn:
        conn.execute("UPDATE entries SET data = ? WHERE id = 1", (blob2,))
        conn.execute("UPDATE entries SET data = ? WHERE id = 2", (blob1,))
    conn.close()
    with pytest.raises(crypto.DecryptionError):
        vault.list_entries()


def test_change_master_password(vault):
    vault.add(Entry("site", "kullanici", "sifre"))
    with pytest.raises(WrongPasswordError):
        vault.change_master_password("yanlis", "yeni-ana-parola-456")
    vault.change_master_password(MASTER, "yeni-ana-parola-456")
    vault.lock()
    with pytest.raises(WrongPasswordError):
        vault.unlock(MASTER)
    vault.unlock("yeni-ana-parola-456")
    assert vault.list_entries()[0].password == "sifre"


# ---- generator -------------------------------------------------------------
def test_generated_password_has_all_character_types():
    for _ in range(50):
        pw = generate_password(16)
        assert len(pw) == 16
        assert any(c.islower() for c in pw)
        assert any(c.isupper() for c in pw)
        assert any(c.isdigit() for c in pw)
        assert any(c in SYMBOLS for c in pw)


def test_generated_passwords_are_unique():
    assert len({generate_password() for _ in range(100)}) == 100


def test_too_short_password_raises():
    with pytest.raises(ValueError):
        generate_password(4)


def test_password_strength():
    assert password_strength("")[0] == 0
    assert password_strength("abc")[0] == 0
    assert password_strength(generate_password(20))[0] == 4
