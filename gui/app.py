"""Tkinter arayüzü: giriş ekranı, kayıt listesi ve kayıt düzenleme penceresi."""

import sqlite3
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from vault.generator import generate_password, password_strength
from vault.storage import Entry, Vault, VaultError, WrongPasswordError

CLIPBOARD_CLEAR_MS = 30_000   # Kopyalanan şifre 30 sn sonra panodan silinir
AUTO_LOCK_MS = 5 * 60_000     # 5 dk işlem yapılmazsa kasa kilitlenir
MIN_MASTER_LENGTH = 10
STRENGTH_COLORS = ["#c0392b", "#e67e22", "#d4ac0d", "#27ae60", "#1e8449"]
ERROR_COLOR = "#c0392b"


def update_strength_label(label: ttk.Label, password: str) -> None:
    if not password:
        label.config(text="")
        return
    score, text = password_strength(password)
    label.config(text=f"Güç: {text}", foreground=STRENGTH_COLORS[score])


class App(tk.Tk):
    def __init__(self, vault_path: Path):
        super().__init__()
        self.title("Şifre Kasası")
        self.geometry("760x480")
        self.minsize(640, 400)

        self.vault = Vault(vault_path)
        self._frame: ttk.Frame | None = None
        self._lock_job: str | None = None
        self._clipboard_job: str | None = None
        self._copied_value: str | None = None

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        for sequence in ("<Key>", "<Button>", "<Motion>"):
            self.bind_all(sequence, self._reset_lock_timer, add="+")
        self.show_login()

    # ---- Ekran geçişleri -------------------------------------------------
    def _switch(self, frame_cls) -> None:
        if self._frame is not None:
            self._frame.destroy()
        self._frame = frame_cls(self)
        self._frame.pack(fill="both", expand=True)

    def show_login(self) -> None:
        self._switch(LoginFrame)

    def show_main(self) -> None:
        self._switch(MainFrame)
        self._reset_lock_timer()

    # ---- Kilitleme -------------------------------------------------------
    def lock(self) -> None:
        if self._lock_job is not None:
            self.after_cancel(self._lock_job)
            self._lock_job = None
        self.vault.lock()
        self.clear_clipboard()
        self.show_login()

    def _reset_lock_timer(self, _event=None) -> None:
        if not self.vault.is_unlocked:
            return
        if self._lock_job is not None:
            self.after_cancel(self._lock_job)
        self._lock_job = self.after(AUTO_LOCK_MS, self.lock)

    # ---- Pano --------------------------------------------------------------
    def copy_to_clipboard(self, value: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(value)
        self._copied_value = value
        if self._clipboard_job is not None:
            self.after_cancel(self._clipboard_job)
        self._clipboard_job = self.after(CLIPBOARD_CLEAR_MS, self.clear_clipboard)

    def clear_clipboard(self) -> None:
        if self._clipboard_job is not None:
            self.after_cancel(self._clipboard_job)
            self._clipboard_job = None
        if self._copied_value is None:
            return
        try:
            current = self.clipboard_get()
        except tk.TclError:
            current = self._copied_value  # Pano okunamadıysa güvenli tarafta kal: yine de temizle
        # Kullanıcı bu arada başka bir metin kopyaladıysa ona dokunma
        if current == self._copied_value:
            # Tek başına clipboard_clear() sistem panosunu her zaman boşaltmaz
            # (Windows'ta ve pano yöneticisi olan Linux masaüstlerinde içerik kalır).
            # Bu yüzden panonun üzerine boş metin yazıp update() ile değişikliği
            # hemen işletim sistemine iletiyoruz.
            self.clipboard_clear()
            self.clipboard_append("")
            self.update()
            if isinstance(self._frame, MainFrame):
                self._frame.status.config(text="Pano temizlendi.")
        self._copied_value = None

    # ---- Yardımcılar -------------------------------------------------------
    def run_busy(self, func):
        """Argon2 birkaç yüz ms sürer; bu sırada imleci 'bekle' yap."""
        self.config(cursor="watch")
        self.update_idletasks()
        try:
            return func()
        finally:
            self.config(cursor="")

    def _on_close(self) -> None:
        self.clear_clipboard()
        self.vault.lock()
        self.destroy()


class LoginFrame(ttk.Frame):
    """Kasa yoksa oluşturma, varsa açma ekranı."""

    def __init__(self, app: App):
        super().__init__(app, padding=40)
        self.app = app
        self.creating = not app.vault.exists

        box = ttk.Frame(self)
        box.place(relx=0.5, rely=0.45, anchor="center")

        ttk.Label(box, text="Şifre Kasası", font=("TkDefaultFont", 18, "bold")).pack(pady=(0, 4))
        subtitle = ("Yeni bir kasa oluştur: güçlü bir ana parola belirle."
                    if self.creating else "Kasayı açmak için ana parolanı gir.")
        ttk.Label(box, text=subtitle).pack(pady=(0, 16))

        ttk.Label(box, text="Ana parola").pack(anchor="w")
        self.password = ttk.Entry(box, show="•", width=34)
        self.password.pack(fill="x")
        self.password.bind("<Return>", lambda _e: self._submit())

        self.confirm: ttk.Entry | None = None
        if self.creating:
            self.strength = ttk.Label(box, text="")
            self.strength.pack(anchor="w")
            self.password.bind("<KeyRelease>",
                               lambda _e: update_strength_label(self.strength, self.password.get()))
            ttk.Label(box, text="Ana parola (tekrar)").pack(anchor="w", pady=(8, 0))
            self.confirm = ttk.Entry(box, show="•", width=34)
            self.confirm.pack(fill="x")
            self.confirm.bind("<Return>", lambda _e: self._submit())
            ttk.Label(box, text="Ana parolayı unutursan kasa kurtarılamaz!",
                      foreground="#7f8c8d").pack(anchor="w", pady=(6, 0))

        self.error = ttk.Label(box, text="", foreground=ERROR_COLOR)
        self.error.pack(anchor="w", pady=(6, 0))

        ttk.Button(box, text="Kasayı oluştur" if self.creating else "Aç",
                   command=self._submit).pack(fill="x", pady=(10, 0))
        self.password.focus_set()

    def _submit(self) -> None:
        password = self.password.get()
        self.error.config(text="")

        if self.creating:
            if len(password) < MIN_MASTER_LENGTH:
                self.error.config(text=f"Ana parola en az {MIN_MASTER_LENGTH} karakter olmalı.")
                return
            if password != self.confirm.get():
                self.error.config(text="Parolalar eşleşmiyor.")
                return
            self.app.run_busy(lambda: self.app.vault.create(password))
        else:
            try:
                self.app.run_busy(lambda: self.app.vault.unlock(password))
            except WrongPasswordError:
                self.error.config(text="Ana parola yanlış.")
                self.password.delete(0, "end")
                return
            except (VaultError, sqlite3.DatabaseError, KeyError) as exc:
                messagebox.showerror("Hata", f"Kasa dosyası okunamadı:\n{exc}", parent=self)
                return
        self.app.show_main()


class MainFrame(ttk.Frame):
    """Kayıt listesi, arama ve işlem butonları."""

    def __init__(self, app: App):
        super().__init__(app, padding=12)
        self.app = app
        self.entries: dict[str, Entry] = {}

        # Üst çubuk: arama + kilitle
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Ara:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh())
        ttk.Entry(top, textvariable=self.search_var, width=30).pack(side="left", padx=6)
        ttk.Button(top, text="Kilitle", command=app.lock).pack(side="right")
        ttk.Button(top, text="Ana parolayı değiştir",
                   command=self._change_master).pack(side="right", padx=6)

        # Tablo
        table = ttk.Frame(self)
        table.pack(fill="both", expand=True, pady=(10, 0))
        self.tree = ttk.Treeview(table, columns=("site", "username"), show="headings",
                                 selectmode="browse")
        self.tree.heading("site", text="Site / Uygulama")
        self.tree.heading("username", text="Kullanıcı adı")
        self.tree.column("site", width=300)
        self.tree.column("username", width=300)
        scrollbar = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda _e: self._edit())
        self.tree.bind("<Delete>", lambda _e: self._delete())

        # Butonlar
        buttons = ttk.Frame(self)
        buttons.pack(fill="x", pady=(10, 0))
        actions = [
            ("Ekle", self._add),
            ("Düzenle", self._edit),
            ("Sil", self._delete),
            ("Kullanıcı adını kopyala", self._copy_username),
            ("Şifreyi kopyala", self._copy_password),
        ]
        for text, command in actions:
            ttk.Button(buttons, text=text, command=command).pack(side="left", padx=(0, 6))

        self.status = ttk.Label(self, text="", foreground="#555555")
        self.status.pack(anchor="w", pady=(8, 0))
        self.refresh()

    def refresh(self) -> None:
        query = self.search_var.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        self.entries.clear()
        for entry in self.app.vault.list_entries():
            if query and query not in entry.site.lower() and query not in entry.username.lower():
                continue
            iid = str(entry.id)
            self.entries[iid] = entry
            self.tree.insert("", "end", iid=iid, values=(entry.site, entry.username))
        self.status.config(text=f"{len(self.entries)} kayıt")

    def _selected(self) -> Entry | None:
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("Seçim yok", "Önce listeden bir kayıt seç.", parent=self)
            return None
        return self.entries[selection[0]]

    def _add(self) -> None:
        dialog = EntryDialog(self, "Yeni kayıt")
        if dialog.result:
            self.app.vault.add(dialog.result)
            self.refresh()

    def _edit(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        dialog = EntryDialog(self, "Kaydı düzenle", entry)
        if dialog.result:
            dialog.result.id = entry.id
            self.app.vault.update(dialog.result)
            self.refresh()

    def _delete(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        if messagebox.askyesno("Sil", f"'{entry.site}' kaydı silinsin mi?", parent=self):
            self.app.vault.delete(entry.id)
            self.refresh()

    def _copy_username(self) -> None:
        entry = self._selected()
        if entry:
            self.app.copy_to_clipboard(entry.username)
            self.status.config(text="Kullanıcı adı kopyalandı.")

    def _copy_password(self) -> None:
        entry = self._selected()
        if entry:
            self.app.copy_to_clipboard(entry.password)
            self.status.config(
                text=f"Şifre kopyalandı. {CLIPBOARD_CLEAR_MS // 1000} sn sonra panodan silinecek.")

    def _change_master(self) -> None:
        ChangeMasterDialog(self, self.app)


class _Dialog(tk.Toplevel):
    """Modal pencereler için ortak taban sınıf."""

    def __init__(self, parent, title: str):
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent.winfo_toplevel())
        self.bind("<Escape>", lambda _e: self.destroy())
        self.body = ttk.Frame(self, padding=16)
        self.body.pack(fill="both", expand=True)

    def run_modal(self, focus_widget) -> None:
        self.wait_visibility()
        self.grab_set()
        focus_widget.focus_set()
        self.wait_window()


class EntryDialog(_Dialog):
    """Kayıt ekleme / düzenleme penceresi. Sonuç `self.result` içinde döner."""

    def __init__(self, parent, title: str, entry: Entry | None = None):
        super().__init__(parent, title)
        self.result: Entry | None = None
        body = self.body

        ttk.Label(body, text="Site / uygulama").grid(row=0, column=0, sticky="w", pady=4)
        self.site = ttk.Entry(body, width=40)
        self.site.grid(row=0, column=1, sticky="ew", pady=4)

        ttk.Label(body, text="Kullanıcı adı").grid(row=1, column=0, sticky="w", pady=4)
        self.username = ttk.Entry(body, width=40)
        self.username.grid(row=1, column=1, sticky="ew", pady=4)

        ttk.Label(body, text="Şifre").grid(row=2, column=0, sticky="w", pady=4)
        pw_row = ttk.Frame(body)
        pw_row.grid(row=2, column=1, sticky="ew", pady=4)
        self.password = ttk.Entry(pw_row, show="•", width=26)
        self.password.pack(side="left", fill="x", expand=True)
        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(pw_row, text="Göster", variable=self.show_var,
                        command=self._toggle_visibility).pack(side="left", padx=6)
        ttk.Button(pw_row, text="Üret", command=self._generate).pack(side="left")

        self.strength = ttk.Label(body, text="")
        self.strength.grid(row=3, column=1, sticky="w")
        self.password.bind("<KeyRelease>", lambda _e: self._update_strength())

        ttk.Label(body, text="Notlar").grid(row=4, column=0, sticky="nw", pady=4)
        self.notes = tk.Text(body, width=40, height=4, wrap="word")
        self.notes.grid(row=4, column=1, sticky="ew", pady=4)

        self.error = ttk.Label(body, text="", foreground=ERROR_COLOR)
        self.error.grid(row=5, column=1, sticky="w")

        buttons = ttk.Frame(body)
        buttons.grid(row=6, column=1, sticky="e", pady=(8, 0))
        ttk.Button(buttons, text="İptal", command=self.destroy).pack(side="right")
        ttk.Button(buttons, text="Kaydet", command=self._save).pack(side="right", padx=6)

        if entry is not None:
            self.site.insert(0, entry.site)
            self.username.insert(0, entry.username)
            self.password.insert(0, entry.password)
            self.notes.insert("1.0", entry.notes)
            self._update_strength()

        self.run_modal(self.site)

    def _toggle_visibility(self) -> None:
        self.password.config(show="" if self.show_var.get() else "•")

    def _generate(self) -> None:
        self.password.delete(0, "end")
        self.password.insert(0, generate_password())
        self._update_strength()

    def _update_strength(self) -> None:
        update_strength_label(self.strength, self.password.get())

    def _save(self) -> None:
        site = self.site.get().strip()
        password = self.password.get()
        if not site or not password:
            self.error.config(text="Site ve şifre alanları boş bırakılamaz.")
            return
        self.result = Entry(site=site, username=self.username.get().strip(),
                            password=password, notes=self.notes.get("1.0", "end-1c"))
        self.destroy()


class ChangeMasterDialog(_Dialog):
    def __init__(self, parent, app: App):
        super().__init__(parent, "Ana parolayı değiştir")
        self.app = app
        body = self.body

        self.fields: list[ttk.Entry] = []
        labels = ["Mevcut ana parola", "Yeni ana parola", "Yeni ana parola (tekrar)"]
        for row, text in enumerate(labels):
            ttk.Label(body, text=text).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 8))
            field = ttk.Entry(body, show="•", width=30)
            field.grid(row=row, column=1, pady=4)
            self.fields.append(field)
        self.old, self.new, self.confirm = self.fields

        self.strength = ttk.Label(body, text="")
        self.strength.grid(row=3, column=1, sticky="w")
        self.new.bind("<KeyRelease>",
                      lambda _e: update_strength_label(self.strength, self.new.get()))

        self.error = ttk.Label(body, text="", foreground=ERROR_COLOR)
        self.error.grid(row=4, column=0, columnspan=2, sticky="w")

        buttons = ttk.Frame(body)
        buttons.grid(row=5, column=1, sticky="e", pady=(8, 0))
        ttk.Button(buttons, text="İptal", command=self.destroy).pack(side="right")
        ttk.Button(buttons, text="Değiştir", command=self._save).pack(side="right", padx=6)

        self.run_modal(self.old)

    def _save(self) -> None:
        new = self.new.get()
        if len(new) < MIN_MASTER_LENGTH:
            self.error.config(text=f"Yeni parola en az {MIN_MASTER_LENGTH} karakter olmalı.")
            return
        if new != self.confirm.get():
            self.error.config(text="Yeni parolalar eşleşmiyor.")
            return
        try:
            self.app.run_busy(
                lambda: self.app.vault.change_master_password(self.old.get(), new))
        except WrongPasswordError:
            self.error.config(text="Mevcut ana parola yanlış.")
            return
        messagebox.showinfo("Tamam", "Ana parola değiştirildi.", parent=self)
        self.destroy()