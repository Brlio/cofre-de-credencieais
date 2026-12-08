# -*- coding: utf-8 -*-
"""
Cofre — gerenciador de senhas local e criptografado para Windows.

* Tudo fica só no seu computador (%APPDATA%\\Cofre\\cofre.vault).
* Criptografia AES-256-GCM; chave derivada da senha mestra com scrypt.
* Salvamento automático a cada alteração (com backup da versão anterior).
* Bloqueia ao minimizar e após 1 minuto sem uso (configurável).
* Desbloqueio opcional com Windows Hello (rosto, digital ou PIN).
* Área de transferência limpa sozinha e fora do histórico do Windows (Win+V).
"""
import os
import sys
import json
import time
import uuid
import queue
import base64
import shutil
import string
import secrets
import asyncio
import threading
import webbrowser
import ctypes
from ctypes import wintypes
import tkinter as tk
from tkinter import messagebox

import customtkinter as ctk
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag

try:
    from winrt.windows.security.credentials.ui import (
        UserConsentVerifier,
        UserConsentVerifierAvailability,
        UserConsentVerificationResult,
    )
    HAS_WINRT = True
except Exception:  # pacote ausente: o app funciona só com senha
    HAS_WINRT = False

# ----------------------------------------------------------------------------
# Caminhos e constantes
# ----------------------------------------------------------------------------
APP_NAME = "Cofre"
APP_DIR = os.environ.get("COFRE_DIR") or os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), APP_NAME)
VAULT_PATH = os.path.join(APP_DIR, "cofre.vault")
BACKUP_PATH = VAULT_PATH + ".bak"
HELLO_PATH = os.path.join(APP_DIR, "hello.key")
AAD = b"Cofre-vault-v1"
HELLO_ENTROPY = b"Cofre-WindowsHello-v1"
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 17, 8, 1

# Paleta
BG = "#0e1016"
SIDEBAR = "#131620"
PANEL = "#161a24"
CARD = "#1c2130"
CARD_HOVER = "#232a3c"
FIELD = "#10131b"
BORDER = "#2a3145"
ACCENT = "#7c6cf2"
ACCENT_HOVER = "#6a59e6"
TEXT = "#e8eaf2"
MUTED = "#8b92a8"
DANGER = "#e5484d"
SUCCESS = "#30a46c"
WARN = "#f5a524"

# (nome, ícone, campos) — campo = (chave, rótulo, tipo)
# tipos: text | secret | password (com gerador) | url
CATEGORIES = {
    "login": ("Login", "🌐", [
        ("username", "Usuário", "text"),
        ("email", "E-mail", "text"),
        ("password", "Senha", "password"),
        ("url", "Site", "url"),
        ("totp", "Chave 2FA / códigos de recuperação", "secret"),
    ]),
    "card": ("Cartão", "💳", [
        ("holder", "Nome no cartão", "text"),
        ("number", "Número do cartão", "secret"),
        ("expiry", "Validade (MM/AA)", "text"),
        ("cvv", "CVV", "secret"),
        ("pin", "PIN / senha", "secret"),
        ("brand", "Bandeira / banco emissor", "text"),
    ]),
    "bank": ("Banco", "🏦", [
        ("bank", "Banco", "text"),
        ("agency", "Agência", "text"),
        ("account", "Conta", "text"),
        ("username", "Usuário / CPF de acesso", "text"),
        ("password", "Senha", "password"),
        ("pix", "Chave Pix", "text"),
        ("url", "Site / app", "url"),
    ]),
    "wifi": ("Wi-Fi", "📶", [
        ("ssid", "Nome da rede", "text"),
        ("password", "Senha", "password"),
        ("security", "Segurança (WPA2, WPA3…)", "text"),
    ]),
    "id": ("Documento", "🪪", [
        ("number", "Número", "secret"),
        ("name", "Nome", "text"),
        ("issuer", "Órgão emissor", "text"),
        ("issued", "Data de emissão", "text"),
        ("expires", "Validade", "text"),
    ]),
    "note": ("Nota segura", "📝", []),
    "other": ("Outro", "🔑", [
        ("username", "Usuário", "text"),
        ("password", "Senha", "password"),
        ("url", "Site", "url"),
    ]),
}
SUBTITLE_KEYS = ("username", "email", "holder", "bank", "ssid", "name", "url")

DEFAULT_SETTINGS = {
    "lock_seconds": 60,
    "lock_on_minimize": True,
    "clipboard_seconds": 30,
}


def now_str():
    return time.strftime("%d/%m/%Y %H:%M")


def b64e(b):
    return base64.b64encode(b).decode("ascii")


def b64d(s):
    return base64.b64decode(s.encode("ascii"))


# ----------------------------------------------------------------------------
# Windows: DPAPI, área de transferência, instância única
# ----------------------------------------------------------------------------
class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


_crypt32 = ctypes.windll.crypt32
_kernel32 = ctypes.windll.kernel32
_user32 = ctypes.windll.user32

_crypt32.CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
                                      ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
_crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                                        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
_kernel32.LocalFree.argtypes = [ctypes.c_void_p]
_kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
_kernel32.GlobalAlloc.restype = ctypes.c_void_p
_kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
_kernel32.GlobalLock.restype = ctypes.c_void_p
_kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
_kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
_kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_user32.OpenClipboard.argtypes = [wintypes.HWND]
_user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
_user32.SetClipboardData.restype = ctypes.c_void_p
_user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
_user32.GetClipboardSequenceNumber.restype = wintypes.DWORD


def _blob(data):
    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_protect(data, entropy):
    inb, _k1 = _blob(data)
    ent, _k2 = _blob(entropy)
    out = DATA_BLOB()
    if not _crypt32.CryptProtectData(ctypes.byref(inb), APP_NAME, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def dpapi_unprotect(data, entropy):
    inb, _k1 = _blob(data)
    ent, _k2 = _blob(entropy)
    out = DATA_BLOB()
    if not _crypt32.CryptUnprotectData(ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _open_clipboard():
    for _ in range(20):
        if _user32.OpenClipboard(None):
            return True
        time.sleep(0.02)
    return False


def _set_clip_bytes(fmt, data):
    h = _kernel32.GlobalAlloc(0x0002, len(data))  # GMEM_MOVEABLE
    p = _kernel32.GlobalLock(h)
    ctypes.memmove(p, data, len(data))
    _kernel32.GlobalUnlock(h)
    if not _user32.SetClipboardData(fmt, h):
        _kernel32.GlobalFree(h)


def secure_copy(text):
    """Copia texto sem entrar no histórico (Win+V) nem na nuvem. Retorna o nº de sequência."""
    if not _open_clipboard():
        return None
    try:
        _user32.EmptyClipboard()
        _set_clip_bytes(13, text.encode("utf-16-le") + b"\x00\x00")  # CF_UNICODETEXT
        zero = (0).to_bytes(4, "little")
        _set_clip_bytes(_user32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing"), zero)
        _set_clip_bytes(_user32.RegisterClipboardFormatW("CanIncludeInClipboardHistory"), zero)
        _set_clip_bytes(_user32.RegisterClipboardFormatW("CanUploadToCloudClipboard"), zero)
    finally:
        _user32.CloseClipboard()
    return _user32.GetClipboardSequenceNumber()


def clear_clipboard_if(seq):
    if seq is None or _user32.GetClipboardSequenceNumber() != seq:
        return  # o usuário já copiou outra coisa; não mexe
    if _open_clipboard():
        try:
            _user32.EmptyClipboard()
        finally:
            _user32.CloseClipboard()


_MUTEX = None


def ensure_single_instance():
    global _MUTEX
    import hashlib
    tag = hashlib.sha1(os.path.normcase(APP_DIR).encode("utf-8")).hexdigest()[:12]
    _MUTEX = _kernel32.CreateMutexW(None, False, "Local\\CofreSenhasApp_" + tag)
    return ctypes.GetLastError() != 183  # ERROR_ALREADY_EXISTS


# ----------------------------------------------------------------------------
# Cofre criptografado
# ----------------------------------------------------------------------------
class Vault:
    def __init__(self):
        self.key = None
        self.salt = None
        self.data = None

    @staticmethod
    def exists():
        return os.path.exists(VAULT_PATH)

    @staticmethod
    def derive(password, salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P):
        return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))

    def create(self, password):
        os.makedirs(APP_DIR, exist_ok=True)
        self.salt = secrets.token_bytes(16)
        self.key = self.derive(password, self.salt)
        self.data = {"entries": [], "settings": dict(DEFAULT_SETTINGS), "created": now_str()}
        self.save()

    def _read(self):
        with open(VAULT_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def _decrypt(self, doc, key):
        plain = AESGCM(key).decrypt(b64d(doc["nonce"]), b64d(doc["ct"]), AAD)
        data = json.loads(plain.decode("utf-8"))
        data.setdefault("entries", [])
        s = dict(DEFAULT_SETTINGS)
        s.update(data.get("settings", {}))
        data["settings"] = s
        return data

    def unlock(self, password):
        doc = self._read()
        k = doc["kdf"]
        salt = b64d(k["salt"])
        key = self.derive(password, salt, k["n"], k["r"], k["p"])
        try:
            self.data = self._decrypt(doc, key)
        except InvalidTag:
            return False
        self.key, self.salt = key, salt
        return True

    def unlock_with_key(self, key):
        doc = self._read()
        try:
            self.data = self._decrypt(doc, key)
        except InvalidTag:
            return False
        self.key, self.salt = key, b64d(doc["kdf"]["salt"])
        return True

    def save(self):
        if self.key is None or self.data is None:
            return
        nonce = secrets.token_bytes(12)
        plain = json.dumps(self.data, ensure_ascii=False).encode("utf-8")
        doc = {
            "app": APP_NAME, "version": 1,
            "kdf": {"name": "scrypt", "salt": b64e(self.salt), "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P},
            "nonce": b64e(nonce),
            "ct": b64e(AESGCM(self.key).encrypt(nonce, plain, AAD)),
        }
        tmp = VAULT_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
            fh.flush()
            os.fsync(fh.fileno())
        if os.path.exists(VAULT_PATH):
            shutil.copy2(VAULT_PATH, BACKUP_PATH)
        os.replace(tmp, VAULT_PATH)

    def change_password(self, new_password):
        self.salt = secrets.token_bytes(16)
        self.key = self.derive(new_password, self.salt)
        self.save()
        if os.path.exists(BACKUP_PATH):  # backup antigo usa a senha velha
            os.remove(BACKUP_PATH)

    def lock(self):
        self.key = None
        self.data = None

    # Windows Hello: a chave fica protegida pelo DPAPI (só seu usuário do Windows lê)
    def hello_enabled(self):
        return os.path.exists(HELLO_PATH)

    def hello_store(self):
        with open(HELLO_PATH, "wb") as fh:
            fh.write(dpapi_protect(self.key, HELLO_ENTROPY))

    @staticmethod
    def hello_load():
        with open(HELLO_PATH, "rb") as fh:
            return dpapi_unprotect(fh.read(), HELLO_ENTROPY)

    @staticmethod
    def hello_remove():
        if os.path.exists(HELLO_PATH):
            os.remove(HELLO_PATH)


# ----------------------------------------------------------------------------
# Senhas: gerador e força
# ----------------------------------------------------------------------------
SYMBOLS = "!@#$%&*?-_=+.:;"


def generate_password(length=20, upper=True, lower=True, digits=True, symbols=True):
    pools = []
    if lower:
        pools.append(string.ascii_lowercase)
    if upper:
        pools.append(string.ascii_uppercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append(SYMBOLS)
    if not pools:
        pools = [string.ascii_lowercase]
    alphabet = "".join(pools)
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if length < len(pools) or all(any(c in p for c in pw) for p in pools):
            return pw


def strength(pw):
    """Retorna (0..1, rótulo, cor)."""
    if not pw:
        return 0.0, "", MUTED
    pool = 0
    if any(c.islower() for c in pw):
        pool += 26
    if any(c.isupper() for c in pw):
        pool += 26
    if any(c.isdigit() for c in pw):
        pool += 10
    if any(not c.isalnum() for c in pw):
        pool += 33
    import math
    bits = len(pw) * math.log2(max(pool, 2))
    if len(set(pw)) <= 2:
        bits = min(bits, 10)
    if bits < 28:
        return 0.15, "Muito fraca", DANGER
    if bits < 40:
        return 0.35, "Fraca", DANGER
    if bits < 60:
        return 0.6, "Razoável", WARN
    if bits < 80:
        return 0.82, "Forte", SUCCESS
    return 1.0, "Muito forte", SUCCESS


# ----------------------------------------------------------------------------
# Aplicativo
# ----------------------------------------------------------------------------
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title("Cofre — Senhas")
        scale = self._get_window_scaling() if hasattr(self, "_get_window_scaling") else 1.0
        sw, sh = self.winfo_screenwidth() / scale, self.winfo_screenheight() / scale
        w, h = int(min(1200, sw * 0.92)), int(min(740, sh * 0.85))
        self.geometry(f"{w}x{h}+{int((sw - w) / 2)}+{max(int((sh - h) / 2) - 20, 0)}")
        self.minsize(min(980, w), min(560, h))
        self.configure(fg_color=BG)
        base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
        for ico in (os.path.join(base, "cofre.ico"), os.path.join(base, "assets", "cofre.ico")):
            if os.path.exists(ico):
                try:
                    self.iconbitmap(ico)
                except Exception:
                    pass
                break

        self.F =lambda size=13, weight="normal": ctk.CTkFont(family="Segoe UI", size=size, weight=weight)
        self.vault = Vault()
        self.unlocked = False
        self.q = queue.Queue()
        self.last_activity = time.monotonic()
        self.save_job = None
        self.clip_seq = None
        self.clip_job = None
        self.fails = 0
        self.wait_until = 0.0
        self.hello_available = False
        self.hello_busy = False
        self.hello_auto_done = False
        self.screen = None
        self.current_id = None
        self.filter = "all"
        self.search_var = tk.StringVar()
        self.list_frame = None
        self.search_var.trace_add("write", lambda *a: self.refresh_list())
        self.list_buttons = {}
        self.filter_buttons = {}
        self.lock_label = None
        self.status_label = None
        self.toast_widget = None

        for ev in ("<KeyPress>", "<Motion>", "<ButtonPress>", "<MouseWheel>"):
            self.bind_all(ev, self._activity, add="+")
        self.bind("<Unmap>", self._on_unmap)
        self.bind("<Map>", self._on_map)
        self.bind_all("<Control-n>", lambda e: self.unlocked and self.new_entry_dialog())
        self.bind_all("<Control-f>", lambda e: self.unlocked and self._focus_search())
        self.bind_all("<Control-l>", lambda e: self.unlocked and self.lock("Bloqueado por você."))
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._check_hello_async()
        if Vault.exists():
            self.show_lock()
        else:
            self.show_setup()
        self.after(250, self._tick)

    # ------------------------------------------------------------- utilidades
    @property
    def settings(self):
        return self.vault.data["settings"]

    def _focus_later(self, w, ms=100):
        self.after(ms, lambda: w.winfo_exists() and w.focus_set())

    def _activity(self, _e=None):
        self.last_activity = time.monotonic()

    def _new_screen(self):
        for w in self.winfo_children():
            if isinstance(w, (ctk.CTkToplevel, tk.Toplevel)):
                w.destroy()
        if self.screen is not None:
            self.screen.destroy()
        self.toast_widget = None
        self.screen = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.screen.pack(fill="both", expand=True)
        return self.screen

    def _entry(self, parent, placeholder="", show="", width=340, height=42):
        return ctk.CTkEntry(parent, placeholder_text=placeholder, show=show, width=width, height=height,
                            fg_color=FIELD, border_color=BORDER, border_width=1, corner_radius=10,
                            text_color=TEXT, font=self.F(14))

    def _button(self, parent, text, command, primary=True, width=340, height=42, **kw):
        if primary:
            return ctk.CTkButton(parent, text=text, command=command, width=width, height=height, corner_radius=10,
                                 fg_color=ACCENT, hover_color=ACCENT_HOVER, text_color="white",
                                 font=self.F(14, "bold"), **kw)
        return ctk.CTkButton(parent, text=text, command=command, width=width, height=height, corner_radius=10,
                             fg_color=CARD, hover_color=CARD_HOVER, text_color=TEXT, border_width=1,
                             border_color=BORDER, font=self.F(13), **kw)

    def _icon_button(self, parent, text, command, tip_color=MUTED):
        return ctk.CTkButton(parent, text=text, command=command, width=38, height=38, corner_radius=10,
                             fg_color=CARD, hover_color=CARD_HOVER, text_color=tip_color, font=self.F(15))

    def toast(self, msg, color=SUCCESS):
        if self.toast_widget is not None:
            try:
                self.toast_widget.destroy()
            except Exception:
                pass
        t = ctk.CTkLabel(self, text="  " + msg + "  ", fg_color=CARD, corner_radius=12, text_color=color,
                         font=self.F(13, "bold"), height=38)
        t.place(relx=0.5, rely=0.96, anchor="s")
        self.toast_widget = t
        self.after(2200, lambda: t.winfo_exists() and t.destroy())

    def copy(self, value, what="Copiado"):
        if not value:
            self.toast("Campo vazio", MUTED)
            return
        self.clip_seq = secure_copy(value)
        secs = self.settings["clipboard_seconds"] if self.unlocked else 30
        if self.clip_job:
            self.after_cancel(self.clip_job)
        self.clip_job = self.after(secs * 1000, self._clear_clip)
        self.toast(f"{what}! Será apagado em {secs}s")

    def _clear_clip(self):
        self.clip_job = None
        clear_clipboard_if(self.clip_seq)
        self.clip_seq = None

    # --------------------------------------------------------- Windows Hello
    def _check_hello_async(self):
        if not HAS_WINRT:
            return

        def run():
            try:
                r = asyncio.run(UserConsentVerifier.check_availability_async())
                ok = r == UserConsentVerifierAvailability.AVAILABLE
            except Exception:
                ok = False
            self.q.put(lambda: self._hello_availability(ok))

        threading.Thread(target=run, daemon=True).start()

    def _hello_availability(self, ok):
        self.hello_available = ok
        if not self.unlocked and Vault.exists() and self.vault.hello_enabled():
            self.show_lock(getattr(self, "_lock_reason", ""))

    def hello_verify(self, message, callback):
        if self.hello_busy or not HAS_WINRT:
            return
        self.hello_busy = True

        def run():
            try:
                r = asyncio.run(UserConsentVerifier.request_verification_async(message))
                ok = r == UserConsentVerificationResult.VERIFIED
            except Exception:
                ok = False
            self.q.put(lambda: self._hello_done(callback, ok))

        threading.Thread(target=run, daemon=True).start()

    def _hello_done(self, callback, ok):
        self.hello_busy = False
        self.lift()
        self.focus_force()
        callback(ok)

    def unlock_with_hello(self):
        def done(ok):
            if not ok:
                self._lock_error("Windows Hello não confirmou. Use a senha mestra.")
                return
            try:
                key = Vault.hello_load()
                if self.vault.unlock_with_key(key):
                    self._unlocked()
                    return
            except Exception:
                pass
            Vault.hello_remove()
            self._lock_error("O Windows Hello precisa ser ativado de novo. Entre com a senha.")
        self.hello_verify("Desbloquear o Cofre", done)

    # ---------------------------------------------------------- telas iniciais
    def _card(self, parent):
        card = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=20, border_width=1, border_color=BORDER)
        card.place(relx=0.5, rely=0.5, anchor="center")
        return card

    def show_setup(self):
        s = self._new_screen()
        card = self._card(s)
        ctk.CTkLabel(card, text="🔐", font=self.F(54)).pack(pady=(34, 0), padx=60)
        ctk.CTkLabel(card, text="Bem-vindo ao Cofre", font=self.F(26, "bold"), text_color=TEXT).pack(pady=(6, 4))
        ctk.CTkLabel(card, text="Crie sua senha mestra. Ela protege tudo e\nnão pode ser recuperada — não a esqueça.",
                     font=self.F(13), text_color=MUTED, justify="center").pack(pady=(0, 18))
        pw1 = self._entry(card, "Senha mestra", "•")
        pw1.pack(pady=5)
        bar = ctk.CTkProgressBar(card, width=340, height=6, progress_color=MUTED, fg_color=FIELD)
        bar.set(0)
        bar.pack(pady=(6, 0))
        lbl = ctk.CTkLabel(card, text="Use 12+ caracteres, misture letras, números e símbolos",
                           font=self.F(12), text_color=MUTED)
        lbl.pack(pady=(2, 6))
        pw2 = self._entry(card, "Confirme a senha mestra", "•")
        pw2.pack(pady=5)
        err = ctk.CTkLabel(card, text="", font=self.F(12), text_color=DANGER)
        err.pack(pady=(4, 0))

        def on_key(_e=None):
            v, txt, col = strength(pw1.get())
            bar.set(v)
            bar.configure(progress_color=col)
            lbl.configure(text=txt or "Use 12+ caracteres, misture letras, números e símbolos",
                          text_color=col if txt else MUTED)

        def create(_e=None):
            a, b = pw1.get(), pw2.get()
            if len(a) < 8:
                err.configure(text="A senha mestra precisa ter pelo menos 8 caracteres.")
                return
            if a != b:
                err.configure(text="As senhas não coincidem.")
                return
            btn.configure(state="disabled", text="Criando cofre…")
            self.update_idletasks()
            self.vault.create(a)
            self._unlocked()

        pw1.bind("<KeyRelease>", on_key)
        pw1.bind("<Return>", lambda e: pw2.focus_set())
        pw2.bind("<Return>", create)
        btn = self._button(card, "Criar cofre", create)
        btn.pack(pady=(10, 34), padx=50)
        self._focus_later(pw1)

    def show_lock(self, reason=""):
        self._lock_reason = reason
        s = self._new_screen()
        card = self._card(s)
        ctk.CTkLabel(card, text="🔒", font=self.F(54)).pack(pady=(34, 0), padx=60)
        ctk.CTkLabel(card, text="Cofre bloqueado", font=self.F(26, "bold"), text_color=TEXT).pack(pady=(6, 2))
        ctk.CTkLabel(card, text=reason or "Digite sua senha mestra para continuar.", font=self.F(13),
                     text_color=MUTED).pack(pady=(0, 18))
        pw = self._entry(card, "Senha mestra", "•")
        pw.pack(pady=5)
        self.lock_err = ctk.CTkLabel(card, text="", font=self.F(12), text_color=DANGER, wraplength=340)
        self.lock_err.pack(pady=(4, 0))

        def do_unlock(_e=None):
            wait = self.wait_until - time.monotonic()
            if wait > 0:
                self._lock_error(f"Muitas tentativas. Aguarde {int(wait) + 1}s.")
                return
            btn.configure(state="disabled", text="Verificando…")
            self.update_idletasks()
            try:
                ok = self.vault.unlock(pw.get())
            except Exception as ex:
                ok = False
                self._lock_error(f"Não foi possível ler o cofre: {ex}")
            if ok:
                self.fails = 0
                self._unlocked()
                return
            self.fails += 1
            if self.fails >= 3:
                self.wait_until = time.monotonic() + min(5 * (self.fails - 2), 60)
            btn.configure(state="normal", text="Desbloquear")
            pw.delete(0, "end")
            if not self.lock_err.cget("text").startswith("Não foi possível"):
                self._lock_error("Senha incorreta.")

        pw.bind("<Return>", do_unlock)
        btn = self._button(card, "Desbloquear", do_unlock)
        btn.pack(pady=(10, 6), padx=50)
        if self.vault.hello_enabled() and self.hello_available:
            self._button(card, "🙂  Entrar com Windows Hello", self.unlock_with_hello, primary=False).pack(pady=(4, 6))
        ctk.CTkLabel(card, text="🔐 Criptografia AES-256 · dados só neste computador", font=self.F(11),
                     text_color=MUTED).pack(pady=(10, 26))
        self._focus_later(pw)
        self.hello_auto_done = False
        if self.state() != "iconic":
            self.after(400, self._auto_hello)

    def _auto_hello(self):
        if (not self.unlocked and not self.hello_auto_done and self.vault.hello_enabled()
                and self.hello_available and self.state() != "iconic"):
            self.hello_auto_done = True
            self.unlock_with_hello()

    def _lock_error(self, msg):
        try:
            self.lock_err.configure(text=msg)
        except Exception:
            pass

    def _unlocked(self):
        self.unlocked = True
        self.last_activity = time.monotonic()
        self.current_id = None
        self.filter = "all"
        self.search_var.set("")
        self.show_main()

    # ------------------------------------------------------------ bloqueio
    def lock(self, reason="Bloqueado."):
        if not self.unlocked:
            return
        self.save_now()
        self.unlocked = False
        self.vault.lock()
        self.current_id = None
        self.list_buttons = {}
        self.lock_label = None
        if self.clip_job:
            self.after_cancel(self.clip_job)
        self._clear_clip()
        self.show_lock(reason)

    def _on_unmap(self, e):
        if e.widget is self and self.unlocked and self.settings["lock_on_minimize"]:
            self.after(50, self._check_minimized)

    def _check_minimized(self):
        if self.unlocked and self.state() == "iconic":
            self.lock("Bloqueado ao minimizar.")

    def _on_map(self, e):
        if e.widget is self and not self.unlocked:
            self.after(300, self._auto_hello)

    def _tick(self):
        try:
            while True:
                self.q.get_nowait()()
        except queue.Empty:
            pass
        if self.unlocked:
            limit = self.settings["lock_seconds"]
            idle = time.monotonic() - self.last_activity
            if idle >= limit:
                self.lock("Bloqueado por inatividade.")
            elif self.settings["lock_on_minimize"] and self.state() == "iconic":
                self.lock("Bloqueado ao minimizar.")
            elif self.lock_label is not None:
                left = int(limit - idle)
                txt = f"⏱  Bloqueia em {left // 60}:{left % 60:02d}"
                if self.lock_label.cget("text") != txt:
                    self.lock_label.configure(text=txt, text_color=WARN if left <= 10 else MUTED)
        self.after(250, self._tick)

    def _on_close(self):
        self.save_now()
        self._clear_clip()
        self.destroy()

    # ------------------------------------------------------------ salvamento
    def schedule_save(self):
        if self.save_job:
            self.after_cancel(self.save_job)
        self._status("Salvando…", MUTED)
        self.save_job = self.after(500, self.save_now)

    def save_now(self):
        if self.save_job:
            self.after_cancel(self.save_job)
            self.save_job = None
        if not self.unlocked:
            return
        try:
            self.vault.save()
            self._status("✓ Salvo automaticamente", SUCCESS)
        except Exception as ex:
            self._status("Erro ao salvar!", DANGER)
            messagebox.showerror("Cofre", f"Não foi possível salvar:\n{ex}", parent=self)

    def _status(self, txt, color):
        if self.status_label is not None:
            try:
                self.status_label.configure(text=txt, text_color=color)
            except Exception:
                pass

    # ------------------------------------------------------------ tela principal
    def show_main(self):
        s = self._new_screen()
        s.grid_columnconfigure(2, weight=1)
        s.grid_rowconfigure(0, weight=1)

        # --- barra lateral
        side = ctk.CTkFrame(s, width=236, fg_color=SIDEBAR, corner_radius=0)
        side.grid(row=0, column=0, sticky="nsw")
        side.pack_propagate(False)
        # rodapé primeiro: em telas baixas ele nunca fica escondido
        bottom = ctk.CTkFrame(side, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=14, pady=(4, 12))
        self.lock_label = ctk.CTkLabel(bottom, text="", font=self.F(12), text_color=MUTED, height=22)
        self.lock_label.pack(anchor="w", padx=8, pady=(0, 2))
        ctk.CTkButton(bottom, text="⚙   Configurações", anchor="w", height=32, corner_radius=9,
                      fg_color="transparent", hover_color=CARD, text_color=TEXT, font=self.F(13),
                      command=self.settings_dialog).pack(fill="x")
        ctk.CTkButton(bottom, text="🔒   Bloquear agora", anchor="w", height=32, corner_radius=9,
                      fg_color="transparent", hover_color=CARD, text_color=TEXT, font=self.F(13),
                      command=lambda: self.lock("Bloqueado por você.")).pack(fill="x")

        head = ctk.CTkFrame(side, fg_color="transparent")
        head.pack(fill="x", padx=20, pady=(16, 10))
        ctk.CTkLabel(head, text="🔐", font=self.F(26)).pack(side="left")
        ctk.CTkLabel(head, text=" Cofre", font=self.F(22, "bold"), text_color=TEXT).pack(side="left")
        self._button(side, "＋  Nova entrada", self.new_entry_dialog, width=196, height=42).pack(padx=20, pady=(0, 12))
        ctk.CTkLabel(side, text="ITENS", font=self.F(11, "bold"), text_color=MUTED, height=20) \
            .pack(anchor="w", padx=26)
        self.filter_buttons = {}
        filters = [("all", "🗂", "Todos"), ("fav", "⭐", "Favoritos")] + \
                  [(k, v[1], v[0]) for k, v in CATEGORIES.items()]
        for key, icon, name in filters:
            b = ctk.CTkButton(side, text=f"{icon}   {name}", anchor="w", height=32, corner_radius=9,
                              fg_color="transparent", hover_color=CARD, text_color=TEXT, font=self.F(13),
                              command=lambda k=key: self.set_filter(k))
            b.pack(fill="x", padx=14, pady=0)
            self.filter_buttons[key] = (b, icon, name)
            if key == "fav":
                ctk.CTkLabel(side, text="CATEGORIAS", font=self.F(11, "bold"), text_color=MUTED, height=20) \
                    .pack(anchor="w", padx=26, pady=(10, 0))

        # --- lista
        mid = ctk.CTkFrame(s, width=350, fg_color=PANEL, corner_radius=0)
        mid.grid(row=0, column=1, sticky="nsw")
        mid.pack_propagate(False)
        self.search_entry = ctk.CTkEntry(mid, placeholder_text="🔍  Buscar  (Ctrl+F)",
                                         height=42, corner_radius=10, fg_color=FIELD, border_color=BORDER,
                                         text_color=TEXT, font=self.F(14))
        self.search_entry.pack(fill="x", padx=16, pady=(22, 8))
        self.search_entry.bind("<Escape>", lambda e: self.search_var.set(""))
        self.search_entry.bind("<KeyRelease>", lambda e: self.search_entry.get() != self.search_var.get()
                               and self.search_var.set(self.search_entry.get()))
        self.list_title = ctk.CTkLabel(mid, text="", font=self.F(12, "bold"), text_color=MUTED)
        self.list_title.pack(anchor="w", padx=22, pady=(4, 4))
        self.list_frame = ctk.CTkScrollableFrame(mid, fg_color="transparent", corner_radius=0,
                                                 scrollbar_button_color=CARD, scrollbar_button_hover_color=BORDER)
        self.list_frame.pack(fill="both", expand=True, padx=6, pady=(0, 10))

        # --- detalhes
        self.detail = ctk.CTkFrame(s, fg_color=BG, corner_radius=0)
        self.detail.grid(row=0, column=2, sticky="nsew")

        self.set_filter("all")
        self.render_editor()

    def _focus_search(self):
        self.search_entry.focus_set()
        self.search_entry.select_range(0, "end")

    def set_filter(self, key):
        self.filter = key
        self.refresh_list()

    def _entries(self):
        return self.vault.data["entries"]

    def _get(self, eid):
        for e in self._entries():
            if e["id"] == eid:
                return e
        return None

    def _subtitle(self, e):
        f = e.get("fields", {})
        for k in SUBTITLE_KEYS:
            if f.get(k):
                return f[k]
        return CATEGORIES.get(e["category"], CATEGORIES["other"])[0]

    def _matches(self, e, q):
        if not q:
            return True
        cat = CATEGORIES.get(e["category"], CATEGORIES["other"])
        hidden = {k for k, _l, t in cat[2] if t in ("password", "secret")}
        hay = [e.get("title", ""), e.get("notes", ""), cat[0]]
        hay += [v for k, v in e.get("fields", {}).items() if k not in hidden]
        hay += [c.get("label", "") for c in e.get("custom", [])]
        hay += [c.get("value", "") for c in e.get("custom", []) if not c.get("secret")]
        return any(q in str(h).lower() for h in hay)

    def refresh_list(self):
        if not self.unlocked or self.list_frame is None or not self.list_frame.winfo_exists():
            return
        se = self.search_entry
        if se.get() != self.search_var.get():  # busca limpa via código (Esc, nova entrada)
            se.delete(0, "end")
            if self.search_var.get():
                se.insert(0, self.search_var.get())
            elif self.focus_get() is not se._entry:
                try:
                    se._activate_placeholder()  # devolve o texto "Buscar"
                except Exception:
                    pass
        entries = self._entries()
        counts = {"all": len(entries), "fav": sum(1 for e in entries if e.get("favorite"))}
        for k in CATEGORIES:
            counts[k] = sum(1 for e in entries if e["category"] == k)
        for key, (b, icon, name) in self.filter_buttons.items():
            sel = key == self.filter
            b.configure(text=f"{icon}   {name}" + (f"   ·  {counts[key]}" if counts[key] else ""),
                        fg_color=CARD if sel else "transparent",
                        font=self.F(13, "bold" if sel else "normal"))

        q = self.search_var.get().strip().lower()
        items = [e for e in entries
                 if (self.filter == "all" or (self.filter == "fav" and e.get("favorite")) or e["category"] == self.filter)
                 and self._matches(e, q)]
        items.sort(key=lambda e: (not e.get("favorite"), e.get("title", "").lower()))
        name = self.filter_buttons[self.filter][2]
        self.list_title.configure(text=f"{name.upper()}  ·  {len(items)}" + ("  (busca)" if q else ""))

        for w in self.list_frame.winfo_children():
            w.destroy()
        self.list_buttons = {}
        if not items:
            msg = "Nada encontrado." if q else "Nenhum item ainda.\nClique em “Nova entrada”."
            ctk.CTkLabel(self.list_frame, text=msg, text_color=MUTED, font=self.F(13), justify="center") \
                .pack(pady=40)
            return
        for e in items:
            b = ctk.CTkButton(self.list_frame, text=self._list_text(e), anchor="w", height=58, corner_radius=10,
                              fg_color=CARD if e["id"] == self.current_id else "transparent",
                              hover_color=CARD_HOVER, text_color=TEXT, font=self.F(13),
                              command=lambda i=e["id"]: self.open_entry(i))
            try:
                b._text_label.configure(justify="left")
            except Exception:
                pass
            b.pack(fill="x", padx=6, pady=2)
            self.list_buttons[e["id"]] = b

    def _list_text(self, e):
        icon = CATEGORIES.get(e["category"], CATEGORIES["other"])[1]
        star = "  ⭐" if e.get("favorite") else ""
        title = e.get("title") or "(sem título)"
        sub = self._subtitle(e)
        if len(title) > 30:
            title = title[:29] + "…"
        if len(sub) > 36:
            sub = sub[:35] + "…"
        return f"{icon}   {title}{star}\n        {sub}"

    def open_entry(self, eid):
        prev = self.current_id
        self.current_id = eid
        for i, b in self.list_buttons.items():
            if i in (prev, eid):
                b.configure(fg_color=CARD if i == eid else "transparent")
        self.render_editor()

    # ------------------------------------------------------------ nova entrada
    def new_entry_dialog(self):
        win = self._dialog("Nova entrada", 520, 400)
        ctk.CTkLabel(win, text="O que você quer guardar?", font=self.F(20, "bold"), text_color=TEXT) \
            .pack(pady=(24, 16))
        grid = ctk.CTkFrame(win, fg_color="transparent")
        grid.pack()
        for i, (k, (name, icon, _f)) in enumerate(CATEGORIES.items()):
            b = ctk.CTkButton(grid, text=f"{icon}\n{name}", width=140, height=88, corner_radius=14,
                              fg_color=CARD, hover_color=ACCENT, text_color=TEXT, font=self.F(14),
                              command=lambda c=k: (win.destroy(), self.create_entry(c)))
            b.grid(row=i // 3, column=i % 3, padx=7, pady=7)

    def create_entry(self, category):
        e = {"id": uuid.uuid4().hex, "title": "", "category": category, "fields": {}, "notes": "",
             "custom": [], "favorite": False, "created": now_str(), "updated": now_str()}
        self._entries().append(e)
        self.current_id = e["id"]
        self.search_var.set("")
        if self.filter not in ("all", category):
            self.filter = category
        self.refresh_list()
        self.render_editor(focus_title=True)
        self.schedule_save()

    # ------------------------------------------------------------ editor
    def render_editor(self, focus_title=False):
        for w in self.detail.winfo_children():
            w.destroy()
        self.status_label = None
        e = self._get(self.current_id) if self.current_id else None
        if e is None:
            box = ctk.CTkFrame(self.detail, fg_color="transparent")
            box.place(relx=0.5, rely=0.5, anchor="center")
            ctk.CTkLabel(box, text="🔐", font=self.F(64)).pack()
            ctk.CTkLabel(box, text="Seu cofre está aberto", font=self.F(22, "bold"), text_color=TEXT).pack(pady=(8, 4))
            ctk.CTkLabel(box, text="Selecione um item à esquerda ou crie um novo.\n"
                                   "Tudo é salvo e criptografado automaticamente.",
                         font=self.F(13), text_color=MUTED, justify="center").pack()
            self._button(box, "＋  Nova entrada", self.new_entry_dialog, width=220).pack(pady=20)
            self.status_label = ctk.CTkLabel(box, text="", font=self.F(12), text_color=MUTED)
            self.status_label.pack()
            return

        cat_name, cat_icon, template = CATEGORIES.get(e["category"], CATEGORIES["other"])
        self.w_fields = {}
        self.w_custom = []

        # Cabeçalho fixo
        top = ctk.CTkFrame(self.detail, fg_color="transparent")
        top.pack(fill="x", padx=34, pady=(24, 6))
        ctk.CTkLabel(top, text=cat_icon, font=self.F(34)).pack(side="left", padx=(0, 10))
        self.w_title = ctk.CTkEntry(top, placeholder_text="Título (ex.: Gmail pessoal)", height=50,
                                    fg_color="transparent", border_width=0, text_color=TEXT, font=self.F(24, "bold"))
        self.w_title.insert(0, e.get("title", ""))
        self.w_title.pack(side="left", fill="x", expand=True)
        self.w_title.bind("<KeyRelease>", lambda ev: self.on_edit())
        fav = e.get("favorite")
        ctk.CTkButton(top, text="⭐" if fav else "☆", width=44, height=44, corner_radius=10,
                      fg_color=CARD, hover_color=CARD_HOVER, text_color=WARN if fav else MUTED, font=self.F(20),
                      command=self.toggle_favorite).pack(side="left", padx=(8, 4))
        ctk.CTkButton(top, text="🗑", width=44, height=44, corner_radius=10, fg_color=CARD,
                      hover_color=DANGER, text_color=TEXT, font=self.F(17),
                      command=self.delete_entry).pack(side="left", padx=4)

        meta = ctk.CTkFrame(self.detail, fg_color="transparent")
        meta.pack(fill="x", padx=34, pady=(0, 8))
        names = [v[0] for v in CATEGORIES.values()]
        cat_menu = ctk.CTkOptionMenu(meta, values=names, width=170, height=32, corner_radius=8,
                                     fg_color=CARD, button_color=CARD, button_hover_color=CARD_HOVER,
                                     text_color=TEXT, font=self.F(13), dropdown_font=self.F(13),
                                     command=self.change_category)
        cat_menu.set(cat_name)
        cat_menu.pack(side="left")
        self.status_label = ctk.CTkLabel(meta, text="✓ Salvo automaticamente", font=self.F(12), text_color=MUTED)
        self.status_label.pack(side="right")

        body = ctk.CTkScrollableFrame(self.detail, fg_color="transparent", scrollbar_button_color=CARD,
                                      scrollbar_button_hover_color=BORDER)
        body.pack(fill="both", expand=True, padx=20, pady=(0, 16))

        if template:
            card = self._section(body, "Dados")
            for key, label, kind in template:
                self.w_fields[key] = self._field_row(card, label, e["fields"].get(key, ""), kind)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        # Campos extras que vieram de outra categoria (não se perdem ao trocar)
        extra = {k: v for k, v in e["fields"].items() if v and k not in dict((t[0], 1) for t in template)}
        if extra:
            card = self._section(body, "Outros dados (de outra categoria)")
            for k, v in extra.items():
                self.w_fields[k] = self._field_row(card, k, v, "secret" if k in ("password", "cvv", "pin", "number", "totp") else "text")
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        # Campos personalizados
        card = self._section(body, "Campos personalizados")
        self.custom_box = ctk.CTkFrame(card, fg_color="transparent")
        self.custom_box.pack(fill="x")
        for c in e.get("custom", []):
            self._custom_row(c.get("label", ""), c.get("value", ""), c.get("secret", False))
        self._button(card, "＋  Adicionar campo", self.add_custom, primary=False, width=180, height=34) \
            .pack(anchor="w", padx=18, pady=(6, 16))

        # Notas
        card = self._section(body, "Anotações")
        self.w_notes = ctk.CTkTextbox(card, height=150, fg_color=FIELD, border_color=BORDER, border_width=1,
                                      corner_radius=10, text_color=TEXT, font=self.F(14), wrap="word")
        self.w_notes.insert("1.0", e.get("notes", ""))
        self.w_notes.pack(fill="x", padx=18, pady=(4, 18))
        self.w_notes.bind("<KeyRelease>", lambda ev: self.on_edit())

        ctk.CTkLabel(body, text=f"Criado em {e.get('created', '-')}   ·   Alterado em {e.get('updated', '-')}",
                     font=self.F(11), text_color=MUTED).pack(anchor="w", padx=16, pady=(4, 10))
        self.w_updated_meta = body.winfo_children()[-1]

        if focus_title:
            self._focus_later(self.w_title)

    def _section(self, parent, title):
        card = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=14, border_width=1, border_color=BORDER)
        card.pack(fill="x", padx=12, pady=8)
        ctk.CTkLabel(card, text=title.upper(), font=self.F(11, "bold"), text_color=MUTED) \
            .pack(anchor="w", padx=18, pady=(14, 0))
        return card

    def _field_row(self, parent, label, value, kind):
        ctk.CTkLabel(parent, text=label, font=self.F(12), text_color=MUTED).pack(anchor="w", padx=18, pady=(10, 2))
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=18)
        secret = kind in ("password", "secret")
        ent = ctk.CTkEntry(row, height=40, show="•" if secret else "", fg_color=FIELD, border_color=BORDER,
                           border_width=1, corner_radius=10, text_color=TEXT, font=self.F(14))
        ent.insert(0, value)
        ent.pack(side="left", fill="x", expand=True)
        ent.bind("<KeyRelease>", lambda ev: self.on_edit())
        ent.bind("<FocusOut>", lambda ev: self.on_edit())

        bar = lbl = None
        if kind == "password":
            sub = ctk.CTkFrame(parent, fg_color="transparent")
            sub.pack(fill="x", padx=18, pady=(4, 0))
            bar = ctk.CTkProgressBar(sub, height=5, fg_color=FIELD, progress_color=MUTED)
            bar.pack(side="left", fill="x", expand=True, pady=0)
            lbl = ctk.CTkLabel(sub, text="", font=self.F(11), text_color=MUTED, width=80, anchor="e")
            lbl.pack(side="left", padx=(8, 0))

            def upd(_e=None):
                v, t, c = strength(ent.get())
                bar.set(v)
                bar.configure(progress_color=c)
                lbl.configure(text=t, text_color=c)
            ent.bind("<KeyRelease>", upd, add="+")
            upd()

        if secret:
            def toggle(b=None):
                showing = ent.cget("show") == ""
                ent.configure(show="•" if showing else "")
                eye.configure(text="👁" if showing else "🙈")
            eye = self._icon_button(row, "👁", toggle)
            eye.pack(side="left", padx=(6, 0))
        if kind == "url":
            def open_url():
                u = ent.get().strip()
                if u:
                    webbrowser.open(u if "://" in u else "https://" + u)
            self._icon_button(row, "↗", open_url).pack(side="left", padx=(6, 0))
        if kind == "password":
            def use(pw):
                ent.delete(0, "end")
                ent.insert(0, pw)
                ent.event_generate("<KeyRelease>")
            self._icon_button(row, "🎲", lambda: self.generator_dialog(use)).pack(side="left", padx=(6, 0))
        self._icon_button(row, "⧉", lambda: self.copy(ent.get(), f"{label} copiado")).pack(side="left", padx=(6, 0))
        return ent

    def _custom_row(self, label="", value="", secret=False):
        row = ctk.CTkFrame(self.custom_box, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=(8, 0))
        le = ctk.CTkEntry(row, width=170, height=40, placeholder_text="Nome do campo", fg_color=FIELD,
                          border_color=BORDER, border_width=1, corner_radius=10, text_color=TEXT, font=self.F(13))
        le.insert(0, label)
        le.pack(side="left")
        ve = ctk.CTkEntry(row, height=40, placeholder_text="Valor", show="•" if secret else "", fg_color=FIELD,
                          border_color=BORDER, border_width=1, corner_radius=10, text_color=TEXT, font=self.F(14))
        ve.insert(0, value)
        ve.pack(side="left", fill="x", expand=True, padx=(6, 0))
        sv = tk.BooleanVar(value=secret)

        def on_secret():
            ve.configure(show="•" if sv.get() else "")
            self.on_edit()
        ctk.CTkCheckBox(row, text="Oculto", variable=sv, command=on_secret, width=70, checkbox_width=18,
                        checkbox_height=18, fg_color=ACCENT, hover_color=ACCENT_HOVER, text_color=MUTED,
                        font=self.F(12)).pack(side="left", padx=(8, 0))
        self._icon_button(row, "⧉", lambda: self.copy(ve.get(), f"{le.get() or 'Campo'} copiado")) \
            .pack(side="left", padx=(4, 0))
        item = (row, le, ve, sv)

        def remove():
            row.destroy()
            self.w_custom.remove(item)
            self.on_edit()
        ctk.CTkButton(row, text="✕", width=38, height=38, corner_radius=10, fg_color=CARD, hover_color=DANGER,
                      text_color=MUTED, font=self.F(13), command=remove).pack(side="left", padx=(6, 0))
        for w in (le, ve):
            w.bind("<KeyRelease>", lambda ev: self.on_edit())
            w.bind("<FocusOut>", lambda ev: self.on_edit())
        self.w_custom.append(item)
        return le

    def add_custom(self):
        le = self._custom_row()
        self._focus_later(le)

    def on_edit(self):
        if not self.unlocked:
            return
        e = self._get(self.current_id)
        if e is None:
            return
        try:
            new = {
                "title": self.w_title.get(),
                "fields": {k: w.get() for k, w in self.w_fields.items()},
                "notes": self.w_notes.get("1.0", "end-1c"),
                "custom": [{"label": le.get(), "value": ve.get(), "secret": bool(sv.get())}
                           for (_r, le, ve, sv) in self.w_custom if le.winfo_exists()],
            }
        except tk.TclError:
            return
        # mantém campos guardados que não estão na tela
        fields = dict(e.get("fields", {}))
        fields.update(new["fields"])
        new["fields"] = {k: v for k, v in fields.items() if v != ""}
        old = {k: e.get(k) for k in new}
        old["fields"] = {k: v for k, v in e.get("fields", {}).items() if v != ""}
        if old == new:
            return
        e.update(new)
        e["updated"] = now_str()
        b = self.list_buttons.get(e["id"])
        if b is not None:
            b.configure(text=self._list_text(e))
        self.schedule_save()

    def toggle_favorite(self):
        e = self._get(self.current_id)
        if e:
            self.on_edit()
            e["favorite"] = not e.get("favorite")
            self.refresh_list()
            self.render_editor()
            self.schedule_save()

    def change_category(self, name):
        e = self._get(self.current_id)
        if not e:
            return
        self.on_edit()
        for k, v in CATEGORIES.items():
            if v[0] == name:
                e["category"] = k
        e["updated"] = now_str()
        self.refresh_list()
        self.render_editor()
        self.schedule_save()

    def delete_entry(self):
        e = self._get(self.current_id)
        if not e:
            return
        if not messagebox.askyesno("Excluir", f"Excluir “{e.get('title') or 'sem título'}”?\n"
                                              "Isso não pode ser desfeito.", parent=self):
            return
        self._entries().remove(e)
        self.current_id = None
        self.refresh_list()
        self.render_editor()
        self.save_now()
        self.toast("Item excluído", MUTED)

    # ------------------------------------------------------------ diálogos
    def _dialog(self, title, w, h):
        win = ctk.CTkToplevel(self)
        win.title(title)
        win.configure(fg_color=BG)
        win.resizable(False, False)
        self.update_idletasks()
        x = self.winfo_rootx() + (self.winfo_width() - w) // 2
        y = self.winfo_rooty() + (self.winfo_height() - h) // 3
        win.geometry(f"{w}x{h}+{max(x, 0)}+{max(y, 0)}")
        win.transient(self)
        win.after(120, lambda: (win.winfo_exists() and (win.grab_set(), win.focus_force())))
        win.bind("<Escape>", lambda e: win.destroy())
        return win

    def generator_dialog(self, on_use):
        win = self._dialog("Gerador de senhas", 520, 330)
        ctk.CTkLabel(win, text="🎲  Gerar senha forte", font=self.F(20, "bold"), text_color=TEXT).pack(pady=(22, 12))
        out = ctk.CTkEntry(win, width=440, height=48, fg_color=FIELD, border_color=BORDER, corner_radius=10,
                           text_color=TEXT, font=ctk.CTkFont(family="Consolas", size=17), justify="center")
        out.pack()
        bar = ctk.CTkProgressBar(win, width=440, height=6, fg_color=FIELD)
        bar.pack(pady=(8, 0))
        length_lbl = ctk.CTkLabel(win, text="", font=self.F(13), text_color=TEXT)
        length_lbl.pack(pady=(14, 0))
        length = tk.IntVar(value=20)
        opts = {k: tk.BooleanVar(value=True) for k in ("upper", "lower", "digits", "symbols")}

        def regen(*_a):
            n = int(length.get())
            length_lbl.configure(text=f"Tamanho: {n} caracteres")
            pw = generate_password(n, **{k: v.get() for k, v in opts.items()})
            out.delete(0, "end")
            out.insert(0, pw)
            v, _t, c = strength(pw)
            bar.set(v)
            bar.configure(progress_color=c)

        ctk.CTkSlider(win, from_=8, to=64, number_of_steps=56, variable=length, width=440, command=regen,
                      button_color=ACCENT, button_hover_color=ACCENT_HOVER, progress_color=ACCENT).pack(pady=6)
        row = ctk.CTkFrame(win, fg_color="transparent")
        row.pack(pady=8)
        for k, t in (("upper", "A–Z"), ("lower", "a–z"), ("digits", "0–9"), ("symbols", "!@#")):
            ctk.CTkCheckBox(row, text=t, variable=opts[k], command=regen, fg_color=ACCENT, hover_color=ACCENT_HOVER,
                            text_color=TEXT, font=self.F(13), width=90).pack(side="left", padx=6)
        btns = ctk.CTkFrame(win, fg_color="transparent")
        btns.pack(pady=14)
        self._button(btns, "↻  Gerar outra", regen, primary=False, width=150).pack(side="left", padx=6)
        self._button(btns, "⧉  Copiar", lambda: self.copy(out.get(), "Senha copiada"), primary=False,
                     width=120).pack(side="left", padx=6)
        if on_use:
            self._button(btns, "Usar esta senha", lambda: (on_use(out.get()), win.destroy()), width=170) \
                .pack(side="left", padx=6)
        regen()

    def settings_dialog(self):
        win = self._dialog("Configurações", 560, 600)
        s = self.settings
        ctk.CTkLabel(win, text="⚙  Configurações", font=self.F(20, "bold"), text_color=TEXT).pack(pady=(22, 10))

        def section(title):
            f = ctk.CTkFrame(win, fg_color=CARD, corner_radius=14)
            f.pack(fill="x", padx=24, pady=6)
            ctk.CTkLabel(f, text=title.upper(), font=self.F(11, "bold"), text_color=MUTED) \
                .pack(anchor="w", padx=16, pady=(12, 4))
            return f

        def line(parent, text):
            r = ctk.CTkFrame(parent, fg_color="transparent")
            r.pack(fill="x", padx=16, pady=(2, 10))
            ctk.CTkLabel(r, text=text, font=self.F(13), text_color=TEXT).pack(side="left")
            return r

        f = section("Bloqueio automático")
        times = {"30 segundos": 30, "1 minuto": 60, "2 minutos": 120, "5 minutos": 300, "15 minutos": 900}
        cur = next((k for k, v in times.items() if v == s["lock_seconds"]), "1 minuto")

        def set_time(v):
            s["lock_seconds"] = times[v]
            self.save_now()
        r = line(f, "Bloquear após ficar sem uso por")
        om = ctk.CTkOptionMenu(r, values=list(times), command=set_time, width=150, fg_color=FIELD,
                               button_color=FIELD, button_hover_color=CARD_HOVER, font=self.F(13))
        om.set(cur)
        om.pack(side="right")

        minv = tk.BooleanVar(value=s["lock_on_minimize"])

        def set_min():
            s["lock_on_minimize"] = bool(minv.get())
            self.save_now()
        r = line(f, "Bloquear ao minimizar")
        ctk.CTkSwitch(r, text="", variable=minv, command=set_min, progress_color=ACCENT, width=50).pack(side="right")

        f = section("Área de transferência")
        clips = {"15 segundos": 15, "30 segundos": 30, "1 minuto": 60, "2 minutos": 120}
        ccur = next((k for k, v in clips.items() if v == s["clipboard_seconds"]), "30 segundos")

        def set_clip(v):
            s["clipboard_seconds"] = clips[v]
            self.save_now()
        r = line(f, "Apagar o que foi copiado após")
        om2 = ctk.CTkOptionMenu(r, values=list(clips), command=set_clip, width=150, fg_color=FIELD,
                                button_color=FIELD, button_hover_color=CARD_HOVER, font=self.F(13))
        om2.set(ccur)
        om2.pack(side="right")

        f = section("Windows Hello (rosto, digital ou PIN)")
        hv = tk.BooleanVar(value=self.vault.hello_enabled())
        r = line(f, "Desbloquear com Windows Hello")
        info = ctk.CTkLabel(f, text="", font=self.F(12), text_color=MUTED, wraplength=470, justify="left")

        def set_hello():
            if hv.get():
                if not self.hello_available:
                    hv.set(False)
                    info.configure(text="Windows Hello não está configurado neste PC. Ative em Configurações do "
                                        "Windows › Contas › Opções de entrada.", text_color=WARN)
                    return

                def done(ok):
                    if ok and self.unlocked:
                        self.vault.hello_store()
                        info.configure(text="Ativado! Na próxima vez o Windows vai pedir seu rosto.",
                                       text_color=SUCCESS)
                    else:
                        hv.set(False)
                        info.configure(text="Não foi confirmado.", text_color=DANGER)
                self.hello_verify("Confirme para ativar o desbloqueio do Cofre", done)
            else:
                Vault.hello_remove()
                info.configure(text="Desativado. Só a senha mestra abre o cofre.", text_color=MUTED)
        sw = ctk.CTkSwitch(r, text="", variable=hv, command=set_hello, progress_color=ACCENT, width=50)
        sw.pack(side="right")
        if not self.hello_available and not hv.get():
            info.configure(text="Windows Hello não disponível neste PC.")
        info.pack(anchor="w", padx=16, pady=(0, 12))

        f = section("Segurança")
        r = ctk.CTkFrame(f, fg_color="transparent")
        r.pack(fill="x", padx=16, pady=(2, 14))
        self._button(r, "🔑  Trocar senha mestra", lambda: (win.destroy(), self.change_password_dialog()),
                     primary=False, width=230, height=38).pack(side="left")
        self._button(r, "📁  Abrir pasta dos dados", lambda: os.startfile(APP_DIR), primary=False,
                     width=230, height=38).pack(side="right")

    def change_password_dialog(self):
        win = self._dialog("Trocar senha mestra", 460, 430)
        ctk.CTkLabel(win, text="🔑  Trocar senha mestra", font=self.F(20, "bold"), text_color=TEXT).pack(pady=(24, 14))
        cur = self._entry(win, "Senha atual", "•", width=360)
        cur.pack(pady=5)
        n1 = self._entry(win, "Nova senha mestra", "•", width=360)
        n1.pack(pady=5)
        bar = ctk.CTkProgressBar(win, width=360, height=6, fg_color=FIELD, progress_color=MUTED)
        bar.set(0)
        bar.pack(pady=(4, 4))
        n2 = self._entry(win, "Confirme a nova senha", "•", width=360)
        n2.pack(pady=5)
        err = ctk.CTkLabel(win, text="", text_color=DANGER, font=self.F(12))
        err.pack(pady=4)

        def upd(_e=None):
            v, _t, c = strength(n1.get())
            bar.set(v)
            bar.configure(progress_color=c)
        n1.bind("<KeyRelease>", upd)

        def go(_e=None):
            salt = self.vault.salt
            if Vault.derive(cur.get(), salt) != self.vault.key:
                err.configure(text="Senha atual incorreta.")
                return
            if len(n1.get()) < 8:
                err.configure(text="A nova senha precisa ter 8+ caracteres.")
                return
            if n1.get() != n2.get():
                err.configure(text="As novas senhas não coincidem.")
                return
            self.vault.change_password(n1.get())
            if self.vault.hello_enabled():
                self.vault.hello_store()
            win.destroy()
            self.toast("Senha mestra alterada!")
        n2.bind("<Return>", go)
        self._button(win, "Salvar nova senha", go, width=360).pack(pady=10)


def diagnostico():
    """Cofre.exe --diagnostico : confere se tudo funciona neste PC."""
    lines = [f"Cofre — diagnóstico ({time.strftime('%d/%m/%Y %H:%M')})", f"Pasta dos dados: {APP_DIR}"]
    try:
        k = secrets.token_bytes(32)
        n = secrets.token_bytes(12)
        assert AESGCM(k).decrypt(n, AESGCM(k).encrypt(n, b"ok", AAD), AAD) == b"ok"
        Vault.derive("teste", b"0123456789abcdef")
        lines.append("Criptografia: OK")
    except Exception as ex:
        lines.append(f"Criptografia: FALHOU ({ex})")
    try:
        assert dpapi_unprotect(dpapi_protect(b"x", b"y"), b"y") == b"x"
        lines.append("Proteção do Windows (DPAPI): OK")
    except Exception as ex:
        lines.append(f"DPAPI: FALHOU ({ex})")
    if HAS_WINRT:
        try:
            r = asyncio.run(UserConsentVerifier.check_availability_async())
            ok = r == UserConsentVerifierAvailability.AVAILABLE
            lines.append("Windows Hello: " + ("disponível" if ok else f"não configurado (código {int(r)})"))
        except Exception as ex:
            lines.append(f"Windows Hello: erro ({ex})")
    else:
        lines.append("Windows Hello: componente ausente")
    text = "\n".join(lines)
    out = os.path.join(os.environ.get("TEMP", APP_DIR), "cofre-diagnostico.txt")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(text)
    if "--silencioso" not in sys.argv:
        r = tk.Tk()
        r.withdraw()
        messagebox.showinfo("Cofre — diagnóstico", text + f"\n\n(salvo em {out})")
        r.destroy()


def main():
    if "--diagnostico" in sys.argv:
        diagnostico()
        return
    if not ensure_single_instance():
        r = tk.Tk()
        r.withdraw()
        messagebox.showinfo("Cofre", "O Cofre já está aberto.")
        r.destroy()
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Cofre.Senhas")
    except Exception:
        pass
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
