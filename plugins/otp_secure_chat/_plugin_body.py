# ===========================================================================
#  exteraGram plugin body  (appended to otp_core by build_plugin.py)
# ===========================================================================
import os as _os
import base64 as _b64
from typing import Any

from base_plugin import BasePlugin, HookResult, HookStrategy

__id__ = "otp_secure_chat"
__name__ = "OTP Secure Chat"
__description__ = (
    "Шифрование поверх чата: OTP (Vernam) + парольный каскад. "
    "Обычный клиент видит шифротекст, этот мод — открытый текст."
)
__author__ = "@tortureenjoyer"
__version__ = "1.0.1"
__icon__ = "exteraPlugins/1"
__app_version__ = ">=12.5.1"
__sdk_version__ = ">=1.4.4.3"
__category__ = ["chats", "privacy", "tools"]

MODES = ["paranoid", "pq", "chacha", "otp"]
ROLES = ["A", "B"]
KEY_MARK = "[[OC1|"
_INCOMING_UPDATES = (
    "TL_updateNewMessage",
    "TL_updateNewChannelMessage",
    "TL_updateEditMessage",
    "TL_updateEditChannelMessage",
)


def _plugin_dir() -> str:
    try:
        from file_utils import get_plugins_dir, ensure_dir_exists
        d = _os.path.join(get_plugins_dir(), __id__)
        ensure_dir_exists(d)
        return d
    except Exception:
        d = _os.path.join(_os.path.expanduser("~"), "." + __id__)
        _os.makedirs(d, exist_ok=True)
        return d


class OTPChatPlugin(BasePlugin):
    # ------------------------------------------------------------------ setup
    def on_plugin_load(self):
        self.add_on_send_message_hook()
        for name in _INCOMING_UPDATES:
            self.add_hook(name)
        self.logger.info("OTP Secure Chat loaded (v%s)", __version__)

    # --------------------------------------------------------------- helpers
    def _mode(self) -> str:
        i = int(self.get_setting("mode", 0) or 0)
        return MODES[i] if 0 <= i < len(MODES) else MODES[0]

    def _role(self) -> str:
        i = int(self.get_setting("role", 0) or 0)
        return ROLES[i] if 0 <= i < len(ROLES) else ROLES[0]

    def _key_path(self) -> str:
        return _os.path.join(_plugin_dir(), "key.bin")

    def _load_key(self):
        try:
            with open(self._key_path(), "rb") as f:
                return f.read()
        except Exception:
            return None

    def _otp_state(self):
        key = self._load_key()
        if not key:
            return None
        st = OtpKeyState(key=key, role=self._role())
        st.outgoing_ptr = int(self.get_setting("out_ptr", st.outgoing_ptr))
        st.incoming_ptr = int(self.get_setting("in_ptr", st.incoming_ptr))
        return st

    def _persist_otp(self, st):
        if st is not None:
            self.set_setting("out_ptr", st.outgoing_ptr)
            self.set_setting("in_ptr", st.incoming_ptr)

    def _engine(self):
        e = Engine(mode=self._mode(),
                   password=self.get_setting("password", "") or "",
                   role=self._role(),
                   otp=self._otp_state())
        return e

    def _secure_dialogs(self) -> set:
        raw = self.get_setting("secret_dialogs", "") or ""
        return {s.strip() for s in raw.split(",") if s.strip()}

    def _is_secure(self, dialog_id) -> bool:
        if self.get_setting("all_chats", True):
            return True
        return str(dialog_id) in self._secure_dialogs()

    def _dialog_id_of(self, obj):
        for attr in ("dialog_id", "peer", "chatId", "userId"):
            v = getattr(obj, attr, None)
            if v is not None:
                return v
        return None

    # ------------------------------------------------------------- outgoing
    def on_send_message_hook(self, account: int, params: Any) -> HookResult:
        if not self.get_setting("enabled", True):
            return HookResult()
        text = getattr(params, "message", None)
        if not isinstance(text, str) or not text.strip():
            return HookResult()
        if text.startswith(KEY_MARK):
            return HookResult()  # already ciphertext
        if not self._is_secure(self._dialog_id_of(params)):
            return HookResult()
        try:
            e = self._engine()
            wire = e.encrypt(text)
            self._persist_otp(e.otp)
            params.message = wire
            if self.get_setting("debug", False):
                self.logger.debug("encrypted %d chars -> %d chars (%s)",
                                  len(text), len(wire), e.mode)
            return HookResult(strategy=HookStrategy.MODIFY, params=params)
        except Exception:
            self.logger.exception("encrypt failed")
            return HookResult()

    # -------------------------------------------------------------- incoming
    def on_update_hook(self, update_name: str, account: int, update: Any) -> HookResult:
        if update_name not in _INCOMING_UPDATES:
            return HookResult()
        if not self.get_setting("enabled", True) or \
           not self.get_setting("auto_decrypt", True):
            return HookResult()
        msg = getattr(update, "message", None)
        body = getattr(msg, "message", None)
        if not isinstance(body, str) or KEY_MARK not in body:
            return HookResult()
        try:
            e = self._engine()
            plain = e.decrypt(body)
            self._persist_otp(e.otp)
            msg.message = plain
            if self.get_setting("debug", False):
                self.logger.debug("decrypted incoming (%s)", update_name)
            return HookResult(strategy=HookStrategy.MODIFY, update=update)
        except Exception as exc:
            # not ours / wrong key -> leave ciphertext, never crash the update
            if self.get_setting("debug", False):
                self.logger.debug("skip incoming: %s", exc)
            return HookResult()

    # --------------------------------------------------------------- settings
    def _reload(self, *_a):
        self.set_setting("_v", self.get_setting("_v", 0) + 1)

    def _import_key(self, value: str):
        s = (value or "").strip().replace("\n", "").replace(" ", "")
        if not s:
            return
        try:
            raw = _b64.b64decode(s, validate=True)
            if len(raw) < 64:
                raise ValueError("too short")
            with open(self._key_path(), "wb") as f:
                f.write(raw)
            self.set_setting("out_ptr", 0)
            self.set_setting("in_ptr", len(raw) if self._role() == "A" else 0)
            from ui.bulletin import BulletinHelper
            BulletinHelper.show_info(f"Key imported: {len(raw)} bytes")
        except Exception as e:
            self.logger.exception("key import failed")
            try:
                from ui.bulletin import BulletinHelper
                BulletinHelper.show_error(f"Bad key: {e}")
            except Exception:
                pass

    def _export_key(self):
        from android_utils import copy_to_clipboard
        k = self._load_key()
        copy_to_clipboard(_b64.b64encode(k).decode() if k else "")

    def _settings_error(self, msg: str):
        """Render a build error as visible text — no adb needed to read it."""
        try:
            from ui.settings import Header, Text
            return [Header(text="OTP Secure Chat — ОШИБКА"),
                    Text(text=msg[:900], red=True)]
        except Exception:
            return []

    def create_settings(self):
        try:
            from ui.settings import (Header, Divider, Switch, Selector,
                                     Input, Text, EditText)
        except Exception as e:
            return self._settings_error(f"ui.settings import: {e!r}")
        try:
            key = self._load_key()
            status = f"{len(key)} b" if key else "нет (нужен только для otp)"
            return [
                Header(text="OTP Secure Chat"),
                Text(text=f"v{__version__}", subtext="build"),
                Switch(key="enabled", text="Включить шифрование",
                       default=True, subtext="Шифровать исходящие и расшифровывать входящие"),
                Selector(key="mode", text="Алгоритм", default=0,
                         items=["paranoid: Salsa20+ChaCha20+SHAKE256 + OTP (каскад)",
                                "pq: SHAKE256-спонж + SHA3-512 MAC (пост-квант)",
                                "chacha: XChaCha20 + SHA3-256",
                                "otp: Vernam (одноразовый блокнот)"],
                         subtext="Ключи и MAC везде из SHAKE256/SHA3 — пост-квантово"),
                Selector(key="role", text="Роль (сторона)", default=0,
                         items=["A (forward — ключ с начала)",
                                "B (backward — ключ с конца)"],
                         subtext="Только для otp: на двух устройствах A и B"),
                Input(key="password", text="Пароль", default="",
                      subtext="Одинаковый на обеих сторонах (chacha/pq/paranoid)"),
                Divider(),
                Text(text=f"Ключ OTP: {status}"),
                EditText(key="key_import", hint="base64 ключа…", multiline=False,
                         max_length=100000, on_change=self._import_key),
                Switch(key="all_chats", text="Все чаты", default=True,
                       subtext="Выкл — только ID из строки ниже"),
                Input(key="secret_dialogs", text="ID чатов через запятую",
                      default="", subtext="123456789,-1001234567890"),
                Switch(key="auto_decrypt", text="Расшифровывать входящие",
                       default=True),
                Switch(key="debug", text="Debug-логи", default=False),
            ]
        except Exception as e:
            return self._settings_error(f"build: {e!r}")
