# ===========================================================================
#  exteraGram plugin body  (appended to otp_core by build_plugin.py)
# ===========================================================================
import os as _os
import base64 as _b64
import time as _time
from typing import Any

from base_plugin import BasePlugin, HookResult, HookStrategy

try:                       # Xposed-style hooks are optional across SDK builds
    from base_plugin import MethodHook

    class _MessageTextHook(MethodHook):
        """Runs right after a MessageObject computes its text, so whatever the
        client is about to draw can be replaced with the plaintext."""

        def __init__(self, plugin):
            self.plugin = plugin

        def after_hooked_method(self, param):
            try:
                self.plugin._decrypt_message_object(param.thisObject)
            except Exception as e:
                self.plugin._diag_once("hook", "display hook call failed: %r" % (e,))
except Exception:          # pragma: no cover - build without MethodHook
    _MessageTextHook = None

__id__ = "otp_secure_chat"
__name__ = "OTP Secure Chat"
__description__ = (
    "Шифрование поверх чата: OTP (Vernam) + парольный каскад. "
    "Обычный клиент видит шифротекст, этот мод — открытый текст."
)
__version__ = "1.8.0"
__icon__ = "exteraPlugins/1"
__app_version__ = ">=12.5.1"
__sdk_version__ = ">=1.4.4.3"
__category__ = ["chats", "privacy", "tools"]

MODES = ["paranoid", "pq", "chacha", "otp"]
ROLES = ["A", "B"]
KEY_MARK = "[[OC1|"
# Streaming key sources are cached per path (a GB file must not be reloaded or
# held twice; only the needed slice is ever read).
_KEY_CACHE = {}
# Decrypted wire text is cached: the display hook runs on every layout pass, and
# the KDF is deliberately slow, so each ciphertext is decrypted exactly once.
_PLAIN_CACHE = {}
_DISPLAY_HOOK = {"tried": False, "ok": 0, "hits": 0}
_INCOMING_UPDATES = (
    "TL_updateNewMessage",
    "TL_updateNewChannelMessage",
    "TL_updateEditMessage",
    "TL_updateEditChannelMessage",
)
# Encrypt at the REQUEST layer (after the local echo is built), so the sender's
# own chat shows plaintext while the wire carries ciphertext.
_SEND_REQUESTS = (
    "TL_messages_sendMessage",
    "TL_messages_sendMedia",
    "TL_messages_sendMultiMedia",
    "TL_messages_editMessage",
)
# Responses that carry messages: history/search/loads. Decrypting here is what
# makes a chat readable at all — updates alone leave every fetched message in
# ciphertext (open a chat after a while and everything is still [[OC1|…]).
_READ_REQUESTS = (
    "TL_messages_getHistory",
    "TL_messages_getMessages",
    "TL_messages_search",
    "TL_messages_searchGlobal",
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
        for name in _SEND_REQUESTS:
            self.add_hook(name)
        for name in _READ_REQUESTS:
            self.add_hook(name)
        self.set_setting("menu_state", self._register_menu())
        self._install_display_hook()
        self.logger.info("OTP Secure Chat loaded (v%s)", __version__)

    # ------------------------------------------------------- display-level hook
    def _install_display_hook(self):
        """Rewrite the rendered text of a message at the model level.

        This is the only mechanism that also covers history, search results and
        our own sent messages — request/update hooks never see those.
        """
        if _DISPLAY_HOOK["tried"]:
            return
        _DISPLAY_HOOK["tried"] = True
        if not self.get_setting("display_hook", True):
            return
        MO = None
        find_class = None
        try:
            import hook_utils as _hu
            find_class = getattr(_hu, "find_class", None)
        except Exception as e:
            self._diag("hook_utils import failed: %r" % (e,))
        for mod_name in ("base_plugin", "hook_utils"):
            if find_class or MO:
                break
            try:
                mod = __import__(mod_name)
                find_class = find_class or getattr(mod, "find_class", None)
            except Exception:
                pass
        try:
            if find_class is not None:
                MO = find_class("org.telegram.messenger.MessageObject")
        except Exception as e:
            self._diag("find_class(MessageObject) failed: %r" % (e,))
        if MO is None:
            self._diag("display hook: MessageObject class not found")
            return
        handler = _MessageTextHook(self) if _MessageTextHook else None
        if handler is None:
            self._diag("display hook: MethodHook unavailable")
            return
        total = 0
        for mname in ("generateLayout", "generateCaption", "generateTextLayout"):
            try:
                un = self.hook_all_methods(MO, mname, handler)
            except Exception as e:
                self._diag("hook %s failed: %r" % (mname, e))
                continue
            total += len(un or [])
        _DISPLAY_HOOK["ok"] = total
        self._diag("display hook installed: %d method(s)" % total)

    def _decrypt_message_object(self, obj):
        """Called from the display hook with a MessageObject instance."""
        if obj is None:
            return
        for field in ("messageText", "caption"):
            try:
                val = getattr(obj, field, None)
            except Exception:
                continue
            if val is None or isinstance(val, (int, float, bool)):
                continue
            try:
                text = val if isinstance(val, str) else str(val)
            except Exception:
                continue
            if KEY_MARK not in text:
                continue
            plain = self._cache_decrypt(text)
            if plain is None:
                continue
            try:
                setattr(obj, field, plain)
                _DISPLAY_HOOK["hits"] += 1
            except Exception as e:
                self._diag_once("set %s" % field,
                                "display set %s failed: %r" % (field, e))

    def _cache_decrypt(self, text):
        cached = _PLAIN_CACHE.get(text)
        if cached is not None:
            return cached
        idx = text.find(KEY_MARK)
        if idx < 0:
            return None
        prefix, wire = (text[:idx], text[idx:]) if idx > 0 else ("", text)
        try:
            wire_mode = wire.split("|", 2)[1] if wire.startswith(KEY_MARK) else None
            e = self._engine(wire_mode)
            plain = prefix + e.decrypt(wire)
        except Exception as exc:
            self._diag_once("cdec", "display decrypt failed: %r" % (exc,))
            return None
        if len(_PLAIN_CACHE) > 400:
            _PLAIN_CACHE.clear()
        _PLAIN_CACHE[text] = plain
        return plain

    def _diag_once(self, key: str, msg: str):
        """Log a given condition only once — a failed decrypt repeats forever."""
        seen = getattr(self, "_seen", None)
        if seen is None:
            seen = self._seen = set()
        if key in seen:
            return
        seen.add(key)
        self._diag(msg)

    def _register_menu(self) -> str:
        try:
            from base_plugin import MenuItemData, MenuItemType
        except Exception as e:
            return f"import: {e!r}"
        t = getattr(MenuItemType, "CHAT_ACTION_MENU", None)
        if t is None:
            return "no CHAT_ACTION_MENU"
        self._menu_ids = []
        raw = self._raw_list()
        try:
            last = "dialog_id != null"
            for s in raw:
                try:
                    last += " && dialog_id != %d" % int(s)
                except Exception:
                    continue
            self._menu_ids.append(self.add_menu_item(MenuItemData(
                menu_type=t,
                text="🔒 Включить шифрование",
                subtext="для этого чата",
                on_click=self._enable_chat,
                on_long_click=self._copy_chat_id,
                icon="msg_lock",
                condition=last,
                priority=10)))
            for s in raw:
                try:
                    cid = int(s)
                except Exception:
                    continue
                self._menu_ids.append(self.add_menu_item(MenuItemData(
                    menu_type=t,
                    text="🔓 Выключить шифрование",
                    subtext="чат зашифрован",
                    on_click=self._disable_chat,
                    icon="msg_lock",
                    condition="dialog_id == %d" % cid,
                    priority=11)))
            return "ok: on=%d off=%d" % (len(raw), len(raw))
        except Exception as e:
            return f"add: {e!r}"

    def _reregister_menu(self):
        for mid in getattr(self, "_menu_ids", []) or []:
            try:
                self.remove_menu_item(mid)
            except Exception:
                pass
        self._menu_ids = []
        self.set_setting("menu_state", self._register_menu())

    def _raw_list(self):
        raw = self.get_setting("secret_dialogs", "") or ""
        return [s.strip() for s in raw.split(",") if s.strip()]

    def _diag(self, msg):
        """Ring buffer of the last few events, readable from the settings page."""
        try:
            line = _time.strftime("%H:%M:%S ") + str(msg)[:200]
            prev = self.get_setting("diag", "") or ""
            self.set_setting("diag", (prev + "\n" + line)[-4000:])
        except Exception:
            pass

    def _bulletin(self, text, context=None, error=False):
        try:
            from ui.bulletin import BulletinHelper
            frag = (context or {}).get("fragment")
            fn = BulletinHelper.show_error if error else BulletinHelper.show_success
            fn(text, frag) if frag is not None else fn(text)
        except Exception as e:
            self._diag("bulletin failed: %r" % (e,))

    def _dialog_id_of(self, obj, _depth=0):
        """Resolve any peer/message/context object to a numeric dialog id."""
        if obj is None or _depth > 5:
            return None
        if isinstance(obj, int):
            return obj
        for meth in ("getDialogId",):
            fn = getattr(obj, meth, None)
            if callable(fn):
                try:
                    v = fn()
                    if isinstance(v, int):
                        return v
                except Exception:
                    pass
        for attr in ("dialog_id", "peer_id", "peer", "userId", "chatId",
                     "user_id", "chat_id", "channel_id", "id"):
            v = getattr(obj, attr, None)
            if v is None:
                continue
            if isinstance(v, int):
                if v == 0:          # InputPeer keeps unused id fields as 0
                    continue
                if attr == "channel_id":
                    return -1000000000000 - v
                if attr == "chat_id" and v > 0:
                    return -v
                return v
            got = self._dialog_id_of(v, _depth + 1)
            if got is not None:
                return got
        return None

    def _current_dialog_id(self, context):
        for k in ("dialog_id", "chatId", "userId", "chat", "user"):
            v = context.get(k)
            if v is not None:
                try:
                    return int(v)          # plain int or a Java Long/Integer
                except Exception:
                    pass
                got = self._dialog_id_of(v)
                if got is not None:
                    return got
        return None

    def _enable_chat(self, context):
        try:
            return self._do_enable(context)
        except Exception as e:
            self._diag("enable EXC: %r" % (e,))
            self._bulletin("Ошибка: %r" % (e,), context, error=True)

    def _disable_chat(self, context):
        try:
            return self._do_disable(context)
        except Exception as e:
            self._diag("disable EXC: %r" % (e,))
            self._bulletin("Ошибка: %r" % (e,), context, error=True)

    def _ctx_dump(self, context):
        """`context` is a Java HashMap wrapper. It has .get() but no keys() and
        no item access — only repr() shows its contents."""
        try:
            return repr(context)[:240]
        except Exception as e:
            return "ctx dump failed: %r" % (e,)

    def _do_enable(self, context):
        did = self._current_dialog_id(context)
        self._diag("enable click: id=%s ctx=%s" % (did, self._ctx_dump(context)))
        if did is None:
            self._bulletin("Не понял ID чата", context, error=True)
            return
        n = self._norm_id(did)
        raw = [s for s in self._raw_list() if self._norm_id(s) != n]
        raw.append(str(int(did)))
        self.set_setting("secret_dialogs", ",".join(raw))
        self._diag("enable %s (set=%s)" % (did, self.get_setting("secret_dialogs", "")))
        self._reregister_menu()
        self._bulletin("Шифрование чата: ВКЛ", context)

    def _do_disable(self, context):
        did = self._current_dialog_id(context)
        self._diag("disable click: id=%s ctx=%s" % (did, self._ctx_dump(context)))
        if did is None:
            self._bulletin("Не понял ID чата", context, error=True)
            return
        n = self._norm_id(did)
        raw = [s for s in self._raw_list() if self._norm_id(s) != n]
        self.set_setting("secret_dialogs", ",".join(raw))
        self._diag("disable %s (set=%s)" % (did, self.get_setting("secret_dialogs", "")))
        self._reregister_menu()
        self._bulletin("Шифрование чата: ВЫКЛ", context)

    def _copy_chat_id(self, context):
        did = self._current_dialog_id(context)
        try:
            from android_utils import copy_to_clipboard
            copy_to_clipboard("" if did is None else str(did))
        except Exception as e:
            self._diag("copy id failed: %r" % (e,))
        self._bulletin("ID чата: %s" % did)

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

    def _key_source(self):
        """Prefer a streaming file (any size); fall back to the built-in key.bin."""
        path = (self.get_setting("otp_key_path", "") or "").strip()
        if path:
            try:
                src = _KEY_CACHE.get(path)
                if src is None or src.size != _os.path.getsize(path):
                    src = FileSource(path)
                    _KEY_CACHE[path] = src
                return src
            except Exception as e:
                self._diag("key file open failed: %r" % (e,))
                return None
        data = self._load_key()
        return BytesSource(data) if data else None

    def _key_status(self) -> str:
        path = (self.get_setting("otp_key_path", "") or "").strip()
        if path:
            try:
                sz = _os.path.getsize(path)
                return "%s — %.1f МБ" % (path, sz / 1048576.0)
            except Exception:
                return "файл не найден: %s" % path
        k = self._load_key()
        return ("встроенный: %d б" % len(k)) if k else "нет"

    def _otp_state(self):
        src = self._key_source()
        if src is None or getattr(src, "size", 0) < 64:
            return None
        st = OtpKeyState(key=src, role=self._role())
        st.outgoing_ptr = int(self.get_setting("out_ptr", st.outgoing_ptr))
        st.incoming_ptr = int(self.get_setting("in_ptr", st.incoming_ptr))
        return st

    def _persist_otp(self, st):
        if st is not None:
            self.set_setting("out_ptr", st.outgoing_ptr)
            self.set_setting("in_ptr", st.incoming_ptr)

    def _engine(self, mode=None):
        e = Engine(mode=mode or self._mode(),
                   password=self.get_setting("password", "") or "",
                   role=self._role(),
                   otp=self._otp_state())
        return e

    def _norm_id(self, did) -> str:
        """Canonical chat key: sign-agnostic. Telegram flips signs between
        chat_id (positive) and dialog_id (negative) for the same chat, and the
        menu context may hand you either, so match on the absolute value."""
        try:
            return str(abs(int(did)))
        except Exception:
            return str(did).strip().lstrip("-")

    def _secure_dialogs(self) -> set:
        raw = self.get_setting("secret_dialogs", "") or ""
        return {self._norm_id(s) for s in raw.split(",") if s.strip()}

    def _is_secure(self, dialog_id) -> bool:
        if self.get_setting("all_chats", False):
            return True
        if dialog_id is None:
            return False
        return self._norm_id(dialog_id) in self._secure_dialogs()

    # ------------------------------------------------------------- outgoing
    def _sent_map(self) -> dict:
        m = getattr(self, "_sent", None)
        if m is None:
            m = self._sent = {}
        return m

    def _remember_sent(self, ct, pt):
        m = self._sent_map()
        m[ct] = pt
        while len(m) > 50:
            m.pop(next(iter(m)))

    def on_send_message_hook(self, account: int, params: Any) -> HookResult:
        self._trace("send", "params")
        # Encryption happens in pre_request_hook, NOT here: this hook runs before
        # the local message is built, so encrypting here would show ciphertext in
        # the sender's own chat. Leave it untouched.
        return HookResult()

    # Request layer: ciphertext goes on the wire, local chat stays readable.
    def pre_request_hook(self, request_name: str, account: int,
                         request: Any) -> HookResult:
        self._trace("pre", request_name)
        if request_name not in _SEND_REQUESTS:
            return HookResult()
        if not self.get_setting("enabled", True):
            return HookResult()
        did = self._dialog_id_of(request)
        if not self._is_secure(did):
            if self.get_setting("debug", False):
                self._diag("req skip %s peer=%s set=%s" % (
                    request_name, did, self.get_setting("secret_dialogs", "")))
            return HookResult()
        changed = False
        for field in ("message", "caption"):
            val = getattr(request, field, None)
            if not isinstance(val, str) or not val.strip():
                continue
            if val.startswith(KEY_MARK):
                continue
            try:
                e = self._engine()
                ct = e.encrypt(val)
                setattr(request, field, ct)
                self._remember_sent(ct, val)
                self._persist_otp(e.otp)
                changed = True
                self._diag("encrypted %s.%s peer=%s mode=%s" % (
                    request_name, field, did, e.mode))
            except Exception as exc:
                self.logger.exception("encrypt %s failed", field)
                self._diag("encrypt %s FAILED: %r" % (field, exc))
        # media captions live inside the InputMedia object
        media = getattr(request, "media", None)
        cap = getattr(media, "caption", None)
        if isinstance(cap, str) and cap.strip() and not cap.startswith(KEY_MARK):
            try:
                e = self._engine()
                ct = e.encrypt(cap)
                media.caption = ct
                self._remember_sent(ct, cap)
                self._persist_otp(e.otp)
                changed = True
                self._diag("encrypted media.caption peer=%s" % did)
            except Exception as exc:
                self._diag("encrypt media.caption FAILED: %r" % (exc,))
        return HookResult(strategy=HookStrategy.MODIFY, request=request) if changed \
            else HookResult()

    # Response layer: history, searches and the server echo of our own message
    # arrive here. Without this the mod shows ciphertext for every fetched
    # message and for its own sent message.
    def post_request_hook(self, request_name: str, account: int,
                          response: Any, error: Any) -> HookResult:
        self._trace("post", request_name)
        if error or response is None:
            return HookResult()
        if not self.get_setting("enabled", True) or \
           not self.get_setting("auto_decrypt", True):
            return HookResult()
        try:
            if self._decrypt_tree(response, 0):
                self._diag("decrypted %s response" % request_name)
                return HookResult(strategy=HookStrategy.MODIFY_FINAL,
                                  response=response)
        except Exception as exc:
            self._diag("response decrypt failed %s: %r" % (request_name, exc))
        return HookResult()

    def _trace(self, kind: str, name: str):
        """Hook-entry trace — the only way to see which hooks the build fires."""
        if self.get_setting("debug", False):
            self._diag("hook %s %s" % (kind, name))

    def _decrypt_tree(self, obj, depth: int) -> bool:
        """Decrypt every marked text/caption reachable from a TL object."""
        if obj is None or depth > 4:
            return False
        if isinstance(obj, (str, bytes, int, float, bool)):
            return False
        changed = False
        body = getattr(obj, "message", None)
        media = getattr(obj, "media", None)
        cap = getattr(media, "caption", None) if media is not None else None
        if isinstance(body, str) and KEY_MARK in body:
            plain = self._try_decrypt(body, None, "msg")
            if plain is not None:
                obj.message = plain
                changed = True
        if isinstance(cap, str) and KEY_MARK in cap:
            plain_cap = self._try_decrypt(cap, None, "caption")
            if plain_cap is not None:
                media.caption = plain_cap
                changed = True
        for attr in ("messages", "updates", "new_messages", "message",
                     "media", "reply_to", "action"):
            try:
                child = getattr(obj, attr, None)
            except Exception:
                continue
            if child is None or isinstance(child, (str, bytes, int, float, bool)):
                continue
            if isinstance(child, (list, tuple)):
                for item in list(child):
                    if self._decrypt_tree(item, depth + 1):
                        changed = True
            else:
                if self._decrypt_tree(child, depth + 1):
                    changed = True
        return changed

    # -------------------------------------------------------------- incoming
    def on_update_hook(self, update_name: str, account: int, update: Any) -> HookResult:
        self._trace("upd", update_name)
        if update_name not in _INCOMING_UPDATES:
            return HookResult()
        if not self.get_setting("enabled", True) or \
           not self.get_setting("auto_decrypt", True):
            return HookResult()
        msg = getattr(update, "message", None)
        body = getattr(msg, "message", None)
        if not isinstance(body, str):
            return HookResult()
        did = self._msg_dialog_id(msg)
        media = getattr(msg, "media", None)
        cap = getattr(media, "caption", None) if media is not None else None
        mark = KEY_MARK in body
        cmark = isinstance(cap, str) and KEY_MARK in cap
        # Log only what matters: marked traffic, chats we encrypt, or debug.
        # (Logging every incoming message floods the ring buffer and hides bugs.)
        secure = self._is_secure(did)
        if mark or cmark or secure or self.get_setting("debug", False):
            self._diag("upd %s did=%s mark=%s cap=%s secure=%s body=%r" % (
                update_name, did, mark, cmark, secure, body[:40]))
        # Auto-learn: a peer that encrypts to us IS a secret chat. Without this,
        # the other side must flip a per-chat toggle too — and a master switch
        # alone then encrypts nothing (the classic "у меня всё включено" trap).
        if (mark or cmark) and not secure and did is not None and \
                self.get_setting("auto_learn", True):
            raw = self._raw_list()
            if all(self._norm_id(s) != self._norm_id(did) for s in raw):
                raw.append(str(int(did)))
                self.set_setting("secret_dialogs", ",".join(raw))
                self._diag("auto-learn: %s added (incoming is encrypted)" % did)
                self.set_setting("menu_state", self._register_menu())
        changed = False
        own = self._sent_map().get(body)
        if own is not None:          # our own echo: show the plaintext we sent
            msg.message = own
            self._diag("own outgoing shown as plaintext")
            changed = True
        elif mark:
            plain = self._try_decrypt(body, did, update_name)
            if plain is not None:
                msg.message = plain
                changed = True
        if cmark:                    # secret caption on a photo/document
            plain_cap = self._try_decrypt(cap, did, update_name + ":caption")
            if plain_cap is not None:
                media.caption = plain_cap
                changed = True
        return HookResult(strategy=HookStrategy.MODIFY, update=update) if changed \
            else HookResult()

    def _try_decrypt(self, text, did, tag):
        """Decrypt one wire string; returns the plaintext or None (keep as-is)."""
        idx = text.find(KEY_MARK)
        prefix, wire = (text[:idx], text[idx:]) if idx > 0 else ("", text)
        if prefix:
            self._diag("marker at offset %d, prefix=%r" % (idx, prefix[:40]))
        try:
            wire_mode = wire.split("|", 2)[1] if wire.startswith(KEY_MARK) else None
            e = self._engine(wire_mode)
            plain = e.decrypt(wire)
            self._persist_otp(e.otp)
            self._diag("decrypted %s did=%s mode=%s" % (tag, did, wire_mode))
            if self.get_setting("debug", False):
                self.logger.debug("decrypted incoming (%s)", tag)
            return prefix + plain
        except Exception as exc:
            # not ours / wrong key -> leave ciphertext, never crash the update
            self._diag("decrypt skip %s did=%s: %r" % (tag, did, exc))
            return None

    def _msg_dialog_id(self, msg):
        """Signed dialog id for a message: channels/chats negative, users positive."""
        p = getattr(msg, "peer_id", None)
        if p is None:
            return None
        try:
            chid = int(getattr(p, "channel_id", 0) or 0)
            cid = int(getattr(p, "chat_id", 0) or 0)
            uid = int(getattr(p, "user_id", 0) or 0)
        except Exception:
            return None
        if chid:
            return -chid
        if cid:
            return -cid
        if uid:
            return uid
        return None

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

    def _copy_logs(self, *_a):
        """One tap puts the whole diag ring buffer on the clipboard."""
        try:
            text = self.get_setting("diag", "") or "(пусто)"
            from android_utils import copy_to_clipboard
            copy_to_clipboard(text)
            self._clipboard = text
            try:
                from ui.bulletin import BulletinHelper
                BulletinHelper.show_info("Логи скопированы (%d симв.)" % len(text))
            except Exception:
                pass
        except Exception as e:
            self._diag("copy logs failed: %r" % (e,))

    def _clear_logs(self, *_a):
        self.set_setting("diag", "")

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
            return [
                Header(text="OTP Secure Chat"),
                Text(text=f"v{__version__}", subtext="build"),
                Switch(key="enabled", text="Включить шифрование",
                       default=True, subtext="Шифровать исходящие и расшифровывать входящие"),
                Selector(key="mode", text="Алгоритм", default=0,
                         items=["paranoid — каскад",
                                "pq — SHAKE256",
                                "chacha — XChaCha20",
                                "otp — Vernam"]),
                Selector(key="role", text="Роль (для otp)", default=0,
                         items=["A — forward", "B — backward"]),
                Input(key="password", text="Пароль", default="",
                      subtext="Одинаковый на обеих сторонах"),
                Divider(),
                Text(text=f"Ключ OTP: {self._key_status()}"),
                Input(key="otp_key_path", text="Файл ключа (путь)", default="",
                      subtext="/sdcard/Download/otp.key — размер любой"),
                EditText(key="key_import", hint="base64 малого ключа…", multiline=False,
                         max_length=100000, on_change=self._import_key),
                Switch(key="all_chats", text="Шифровать все чаты",
                       default=False,
                       subtext="Выкл по умолчанию. Включай нужные чаты через меню чата"),
                Switch(key="auto_learn", text="Авто-включение чата по входящему шифру",
                       default=True,
                       subtext="Пришёл шифр от собеседника — чат включается сам, "
                               "и ответы к нему тоже уйдут зашифрованными"),
                Input(key="secret_dialogs", text="Чаты (ID):", default="",
                      subtext="Заполняется тумблером в меню чата"),
                Switch(key="auto_decrypt", text="Расшифровывать входящие",
                       default=True),
                Switch(key="debug", text="Debug-логи", default=False),
                Switch(key="display_hook", text="Перехват отрисовки (MessageObject)",
                       default=True,
                       subtext="Расшифровка истории, поиска и своих сообщений"),
                Text(text="Display-hook: " + (
                    "ok %d метод(ов), сработок %d" % (_DISPLAY_HOOK["ok"], _DISPLAY_HOOK["hits"])
                    if _DISPLAY_HOOK["ok"] else "не установлен")),
                Text(text=f"Меню: {self.get_setting('menu_state', '—')}"),
                Divider(),
                Text(text="Скопировать логи", accent=True,
                     subtext="тап — в буфер, долгий — очистить (буфер 4000 симв.)",
                     on_click=self._copy_logs, on_long_click=self._clear_logs),
                Text(text="Логи:", subtext="что видит плагин в хуках"),
                EditText(key="diag", hint="пока пусто…", multiline=True,
                         max_length=200000),
            ]
        except Exception as e:
            return self._settings_error(f"build: {e!r}")
