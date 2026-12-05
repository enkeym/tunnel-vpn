"""Системный прокси Windows: включение, снятие и снимок прежних настроек.

Прокси — настройка пользователя, а служба работает под LocalSystem: под ней
пишем в куст активного консольного пользователя, в своём процессе — в HKCU.
Снимок прежних значений лежит в state\\run\\proxy.json и переживает падение
службы: следующий запуск снимет прокси, если он всё ещё наш.
"""

import base64
import ctypes
import json
import os
import socket
import sys
import threading

from . import paths

SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
LOCAL = ("<local>", "localhost", "127.*", "10.*", "172.16.*",
         "192.168.*", "169.254.*")
NAMES = ("ProxyEnable", "ProxyServer", "ProxyOverride")
BLOBS = ("DefaultConnectionSettings", "SavedLegacySettings")
SETTINGS_CHANGED = 39
REFRESH = 37
LOCK = threading.Lock()


def _reg():
    import winreg

    return winreg


def _system():
    try:
        import win32api
        import win32security

        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                               win32security.TOKEN_QUERY)
        try:
            user = win32security.GetTokenInformation(
                token, win32security.TokenUser)[0]
            return win32security.ConvertSidToStringSid(user) == "S-1-5-18"
        finally:
            win32api.CloseHandle(token)
    except Exception as exc:
        raise OSError(str(exc)) from exc


def _console_sid():
    import win32api
    import win32security
    import win32ts

    try:
        session = ctypes.c_uint32(
            ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()).value
        token = win32ts.WTSQueryUserToken(session)
    except Exception as exc:
        raise OSError(str(exc)) from exc
    try:
        user = win32security.GetTokenInformation(
            token, win32security.TokenUser)[0]
        return win32security.ConvertSidToStringSid(user)
    except Exception as exc:
        raise OSError(str(exc)) from exc
    finally:
        win32api.CloseHandle(token)


def _current_sid():
    return _console_sid() if _system() else ""


def _hive(sid=None):
    reg = _reg()
    if sid:
        return reg.HKEY_USERS, rf"{sid}\{SETTINGS}"
    if sid == "":
        return reg.HKEY_CURRENT_USER, SETTINGS
    if _system():
        return reg.HKEY_USERS, rf"{_console_sid()}\{SETTINGS}"
    return reg.HKEY_CURRENT_USER, SETTINGS


def _read(hive=None):
    reg = _reg()
    root, path = hive or _hive()
    try:
        key = reg.OpenKey(root, path, 0, reg.KEY_READ)
    except FileNotFoundError:
        return {}
    with key:
        out = {}
        for name in NAMES:
            try:
                out[name] = reg.QueryValueEx(key, name)[0]
            except FileNotFoundError:
                pass
    return out


def _write(values, hive=None):
    reg = _reg()
    root, path = hive or _hive()
    with reg.CreateKeyEx(root, path, 0, reg.KEY_SET_VALUE) as key:
        for name in NAMES:
            if name not in values:
                try:
                    reg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            elif name == "ProxyEnable":
                reg.SetValueEx(key, name, 0, reg.REG_DWORD, int(values[name]))
            else:
                reg.SetValueEx(key, name, 0, reg.REG_SZ, str(values[name]))


def _read_blobs(hive=None):
    reg = _reg()
    root, path = hive or _hive()
    try:
        key = reg.OpenKey(root, path, 0, reg.KEY_READ)
    except FileNotFoundError:
        return {}
    with key:
        out = {}
        for name in BLOBS:
            try:
                raw = reg.QueryValueEx(key, name)[0]
            except FileNotFoundError:
                continue
            if isinstance(raw, (bytes, bytearray)):
                out[name] = base64.b64encode(bytes(raw)).decode("ascii")
    return out


def _write_blobs(blobs, hive=None):
    reg = _reg()
    root, path = hive or _hive()
    with reg.CreateKeyEx(root, path, 0, reg.KEY_SET_VALUE) as key:
        for name in BLOBS:
            if name not in blobs:
                try:
                    reg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            else:
                reg.SetValueEx(key, name, 0, reg.REG_BINARY,
                               base64.b64decode(blobs[name]))


def _load():
    try:
        with open(paths.PROXY_JSON, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _save(data):
    os.makedirs(os.path.dirname(paths.PROXY_JSON), exist_ok=True)
    tmp = paths.PROXY_JSON + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    os.replace(tmp, paths.PROXY_JSON)


def _drop():
    try:
        os.remove(paths.PROXY_JSON)
    except OSError:
        pass


def notify():
    if sys.platform != "win32":
        return
    wininet = ctypes.windll.wininet
    wininet.InternetSetOptionW(None, SETTINGS_CHANGED, None, 0)
    wininet.InternetSetOptionW(None, REFRESH, None, 0)


def port_open(port, timeout=0.5):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def override(domains=()):
    items = list(LOCAL)
    for domain in domains:
        domain = (domain or "").strip()
        if domain.startswith("*."):
            domain = domain[2:]
        domain = domain.lstrip(".")
        if not domain:
            continue
        rule = f"*.{domain}"
        if rule not in items:
            items.append(rule)
    return ";".join(items)


def apply(port, override_text=None):
    server = f"127.0.0.1:{port}"
    text = override_text or ";".join(LOCAL)
    with LOCK:
        sid = _current_sid()
        hive = _hive(sid)
        mark = _load() or {}
        entries = dict(mark.get("entries") or {})
        entry = entries.get(sid) or {}
        saved = entry.get("saved")
        blobs = entry.get("blobs")
        if saved is None:
            saved = _read(hive)
            blobs = _read_blobs(hive)
        entries[sid] = {"server": server, "saved": saved, "blobs": blobs}
        _save({"server": server, "port": port, "sid": sid,
               "saved": saved, "blobs": blobs, "entries": entries})
        _write({"ProxyEnable": 1, "ProxyServer": server,
                "ProxyOverride": text}, hive)
    notify()


def restore():
    restored = False
    pending = False
    with LOCK:
        mark = _load()
        if not mark or not mark.get("server"):
            return False
        entries = mark.get("entries")
        if entries is None:
            sid = mark["sid"] if "sid" in mark else None
            entries = {sid: {"server": mark.get("server"),
                             "saved": mark.get("saved") or {},
                             "blobs": mark.get("blobs")}}
        for sid, entry in entries.items():
            try:
                hive = _hive(sid)
                if (entry.get("server")
                        and _read(hive).get("ProxyServer") == entry["server"]):
                    _write(entry.get("saved") or {}, hive)
                    if entry.get("blobs") is not None:
                        _write_blobs(entry.get("blobs") or {}, hive)
                    restored = True
            except OSError:
                pending = True
        if not pending:
            port = mark.get("port")
            if isinstance(port, int) and 0 < port < 65536:
                _save({"port": port})
            else:
                _drop()
    if restored:
        notify()
    return restored


def applied():
    mark = _load()
    if not mark or not mark.get("server"):
        return False
    try:
        sid = _current_sid()
        entry = (mark.get("entries") or {}).get(sid)
        server = entry.get("server") if entry else mark["server"]
        values = _read(_hive(sid))
        return (int(values.get("ProxyEnable") or 0) == 1
                and values.get("ProxyServer") == server)
    except OSError:
        return True



def mark():
    data = _load() or {}
    return data if data.get("server") else {}


def port():
    value = (_load() or {}).get("port")
    return value if isinstance(value, int) and 0 < value < 65536 else None
