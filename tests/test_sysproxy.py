"""Системный прокси: значения реестра, снимок прежних настроек, снятие."""

import json
import socket

import pytest

from tunnelvpn import paths, sysproxy


class Key:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Reg:
    HKEY_CURRENT_USER = "HKCU"
    HKEY_USERS = "HKU"
    KEY_READ = 1
    KEY_SET_VALUE = 2
    REG_DWORD = 4
    REG_SZ = 1
    REG_BINARY = 3

    def __init__(self):
        self.keys = {}

    @staticmethod
    def _path(root, path):
        return f"{root}\\{path}"

    def OpenKey(self, root, path, reserved=0, access=0):
        values = self.keys.get(self._path(root, path))
        if values is None:
            raise FileNotFoundError(path)
        return Key(values)

    def CreateKeyEx(self, root, path, reserved=0, access=0):
        return Key(self.keys.setdefault(self._path(root, path), {}))

    def QueryValueEx(self, key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        value = key.values[name]
        kind = self.REG_BINARY if isinstance(value, (bytes, bytearray)) else self.REG_SZ
        return value, kind

    def SetValueEx(self, key, name, reserved, kind, value):
        key.values[name] = value

    def DeleteValue(self, key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        del key.values[name]


@pytest.fixture
def calls():
    return []


@pytest.fixture
def reg(monkeypatch, tmp_path, calls):
    fake = Reg()
    monkeypatch.setattr(sysproxy, "_reg", lambda: fake)
    monkeypatch.setattr(sysproxy, "_hive",
                        lambda sid=None: (fake.HKEY_CURRENT_USER,
                                          sysproxy.SETTINGS))
    monkeypatch.setattr(sysproxy, "_current_sid", lambda: "")
    monkeypatch.setattr(paths, "PROXY_JSON", str(tmp_path / "proxy.json"))
    monkeypatch.setattr(sysproxy, "notify", lambda: calls.append(1))
    return fake


def _put(reg, values):
    reg.keys[Reg._path(Reg.HKEY_CURRENT_USER, sysproxy.SETTINGS)] = dict(values)


def _values(reg):
    return reg.keys[Reg._path(Reg.HKEY_CURRENT_USER, sysproxy.SETTINGS)]


def _mark(tmp_path):
    return json.loads((tmp_path / "proxy.json").read_text(encoding="utf-8"))


OLD = {"ProxyEnable": 0, "ProxyServer": "10.0.0.1:3128",
       "ProxyOverride": "*.corp.example"}


def test_apply_включает_прокси_и_запоминает_прежние(reg, calls, tmp_path):
    _put(reg, OLD)

    sysproxy.apply(24567, sysproxy.override(["corp.example"]))

    values = _values(reg)
    assert values["ProxyEnable"] == 1
    assert values["ProxyServer"] == "127.0.0.1:24567"
    assert "<local>" in values["ProxyOverride"]
    assert "*.corp.example" in values["ProxyOverride"]
    assert _mark(tmp_path)["saved"] == OLD
    assert _mark(tmp_path)["port"] == 24567
    assert calls == [1]


def test_restore_возвращает_прежние_и_убирает_отметку(reg, calls, tmp_path):
    _put(reg, OLD)
    sysproxy.apply(24567)

    assert sysproxy.restore() is True

    assert _values(reg) == OLD
    assert _mark(tmp_path) == {"port": 24567}
    assert calls == [1, 1]


def test_restore_не_трогает_чужой_прокси(reg, calls, tmp_path):
    _put(reg, OLD)
    sysproxy.apply(24567)
    _put(reg, {"ProxyEnable": 1, "ProxyServer": "192.168.1.1:8080",
               "ProxyOverride": ""})

    assert sysproxy.restore() is False

    assert _values(reg)["ProxyServer"] == "192.168.1.1:8080"
    assert _mark(tmp_path) == {"port": 24567}
    assert calls == [1]


def test_повторное_включение_не_затирает_снимок(reg, tmp_path):
    _put(reg, OLD)
    sysproxy.apply(1111)

    sysproxy.apply(2222)

    assert _values(reg)["ProxyServer"] == "127.0.0.1:2222"
    assert _mark(tmp_path)["saved"] == OLD


def test_restore_возвращает_блобы_прежних_настроек(reg, calls, tmp_path):
    _put(reg, dict(OLD, DefaultConnectionSettings=b"\x01old",
                   SavedLegacySettings=b"\x02legacy"))
    sysproxy.apply(24567)
    _values(reg)["DefaultConnectionSettings"] = b"\x03vpn"

    assert sysproxy.restore() is True

    assert _values(reg)["DefaultConnectionSettings"] == b"\x01old"
    assert _values(reg)["SavedLegacySettings"] == b"\x02legacy"
    assert _mark(tmp_path) == {"port": 24567}


def test_restore_убирает_блобы_которых_не_было(reg, calls, tmp_path):
    _put(reg, OLD)
    sysproxy.apply(24567)
    _values(reg)["DefaultConnectionSettings"] = b"\x03vpn"

    assert sysproxy.restore() is True

    assert "DefaultConnectionSettings" not in _values(reg)


def test_отметка_без_блоба_их_не_трогает(reg, calls, tmp_path):
    _put(reg, OLD)
    sysproxy.apply(24567)
    mark = _mark(tmp_path)
    mark.pop("blobs")
    mark["entries"][""].pop("blobs")
    (tmp_path / "proxy.json").write_text(json.dumps(mark), encoding="utf-8")
    _values(reg)["DefaultConnectionSettings"] = b"\x03vpn"

    assert sysproxy.restore() is True

    assert _values(reg)["DefaultConnectionSettings"] == b"\x03vpn"


def test_повторное_включение_не_затирает_блобы(reg, tmp_path):
    _put(reg, dict(OLD, DefaultConnectionSettings=b"\x01old"))
    sysproxy.apply(1111)
    _values(reg)["DefaultConnectionSettings"] = b"\x03vpn"

    sysproxy.apply(2222)
    sysproxy.restore()

    assert _values(reg)["DefaultConnectionSettings"] == b"\x01old"


def test_порт_переживает_снятие_прокси(reg, calls, tmp_path):
    _put(reg, OLD)
    sysproxy.apply(24567)

    sysproxy.restore()

    assert sysproxy.mark() == {}
    assert sysproxy.port() == 24567


def test_отметка_с_портом_не_считается_следом(reg, tmp_path):
    (tmp_path / "proxy.json").write_text('{"port": 24567}', encoding="utf-8")

    assert sysproxy.restore() is False
    assert sysproxy.mark() == {}
    assert sysproxy.port() == 24567


def test_битая_отметка_не_мешает(reg, tmp_path, calls):
    (tmp_path / "proxy.json").write_text("{битый", encoding="utf-8")

    assert sysproxy.restore() is False
    assert calls == []


def test_override_локалка_и_домены_без_повторов():
    text = sysproxy.override(["*.corp.example", ".intra.example",
                              "corp.example", ""])

    items = text.split(";")
    assert items[:len(sysproxy.LOCAL)] == list(sysproxy.LOCAL)
    assert items[len(sysproxy.LOCAL):] == ["*.corp.example",
                                           "*.intra.example"]


def test_port_open_видит_слушающий_порт():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        assert sysproxy.port_open(port) is True

    assert sysproxy.port_open(port) is False


def test_под_системой_куст_консольного_пользователя(monkeypatch):
    fake = Reg()
    monkeypatch.setattr(sysproxy, "_reg", lambda: fake)
    monkeypatch.setattr(sysproxy, "_system", lambda: True)
    monkeypatch.setattr(sysproxy, "_console_sid", lambda: "S-1-5-21-9")

    assert sysproxy._hive() == (
        fake.HKEY_USERS, "S-1-5-21-9\\" + sysproxy.SETTINGS)


def _user_path(reg, sid):
    return Reg._path(Reg.HKEY_USERS, f"{sid}\\{sysproxy.SETTINGS}")


def _sid_setup(monkeypatch, tmp_path, calls, sid):
    fake = Reg()
    monkeypatch.setattr(sysproxy, "_reg", lambda: fake)
    monkeypatch.setattr(paths, "PROXY_JSON", str(tmp_path / "proxy.json"))
    monkeypatch.setattr(sysproxy, "notify", lambda: calls.append(1))
    monkeypatch.setattr(sysproxy, "_system", lambda: True)
    monkeypatch.setattr(sysproxy, "_console_sid", lambda: sid[0])
    return fake


def test_снимок_помнит_sid_и_возвращает_его_куст(monkeypatch, tmp_path, calls):
    sid = ["S-1-5-21-1"]
    reg = _sid_setup(monkeypatch, tmp_path, calls, sid)
    path = _user_path(reg, sid[0])
    reg.keys[path] = dict(OLD)

    sysproxy.apply(24567)
    assert _mark(tmp_path)["sid"] == sid[0]

    sid[0] = "S-1-5-21-2"

    assert sysproxy.restore() is True
    assert reg.keys[path] == OLD


def test_новый_пользователь_берёт_свой_снимок(monkeypatch, tmp_path, calls):
    sid = ["S-1-5-21-1"]
    reg = _sid_setup(monkeypatch, tmp_path, calls, sid)
    reg.keys[_user_path(reg, sid[0])] = dict(OLD)
    sysproxy.apply(24567)

    other = {"ProxyEnable": 1, "ProxyServer": "172.16.0.1:8080",
             "ProxyOverride": ""}
    sid[0] = "S-1-5-21-2"
    reg.keys[_user_path(reg, sid[0])] = dict(other)

    sysproxy.apply(24567)

    assert _mark(tmp_path)["entries"][sid[0]]["saved"] == other


def test_applied_сверяет_куст_текущего_пользователя(monkeypatch, tmp_path, calls):
    sid = ["S-1-5-21-1"]
    reg = _sid_setup(monkeypatch, tmp_path, calls, sid)
    reg.keys[_user_path(reg, sid[0])] = dict(OLD)
    sysproxy.apply(24567)

    assert sysproxy.applied() is True

    reg.keys[_user_path(reg, sid[0])]["ProxyServer"] = "10.0.0.9:1"
    assert sysproxy.applied() is False

    reg.keys[_user_path(reg, sid[0])]["ProxyServer"] = "127.0.0.1:24567"
    reg.keys[_user_path(reg, sid[0])]["ProxyEnable"] = 0
    assert sysproxy.applied() is False


def test_старая_отметка_без_sid_восстанавливается(reg, calls, tmp_path):
    _put(reg, OLD)
    sysproxy.apply(24567)
    mark = _mark(tmp_path)
    legacy = {"server": mark["server"], "port": mark["port"], "saved": OLD}
    (tmp_path / "proxy.json").write_text(json.dumps(legacy), encoding="utf-8")

    assert sysproxy.restore() is True

    assert _values(reg) == OLD


def test_restore_возвращает_кусты_двух_пользователей(monkeypatch, tmp_path, calls):
    sid = ["S-1-5-21-1"]
    reg = _sid_setup(monkeypatch, tmp_path, calls, sid)
    reg.keys[_user_path(reg, sid[0])] = dict(OLD)
    sysproxy.apply(24567)

    other = {"ProxyEnable": 1, "ProxyServer": "172.16.0.1:8080",
             "ProxyOverride": ""}
    sid[0] = "S-1-5-21-2"
    reg.keys[_user_path(reg, sid[0])] = dict(other)
    sysproxy.apply(24567)

    assert sysproxy.restore() is True

    assert reg.keys[_user_path(reg, "S-1-5-21-1")] == OLD
    assert reg.keys[_user_path(reg, "S-1-5-21-2")] == other


def test_сбой_одного_куста_не_отменяет_остальные(monkeypatch, tmp_path, calls):
    sid = ["S-1-5-21-1"]
    reg = _sid_setup(monkeypatch, tmp_path, calls, sid)
    reg.keys[_user_path(reg, sid[0])] = dict(OLD)
    sysproxy.apply(24567)

    other = {"ProxyEnable": 1, "ProxyServer": "172.16.0.1:8080",
             "ProxyOverride": ""}
    sid[0] = "S-1-5-21-2"
    reg.keys[_user_path(reg, sid[0])] = dict(other)
    sysproxy.apply(24567)

    real_read = sysproxy._read

    def read(hive=None):
        if hive and hive[1].startswith("S-1-5-21-1\\"):
            raise PermissionError("куст занят")
        return real_read(hive)

    monkeypatch.setattr(sysproxy, "_read", read)

    assert sysproxy.restore() is True

    assert reg.keys[_user_path(reg, "S-1-5-21-2")] == other
    assert (tmp_path / "proxy.json").exists()

    monkeypatch.setattr(sysproxy, "_read", real_read)

    assert sysproxy.restore() is True

    assert reg.keys[_user_path(reg, "S-1-5-21-1")] == OLD
    assert "server" not in _mark(tmp_path)


def test_ошибка_токена_это_OSError(monkeypatch):
    import sys
    import types

    def no_token(*_args, **_kwargs):
        raise RuntimeError("нет токена")

    monkeypatch.setitem(sys.modules, "win32api", types.SimpleNamespace(
        GetCurrentProcess=lambda: 1, CloseHandle=lambda _handle: None))
    monkeypatch.setitem(sys.modules, "win32security", types.SimpleNamespace(
        TOKEN_QUERY=1, OpenProcessToken=no_token))

    with pytest.raises(OSError):
        sysproxy._system()


def test_ошибка_sid_это_OSError(monkeypatch):
    import sys
    import types

    def no_sid(*_args, **_kwargs):
        raise RuntimeError("нет SID")

    monkeypatch.setitem(sys.modules, "win32api", types.SimpleNamespace(
        CloseHandle=lambda _handle: None))
    monkeypatch.setitem(sys.modules, "win32security", types.SimpleNamespace(
        TokenUser=1, GetTokenInformation=no_sid))
    monkeypatch.setitem(sys.modules, "win32ts", types.SimpleNamespace(
        WTSQueryUserToken=lambda _session: object()))
    monkeypatch.setattr(sysproxy.ctypes, "windll", types.SimpleNamespace(
        kernel32=types.SimpleNamespace(
            WTSGetActiveConsoleSessionId=lambda: 0)), raising=False)

    with pytest.raises(OSError):
        sysproxy._console_sid()


def test_нет_консольного_пользователя_это_OSError(monkeypatch):
    import sys
    import types

    def no_token(_session):
        raise RuntimeError("нет пользователя")

    monkeypatch.setitem(sys.modules, "win32api", types.SimpleNamespace())
    monkeypatch.setitem(sys.modules, "win32security", types.SimpleNamespace())
    monkeypatch.setitem(sys.modules, "win32ts",
                        types.SimpleNamespace(WTSQueryUserToken=no_token))
    monkeypatch.setattr(sysproxy.ctypes, "windll", types.SimpleNamespace(
        kernel32=types.SimpleNamespace(
            WTSGetActiveConsoleSessionId=lambda: 0)), raising=False)

    with pytest.raises(OSError):
        sysproxy._console_sid()
