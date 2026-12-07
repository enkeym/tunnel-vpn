"""Окно: конфиги и правила по id туннеля — вопрос о месте конфига, удаление
последнего, списки правил из файла."""

import pytest

from conftest import NoTimer, SyncThread, vpn_key
from tunnelvpn import ipc, window

WG = "[Interface]\nAddress = 10.53.0.4/32\n[Peer]\nAllowedIPs = 10.53.0.0/16\n"


def _api(monkeypatch, replies):
    """Окно с подменёнными каналом и UAC: replies — ответы админ-команд по очереди."""
    admin, shown = [], []
    monkeypatch.setattr(ipc, "call", lambda op, **_kw: {"ok": True, "status": {}})
    monkeypatch.setattr(window.threading, "Thread", SyncThread)
    monkeypatch.setattr(window.threading, "Timer", NoTimer)
    api = window.Api({})

    def admin_call(op, **kw):
        admin.append((op, kw))
        return replies.pop(0) if replies else {"ok": True}
    monkeypatch.setattr(api, "_admin_call", admin_call)
    monkeypatch.setattr(api, "js", lambda fn, arg=None: shown.append((fn, arg)))
    return api, admin, shown


def test_вопрос_о_месте_и_замена_без_повторного_диалога(monkeypatch, tmp_path):
    conf = tmp_path / "office-2.conf"
    conf.write_text(WG, encoding="utf-8")
    ask = {"id": "work", "name": "office", "conf": "office"}
    api, admin, shown = _api(monkeypatch, [{"ok": False, "ask": ask, "error": "…"}])
    monkeypatch.setattr(api, "_pick", lambda _types: str(conf))

    api.send("add_config", {})
    api.send("place_config", {"place": "replace", "tunnel": "work"})

    assert ("askPlace", {**ask, "file": "office-2"}) in shown
    assert "failed" not in [fn for fn, _ in shown]
    # Место выбирает служба; ответ человека несёт тот же файл.
    assert admin == [
        ("add-config", {"name": "office-2", "text": WG, "tunnel": "", "place": ""}),
        ("add-config", {"name": "office-2", "text": WG, "tunnel": "work",
                        "place": "replace"})]


def test_брошенный_conf_идёт_службе_как_добавление(monkeypatch, tmp_path):
    conf, txt = tmp_path / "office-2.conf", tmp_path / "notes.txt"
    conf.write_text(WG, encoding="utf-8")
    txt.write_text("x", encoding="utf-8")
    api, admin, shown = _api(monkeypatch, [])
    files = [{"name": "notes.txt", "pywebviewFullPath": str(txt)},
             {"name": "office-2.conf", "pywebviewFullPath": str(conf)}]

    api._drop({"type": "drop", "dataTransfer": {"files": files}})

    # Место выбирает служба — как у «Добавить конфиг…» без туннеля.
    assert admin == [("add-config", {"name": "office-2", "text": WG, "tunnel": "", "place": ""})]
    assert "failed" not in [fn for fn, _ in shown]


def test_json_файл_идёт_импортом_ссылок(monkeypatch, tmp_path):
    cfg = tmp_path / "singbox.json"
    cfg.write_text('{"outbounds": []}', encoding="utf-8")
    api, admin, shown = _api(monkeypatch, [{"ok": True}])
    monkeypatch.setattr(api, "_pick", lambda _types: str(cfg))

    api.send("add_config", {})

    assert admin == [("add-link", {"link": '{"outbounds": []}',
                                   "tunnel": "", "place": ""})]
    assert "failed" not in [fn for fn, _ in shown]


def test_список_ссылок_из_файла_идёт_импортом(monkeypatch, tmp_path):
    txt = tmp_path / "nodes.txt"
    txt.write_text(VLESS + "\n", encoding="utf-8")
    api, admin, shown = _api(monkeypatch, [{"ok": True}])
    monkeypatch.setattr(api, "_pick", lambda _types: str(txt))

    api.send("add_config", {})

    assert admin == [("add-link", {"link": VLESS + "\n", "tunnel": "", "place": ""})]
    assert "failed" not in [fn for fn, _ in shown]


def test_добавление_конфига_и_ссылок_не_применяет_vpn(monkeypatch):
    api, admin, _ = _api(monkeypatch, [
        {"ok": True, "place": "to"},
        {"ok": True, "place": "to"},
        {"ok": True, "place": "to"},
    ])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append(op) or
                        {"ok": True, "status": {}})

    api._send_config("new", WG, "", "")
    assert api._add_link({"link": "vless://example"})["ok"]
    assert api._add_subscription({"url": "https://example.test/sub"})["ok"]

    assert [op for op, _ in admin] == ["add-config", "add-link", "add-subscription"]
    assert "apply" not in calls


def test_брошенный_не_conf_объясняется_и_не_шлётся(monkeypatch, tmp_path):
    api, admin, shown = _api(monkeypatch, [])

    # Без pywebviewFullPath — WebView2 пути не отдал.
    api._drop({"type": "drop", "dataTransfer": {"files": [{"name": "a.conf"}]}})

    assert admin == []
    assert shown == [("failed", "Нужен файл .conf или .vpn")]


def test_брошенный_vpn_идёт_импортом(monkeypatch, tmp_path):
    key = tmp_path / "config.vpn"
    text = vpn_key() + "\n"
    key.write_text(text, encoding="utf-8")
    api, admin, shown = _api(monkeypatch, [{"ok": True}])

    api._drop({"type": "drop", "dataTransfer": {"files": [
        {"name": "config.vpn", "pywebviewFullPath": str(key)}]}})

    assert admin == [("add-link", {"link": text, "tunnel": "", "place": ""})]
    assert "failed" not in [fn for fn, _ in shown]


def test_отказ_ключа_у_брошенного_vpn_виден(monkeypatch, tmp_path):
    key = tmp_path / "config.vpn"
    key.write_text(vpn_key() + "\n", encoding="utf-8")
    api, _, shown = _api(
        monkeypatch, [{"ok": False, "error": "ключ vpn:// не от Amnezia Premium"}])

    api._drop({"type": "drop", "dataTransfer": {"files": [
        {"name": "config.vpn", "pywebviewFullPath": str(key)}]}})

    assert shown == [("failed", "ключ vpn:// не от Amnezia Premium")]


def test_брошенный_битый_vpn_объясняется_и_не_шлётся(monkeypatch, tmp_path):
    key = tmp_path / "config.vpn"
    key.write_text("vpn://!!!!\n", encoding="utf-8")
    api, admin, shown = _api(monkeypatch, [])

    api._drop({"type": "drop", "dataTransfer": {"files": [
        {"name": "config.vpn", "pywebviewFullPath": str(key)}]}})

    assert admin == []
    assert shown == [("failed", "ключ vpn:// не декодируется из base64")]


def test_диалог_файла_предлагает_vpn(monkeypatch):
    api, _, _ = _api(monkeypatch, [])
    picked = []
    monkeypatch.setattr(api, "_pick", lambda types: picked.append(types) or "")

    api.send("add_config", {})

    assert "*.vpn" in picked[0][0]


AWG = ("[Interface]\nPrivateKey = PRIV0secret=\nAddress = 10.8.0.2/32, fd00::2/128\n"
       "DNS = 10.1.1.5\nMTU = 1420\nJc = 4\nS1 = 15\nH1 = 1-5\nHeaderProtectionKey = HPK0secret=\n\n"
       "[Peer]\nPublicKey = PUB0key=\nPresharedKey = PSK0secret=\n"
       "AllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.net:51820\nPersistentKeepalive = 25\n")


def test_подробности_без_ключей_и_с_mtu_сборки(monkeypatch):
    api, admin, _ = _api(monkeypatch, [{"ok": True, "text": AWG}])

    got = api.send("conf_details", {"tunnel": "home", "name": "nl-1"})

    assert admin == [("read-config", {"tunnel": "home", "name": "nl-1"})]
    assert "secret" not in str(got) and "PUB0key" not in str(got)
    assert got["ok"] and got["awg"] and got["path"].endswith("nl-1.conf")
    assert got["address"] == ["10.8.0.2/32", "fd00::2/128"]
    assert (got["endpoint"], got["dns"], got["allowed"], got["keepalive"]) == (
        "vpn.example.net:51820", ["10.1.1.5"], ["0.0.0.0/0"], "25")
    # AWG с junk: служба соберёт с 1280, а не с 1420 из файла.
    assert (got["mtu"], got["mtu_file"], got["cut"]) == (1280, 1420, True)
    # Имена полей маскировки — как в файле.
    assert got["mask"] == [["Jc", "4"], ["S1", "15"], ["H1", "1-5"]]
    assert got["problem"] == ""


def test_подробности_wg_без_mtu_и_с_ошибкой_сборки(monkeypatch):
    api, _, _ = _api(monkeypatch, [{"ok": True, "text": WG}])

    got = api.send("conf_details", {"tunnel": "work", "name": "office"})

    assert not got["awg"] and got["mask"] == []
    assert (got["mtu"], got["mtu_file"], got["cut"]) == (1280, None, False)
    assert "PrivateKey" in got["problem"]


def test_подробности_отказ_прав_возвращается_ответом(monkeypatch):
    api, _, shown = _api(monkeypatch, [{"ok": False, "error": "отменено"}])

    got = api.send("conf_details", {"tunnel": "home", "name": "nl-1"})

    # Ошибку показывает страница по ответу — без второго тоста через failed.
    assert got == {"ok": False, "error": "отменено"}
    assert shown == []


def test_ответ_на_вопрос_без_вопроса_ничего_не_шлёт(monkeypatch):
    api, admin, _ = _api(monkeypatch, [])

    api.send("place_config", {"place": "new"})

    assert admin == []


def test_удаление_последнего_передаёт_выбор_о_туннеле(monkeypatch):
    api, admin, shown = _api(monkeypatch, [])

    api.send("del_config", {"tunnel": "work", "name": "office", "drop_tunnel": True})

    assert admin == [("remove-config", {"tunnel": "work", "name": "office",
                                        "drop_tunnel": True})]
    assert ("closeSheet", None) in shown


@pytest.mark.parametrize("legacy", [False, True])
def test_выбор_конфига_без_прав_по_id_туннеля(monkeypatch, legacy):
    api, admin, _ = _api(monkeypatch, [])
    calls = []
    selected = {"ok": True, "tunnel": "home", "active": "de-2"}
    if not legacy:
        selected["applied"] = "sides"

    def call(op, **kw):
        calls.append((op, kw))
        return selected if op == "set-active" else {"ok": True, "status": {}}

    monkeypatch.setattr(ipc, "call", call)

    api.send("use_config", {"tunnel": "home", "name": "de-2"})

    # set-active в USER_OPS: клик по запасному не спрашивает UAC.
    assert calls[0] == ("set-active", {"tunnel": "home", "name": "de-2", "apply": True})
    assert [op for op, _ in calls if op in ("apply", "status")] == (
        ["apply", "status"] if legacy else ["status"])
    assert admin == []


@pytest.mark.parametrize("ok", [True, False])
def test_итог_выбора_конфига_привязан_к_запросу(monkeypatch, ok):
    api, _, shown = _api(monkeypatch, [])
    reply = ({"ok": True, "applied": "sides", "route_gen": 12} if ok
             else {"ok": False, "error": "конфиг не применить"})
    monkeypatch.setattr(ipc, "call", lambda op, **kw: reply if op == "set-active"
                        else {"ok": True, "status": {}})

    api.send("use_config", {"tunnel": "home", "name": "de-2", "seq": 7})

    assert ("configApplied", {"tunnel": "home", "seq": 7, "reply": reply}) in shown
    assert not any(name == "failed" for name, _ in shown)


def test_выбор_конфига_без_id_туннеля_возвращает_ошибку(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    monkeypatch.setattr(ipc, "call", lambda op, **kw: {"ok": True, "status": {}})

    api.send("use_config", {"name": "de-2", "seq": 7})

    assert any(name == "failed" for name, _ in shown)


def test_вкл_выкл_туннеля_без_прав_и_сразу_на_живой_vpn(monkeypatch):
    api, admin, shown = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "status": {}})

    api.send("set_enabled", {"tunnel": "work", "on": False})

    # set-enabled в USER_OPS, как stop; флаг на живой VPN переносит apply —
    # при необходимости с полным перезапуском.
    assert calls[:2] == [("set-enabled", {"tunnel": "work", "on": False, "replace": False}),
                         ("apply", {})]
    assert admin == []
    assert "failed" not in [fn for fn, _ in shown]


def test_плитка_при_выключенном_vpn_поднимает_только_её(monkeypatch):
    api, admin, shown = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "status": {}})

    api.send("start_only", {"tunnel": "work"})

    # Флаги и start — одна команда службы: между ними никто не вклинится.
    assert calls[0] == ("start-only", {"tunnel": "work"})
    assert admin == []
    assert "failed" not in [fn for fn, _ in shown]


def test_плитка_отказ_службы_виден_и_статус_обновляется(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append(op) or
                        ({"ok": False, "error": "занято"} if op == "start-only" else
                         {"ok": True, "status": {}}))

    api.send("start_only", {"tunnel": "work"})

    assert ("failed", "start_only: занято") in shown
    assert "status" in calls


def test_конфликт_при_включении_предлагает_замену_и_не_применяет(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    calls = []
    clash = [{"id": "t1", "name": "Офис"}]
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": False, "clash": clash, "error": "…"})

    api.send("set_enabled", {"tunnel": "t2", "on": True})

    assert [op for op, _ in calls] == ["set-enabled"]
    assert ("askSwap", {"tunnel": "t2", "clash": clash}) in shown
    assert "failed" not in [fn for fn, _ in shown]


def test_замена_уходит_службе_с_replace(monkeypatch):
    api, _, _ = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "status": {}})

    api.send("set_enabled", {"tunnel": "t2", "on": True, "replace": True})

    assert calls[0] == ("set-enabled", {"tunnel": "t2", "on": True, "replace": True})


def test_опоздавшее_нажатие_не_ложится_поверх_нового(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "status": {}})

    # Мост отдал второе нажатие раньше первого.
    api.send("set_enabled", {"tunnel": "work", "on": True, "seq": 2})
    api.send("set_enabled", {"tunnel": "work", "on": False, "seq": 1})
    # Счёт у каждого туннеля свой.
    api.send("set_enabled", {"tunnel": "home", "on": False, "seq": 1})

    sets = [(kw["tunnel"], kw["on"]) for op, kw in calls if op == "set-enabled"]
    assert sets == [("work", True), ("home", False)]
    assert "failed" not in [fn for fn, _ in shown]


def test_перезагруженная_страница_считает_нажатия_заново(monkeypatch):
    api, _, _ = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "status": {}})
    monkeypatch.setattr(api, "refresh", lambda full=False: None)
    monkeypatch.setattr(api, "reveal", lambda: None)
    api.hidden = True

    api.send("set_enabled", {"tunnel": "work", "on": False, "seq": 5})
    api.send("ready")
    api.send("set_enabled", {"tunnel": "work", "on": True, "seq": 1})

    sets = [kw["on"] for op, kw in calls if op == "set-enabled"]
    assert sets == [False, True]


def test_полный_перезапуск_идёт_сразу_без_вопроса(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "applied": "full"})

    api.send("use_config", {"tunnel": "home", "name": "de-2"})

    assert ("set-active", {"tunnel": "home", "name": "de-2", "apply": True}) in calls
    assert ("apply", {}) not in calls
    assert "askFull" not in [fn for fn, _ in shown]
    assert "failed" not in [fn for fn, _ in shown]


def test_отказ_вкл_выкл_виден_и_не_применяет(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append(op) or
                        {"ok": False, "error": "«Личный» — основной"})

    api.send("set_enabled", {"tunnel": "home", "on": False})

    assert calls == ["set-enabled"]
    assert ("failed", "set_enabled: «Личный» — основной") in shown


def test_вкладка_выключенного_не_применяется_к_живому_vpn(monkeypatch):
    """Set-tunnel сказал «туннель выключен» — живой VPN не трогаем: режим
    запомнится и возьмётся при включении."""
    api, admin, _ = _api(monkeypatch, [{"ok": True, "mode": "all", "enabled": False,
                                        "include": [], "exclude": [],
                                        "include_apps": [], "exclude_apps": []}])
    applied = []
    monkeypatch.setattr(api, "_apply", lambda *a, **k: applied.append(True))

    got = api.send("set_mode", {"tunnel": "t2", "mode": "all", "keep_enabled": True})

    assert got["ok"] and applied == []
    assert admin == [("set-tunnel", {"tunnel": "t2", "mode": "all", "keep_enabled": True})]


def test_списки_выключенного_только_запоминаются(monkeypatch):
    api, _admin, shown = _api(monkeypatch, [{"ok": True, "enabled": False, "mode": "list",
                                             "include": ["a.ru"], "exclude": [],
                                             "include_apps": [], "exclude_apps": []}])
    applied = []
    monkeypatch.setattr(api, "_apply", lambda *a, **k: applied.append(True))

    api.send("save_rules", {"tunnel": "t3", "include": "a.ru"})

    assert applied == []
    saved = next(arg for fn, arg in shown if fn == "rulesSaved")
    assert saved["applied"] == "off" and saved["include"] == ["a.ru"]


def test_команды_плитки_уходят_администратору_с_id_туннеля(monkeypatch):
    api, admin, shown = _api(monkeypatch, [])

    api.send("move_config", {"tunnel": "home", "name": "nl-1", "to": "new"})
    api.send("set_mode", {"tunnel": "t3", "mode": "all"})
    api.send("set_mode", {"tunnel": "t3", "mode": "all", "keep_enabled": True})
    api.send("del_tunnel", "work")

    assert admin == [
        ("move-config", {"tunnel": "home", "name": "nl-1", "to": "new",
                         "drop_tunnel": False}),
        ("set-tunnel", {"tunnel": "t3", "mode": "all"}),
        ("set-tunnel", {"tunnel": "t3", "mode": "all", "keep_enabled": True}),
        ("remove-tunnel", {"tunnel": "work"})]
    assert "failed" not in [fn for fn, _ in shown]


def test_проверка_конфига_без_прав_статус_раньше_отпускания(monkeypatch):
    api, admin, shown = _api(monkeypatch, [])
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "status": {}})
    arg = {"tunnel": "home", "name": "de-2"}

    api._test_config(arg)

    # test-config в USER_OPS: ↻ не спрашивает UAC.
    assert calls[0] == ("test-config", {**arg, "wait": False})
    assert admin == []
    # Иначе testDone перерисовал бы плитку прошлым статусом.
    assert [fn for fn, _ in shown] == ["render", "testDone"]
    assert shown[-1] == ("testDone", arg)


def test_отказ_проверки_виден_и_кнопка_отпускается(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    monkeypatch.setattr(ipc, "call", lambda op, **_kw: {"ok": True, "status": {}}
                        if op == "status" else {"ok": False, "error": "нет конфига x.conf"})

    api._test_config({"tunnel": "home", "name": "x"})

    assert ("failed", "нет конфига x.conf") in shown
    assert shown[-1] == ("testDone", {"tunnel": "home", "name": "x"})


def test_группа_проверяется_последовательно_выбранный_первым(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    calls = []
    wake_at = []

    def call(op, **kw):
        calls.append((op, kw))
        if op == "test-config":
            wake_at.append(api._poll_wake.is_set())
            api._poll_wake.clear()
        return {"ok": True, "status": {}}

    monkeypatch.setattr(ipc, "call", call)
    arg = {"tunnel": "home", "names": ["pt", "de", "nl"]}

    api._test_group(arg)

    assert [kw["name"] for op, kw in calls if op == "test-config"] == ["pt", "de", "nl"]
    assert wake_at == [False, True, True]
    assert shown == [("render", {}), ("testDone", arg)]


def test_галочка_журнала_отпускается_и_при_отказе(monkeypatch):
    api, admin, shown = _api(monkeypatch, [{"ok": False, "error": "отменено"}])

    api.send("log_level", True)

    assert admin == [("set-log-level", {"level": "debug"})]
    fns = [fn for fn, _ in shown]
    assert "logLevelDone" in fns and "failed" in fns


def test_лист_правил_получает_только_поля_туннеля(monkeypatch):
    work = {"id": "work", "name": "Работа", "mode": "list", "active": "corp",
            "include": ["corp.example"], "exclude": ["198.51.100.7/32"],
            "include_apps": [], "exclude_apps": [], "switchable": False, "lab": 1}
    api, admin, shown = _api(monkeypatch, [{"ok": True, "tunnels": [work]},
                                           {"ok": True, "tunnels": [work]}])

    api.send("tunnel_rules", "work")
    api.send("tunnel_rules", "gone")

    assert admin == [("get-tunnels", {}), ("get-tunnels", {})]
    assert shown[0] == ("showRules", {**{k: v for k, v in work.items() if k != "lab"},
                                      "pinned": False})
    assert shown[1][0] == "failed"


def test_экспорт_правил_читается_обратно_загрузкой(monkeypatch, tmp_path):
    out = tmp_path / "rules.json"
    asked = {}

    class Win:
        def create_file_dialog(self, _kind, **kw):
            asked.update(kw)
            return (str(out),)
    api, _, shown = _api(monkeypatch, [])
    api.holder["window"] = Win()
    api.send("export_rules", {"name": "Работа", "include": ["corp.example"],
                              "exclude": ["198.51.100.7/32"]})

    assert asked["save_filename"] == "Работа.json"
    assert "failed" not in [fn for fn, _ in shown]
    assert window._rules_from_file(out.read_text(encoding="utf-8")) == {
        "include": "corp.example", "exclude": "198.51.100.7/32"}


def test_ссылки_запрашиваются_у_службы(monkeypatch):
    api, admin, _ = _api(monkeypatch, [{"ok": True, "text": "vless://…", "profiles": 1}])

    got = api.send("links", {"scope": "profile", "id": "p_0123456789abcdef"})

    assert got == {"ok": True, "text": "vless://…", "profiles": 1}
    assert admin == [("export-links", {"scope": "profile", "id": "p_0123456789abcdef",
                                       "tunnel": "", "name": ""})]


def test_экспорт_ссылок_пишет_текст(monkeypatch, tmp_path):
    out = tmp_path / "links.txt"

    class Win:
        def create_file_dialog(self, _kind, **_kw):
            return (str(out),)
    api, admin, _ = _api(monkeypatch, [{"ok": True, "text": "vless://first\nvless://second"}])
    api.holder["window"] = Win()

    api.send("export_links", {"scope": "all", "name": "Все ссылки"})

    assert admin == [("export-links", {"scope": "all", "id": "", "tunnel": "",
                                       "name": ""})]
    assert out.read_text(encoding="utf-8") == "vless://first\nvless://second\n"


def test_экспорт_основного_читается_обратно_с_программами(monkeypatch, tmp_path):
    out = tmp_path / "rules.json"

    class Win:
        def create_file_dialog(self, _kind, **_kw):
            return (str(out),)
    api, _, shown = _api(monkeypatch, [])
    api.holder["window"] = Win()
    api.send("export_rules", {"name": "Работа", "exclude": ["a.ru"],
                              "include_apps": ["C:\\A b\\a.exe"],
                              "exclude_apps": ["D:\\b.exe"]})

    assert "failed" not in [fn for fn, _ in shown]
    assert window._rules_from_file(out.read_text(encoding="utf-8")) == {
        "include": "", "exclude": "a.ru", "include_apps": "C:\\A b\\a.exe",
        "exclude_apps": "D:\\b.exe"}


def test_файл_экспорта_основного_несёт_программы_строками():
    text = '{"include": [], "exclude": ["a.ru"], "exclude_apps": ["C:\\\\A b\\\\a.exe", "D:\\\\b.exe"]}'

    assert window._rules_from_file(text) == {"include": "", "exclude": "a.ru",
                                             "exclude_apps": "C:\\A b\\a.exe\nD:\\b.exe"}


def test_файл_без_программ_не_трогает_их_поле():
    """Экспорт туннеля «по списку» программ не пишет: поле основного не очищается."""
    assert "exclude_apps" not in window._rules_from_file('{"exclude": ["a.ru"]}')


def test_выбранная_программа_уходит_в_лист_путём(monkeypatch):
    api, admin, shown = _api(monkeypatch, [])
    picked = iter(["C:\\Games\\..\\Steam\\steam.exe", None])
    monkeypatch.setattr(api, "_pick", lambda _types: next(picked))

    api.send("pick_app")
    api.send("pick_app")

    # Выбор — правка поля, не запись: служба не зовётся; передумали — тишина.
    assert shown == [("appPicked", {"path": "C:\\Steam\\steam.exe",
                                    "field": "exclude_apps"})]
    assert admin == []


def test_выбранная_программа_уходит_в_поле_по_ключу(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    monkeypatch.setattr(api, "_pick", lambda _types: "C:\\A\\a.exe")

    api.send("pick_app", {"field": "include_apps"})

    assert shown == [("appPicked", {"path": "C:\\A\\a.exe",
                                    "field": "include_apps"})]


def test_файл_экспорта_раскладывается_по_полям():
    text = '﻿{"include": ["corp.example", "198.51.100.7/32"], "exclude": []}'

    assert window._rules_from_file(text) == {"include": "corp.example\n198.51.100.7/32",
                                             "exclude": ""}


def test_простой_текст_идёт_в_первое_поле_целиком():
    assert window._rules_from_file("a.ru, 1.2.3.4") == {"text": "a.ru, 1.2.3.4"}
    # JSON, но не наш: ни include, ни exclude — тоже просто текст.
    assert window._rules_from_file('["a.ru"]') == {"text": '["a.ru"]'}
    assert window._rules_from_file('{"exclude": 5}') == {"include": "", "exclude": ""}


VLESS = ("vless://00000000-0000-4000-8000-000000000001@example.com:443"
         "?type=ws&security=tls&encryption=none&path=%2Fws&host=example.com"
         "&sni=example.com&fp=chrome#Test%20Server")


def test_вставленная_ссылка_уходит_службе_и_закрывает_лист(monkeypatch):
    api, admin, shown = _api(monkeypatch, [{"ok": True, "tunnel": "v"}])
    monkeypatch.setattr(api, "_apply", lambda *a, **k: shown.append(("apply", None)))

    got = api.send("add_link", {"link": VLESS, "tunnel": "", "place": ""})

    assert got == {"ok": True, "tunnel": "v"}
    assert admin == [("add-link", {"link": VLESS, "tunnel": "", "place": ""})]
    assert ("closeSheet", None) in shown
    assert "render" in [fn for fn, _ in shown]
    assert "apply" not in [fn for fn, _ in shown]


def test_отказ_ссылки_возвращается_и_лист_остаётся(monkeypatch):
    api, _, shown = _api(monkeypatch, [{"ok": False, "error": "Reality не поддерживается"}])
    applied = []
    monkeypatch.setattr(api, "_apply", lambda *a, **k: applied.append(True))

    got = api.send("add_link", {"link": VLESS})

    assert got == {"ok": False, "error": "Reality не поддерживается"}
    assert applied == []
    assert "closeSheet" not in [fn for fn, _ in shown]


def test_подписка_уходит_службе_с_флагом_частных_адресов(monkeypatch):
    api, admin, shown = _api(monkeypatch, [{"ok": True, "added": 2}])
    monkeypatch.setattr(api, "_apply", lambda *a, **k: shown.append(("apply", None)))

    got = api.send("add_subscription", {"url": "https://example.com/sub",
                                        "name": "Токио", "allow_private": True})

    assert got == {"ok": True, "added": 2}
    assert admin == [("add-subscription", {"url": "https://example.com/sub",
                                           "name": "Токио", "allow_private": True})]
    assert ("closeSheet", None) in shown
    assert "render" in [fn for fn, _ in shown]
    assert "apply" not in [fn for fn, _ in shown]


def test_подробности_vless_без_uuid(monkeypatch):
    api, admin, _ = _api(monkeypatch, [{"ok": True, "text": VLESS}])

    got = api.send("conf_details", {"tunnel": "v", "name": "p1", "proto": "vless"})

    assert admin == [("read-config", {"tunnel": "v", "name": "p1"})]
    assert got["ok"] and got["proto"] == "vless"
    assert (got["endpoint"], got["transport"]) == ("example.com:443", "WebSocket")
    assert (got["host"], got["ws_path"], got["sni"], got["fp"]) == (
        "example.com", "/ws", "example.com", "chrome")
    assert "00000000-0000-4000-8000-000000000001" not in str(got)


def test_подробности_vless_с_битой_ссылкой_объясняются(monkeypatch):
    api, _, _ = _api(monkeypatch, [{"ok": True, "text": "мусор"}])

    got = api.send("conf_details", {"tunnel": "v", "name": "p1", "proto": "vless"})

    assert not got["ok"] and "vless" in got["error"]


def test_правка_vless_профиля_отклоняется_подсказкой(monkeypatch):
    api, _, shown = _api(monkeypatch, [])
    monkeypatch.setattr(ipc, "call", lambda op, **_kw: {"ok": True, "status": {"tunnels": [
        {"id": "v", "proto": "vless", "confs": ["p1"], "active": "p1"}]}})

    api._edit_conf("v", "p1")

    assert shown == [("failed", "VLESS-профиль меняется повторной вставкой ссылки")]


def test_профиль_и_флаг_источника_без_лишнего_перезапуска(monkeypatch):
    api, admin, _ = _api(monkeypatch, [{"ok": True}, {"ok": True}])
    applied, refreshed = [], []
    monkeypatch.setattr(api, "_apply", lambda *a, **k: applied.append(True))
    monkeypatch.setattr(api, "refresh", lambda full=False: refreshed.append(full))

    assert api.send("remove_profile", {"id": "p1"}) == {"ok": True}
    assert api.send("set_allow_private", {"id": "s1", "on": True}) == {"ok": True}

    assert admin == [("remove-profile", {"id": "p1"}),
                     ("set-allow-private", {"id": "s1", "on": True})]
    assert applied == [True] and refreshed == [True]


def test_переключатель_авто_подписки_не_перезапускает_vpn(monkeypatch):
    api, admin, _ = _api(monkeypatch, [{"ok": True, "auto": True}])
    applied, refreshed = [], []
    monkeypatch.setattr(api, "_apply", lambda *a, **k: applied.append(True))
    monkeypatch.setattr(api, "refresh", lambda full=False: refreshed.append(full))

    assert api.send("set_subscription_auto", {"id": "s1", "on": True}) == {
        "ok": True, "auto": True}

    assert admin == [("set-subscription-auto", {"id": "s1", "on": True})]
    assert applied == [] and refreshed == [True]


def test_обновление_подписки_применяется(monkeypatch):
    api, admin, _ = _api(monkeypatch, [{"ok": True, "added": 1}])
    applied = []
    monkeypatch.setattr(api, "_apply", lambda *a, **k: applied.append(True))

    got = api.send("update_subscription", {"id": "s1"})

    assert got == {"ok": True, "added": 1}
    assert admin == [("update-subscription", {"id": "s1"})]
    assert applied == [True]


def test_список_подписок_возвращается_ответом(monkeypatch):
    reply = {"ok": True, "subscriptions": [], "profiles": [], "tunnels": []}
    api, admin, shown = _api(monkeypatch, [reply])

    assert api.send("list_subscriptions", {}) == reply
    assert admin == [("list-subscriptions", {})]
    assert shown == []


def test_предпросмотр_ссылки_уходит_службе_без_записи(monkeypatch):
    reply = {"ok": True, "type": "link", "name": "Test Server",
             "host": "example.com", "port": 443, "profiles": 1}
    api, admin, shown = _api(monkeypatch, [reply])
    applied = []
    monkeypatch.setattr(api, "_apply", lambda *a, **k: applied.append(True))

    assert api.send("preview", {"link": VLESS}) == reply

    assert admin == [("preview", {"link": VLESS, "url": "", "name": "",
                                  "allow_private": False, "kind": "auto"})]
    assert shown == [] and applied == []


def test_предпросмотр_подписки_передаёт_имя_и_флаг(monkeypatch):
    reply = {"ok": True, "type": "base64", "name": "Моя",
             "host": "sub.example.test", "port": 443, "profiles": 2}
    api, admin, shown = _api(monkeypatch, [reply])

    got = api.send("preview", {"url": "https://sub.example.test/sub",
                               "name": "Моя", "allow_private": True})

    assert got == reply
    assert admin == [("preview", {"link": "", "url": "https://sub.example.test/sub",
                                  "name": "Моя", "allow_private": True,
                                  "kind": "auto"})]
    assert shown == []


def _ipc_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(ipc, "call", lambda op, **kw: calls.append((op, kw)) or
                        {"ok": True, "status": {}})
    return calls


def test_удаление_не_из_активного_основного_применяется_без_вопроса(monkeypatch):
    api, _, shown = _api(monkeypatch, [{"ok": True, "main": False}])
    calls = _ipc_calls(monkeypatch)

    api.send("del_config", {"tunnel": "work", "name": "office"})

    assert ("apply", {}) in calls
    assert "askFull" not in [fn for fn, _ in shown]


def test_удаление_из_активного_основного_применяется_без_вопроса(monkeypatch):
    api, _, shown = _api(monkeypatch, [{"ok": True, "main": True}])
    calls = _ipc_calls(monkeypatch)

    api.send("del_config", {"tunnel": "home", "name": "nl-1"})

    assert ("apply", {}) in calls
    assert "askFull" not in [fn for fn, _ in shown]


def test_удаление_всех_конфигов_разом(monkeypatch):
    api, admin, shown = _api(monkeypatch, [{"ok": True, "main": False, "removed": 3}])
    calls = _ipc_calls(monkeypatch)

    api.send("del_configs", {"tunnel": "work", "drop_tunnel": True})

    assert admin == [("remove-configs", {"tunnel": "work", "drop_tunnel": True})]
    assert ("closeSheet", None) in shown
    assert ("apply", {}) in calls


def test_удаление_профиля_не_из_активного_основного_без_вопроса(monkeypatch):
    api, admin, _ = _api(monkeypatch, [{"ok": True, "id": "p2", "main": False}])
    calls = _ipc_calls(monkeypatch)

    api.send("remove_profile", {"id": "p2", "tunnel": "t1"})

    assert admin == [("remove-profile", {"id": "p2", "tunnel": "t1",
                                         "drop_tunnel": False})]
    assert ("apply", {}) in calls
