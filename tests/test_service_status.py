"""Статус службы сразу после start/stop: up уже новый, а не из снимка
двухсекундной давности — иначе трей после «выключаю» снова зеленел."""

import json
import threading
import types

import pytest

from tunnelvpn import buildconfig, killguard, paths, probe, service, tunnels


class _Tunnel:
    log_start = None
    main_id = None
    main = None
    net_mode = "tun"

    def __init__(self, net):
        self.net = net
        self.sides = []
        self.cancel = threading.Event()

    @property
    def uplink(self):
        return ("iface", "gw") if self.net.up else None

    def start(self, _profile):
        self.net.up = True
        return ""

    def stop(self):
        self.net.up = False

    def out_now(self):
        return "personal-socks" if self.net.up else ""


def _core(monkeypatch, up):
    """Core без службы: туннель и опрос сети подменены одной «сетью»."""
    net = types.SimpleNamespace(up=up)
    core = service.Core.__new__(service.Core)
    core.lock = threading.Lock()
    core.busy = ""
    core.last_error = ""
    core.log_lock = threading.Lock()
    core._paths, core._ip_names = {}, {}
    core._log_at, core._side_after, core._side_noted = {}, {}, {}
    core._side_said = set()
    core.tunnel = _Tunnel(net)
    core.prober = probe.Prober()
    monkeypatch.setattr(core, "_any_conf", lambda: True)
    monkeypatch.setattr(core.prober, "probe_fast", lambda: core.prober.set(
        tun=7 if net.up else None, r_low=net.up))
    core.prober.probe_fast()
    return core


def test_после_выключения_снимок_уже_без_туннеля(monkeypatch):
    core = _core(monkeypatch, up=True)

    assert core._do_stop() == {"ok": True}

    snap = core.prober.snapshot()
    assert snap["tun"] is None and not snap["r_low"]
    assert core.busy == ""


def test_внутренний_stop_сохраняет_блокировку_явный_снимает(monkeypatch, wfp):
    core = _core(monkeypatch, up=True)
    killguard.apply({"kill_switch": True, "tunnels": [
        {"id": "home", "mode": "all", "enabled": True, "exclude_apps": []}]}, 42)
    before = list(wfp.rules)

    assert core._stop_locked()["ok"]
    assert wfp.rules == before
    assert core._do_stop()["ok"]
    assert wfp.rules == []


def _quiet(monkeypatch, core):
    """Поля статуса, которые читают систему и conf\\, — пустые."""
    for name, value in (("autostart_enabled", False), ("_singbox_version", ""),
                        ("_last_results", {})):
        monkeypatch.setattr(core, name, lambda *_a, value=value: value)


def _with_tunnels(monkeypatch, *items):
    data = tunnels.validate({"tunnels": list(items)})
    monkeypatch.setattr(service.Core, "_tunnels", staticmethod(lambda: data))


def test_номер_статуса_растёт_и_после_перезапуска_службы(monkeypatch):
    """rev: окно не кладёт статус старше показанного (core.js:render). Два
    статуса в один тик грубых часов Windows всё равно по порядку; перезапущенная
    служба счёт с нуля не начинает — иначе окно отбросило бы все её статусы."""
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "home", "name": "Личный", "mode": "all"})
    monkeypatch.setattr(service.time, "monotonic_ns", lambda: 5_000_000_000)

    first, second = core._status()["rev"], core._status()["rev"]

    assert second > first
    restarted = _core(monkeypatch, up=True)
    _quiet(monkeypatch, restarted)
    monkeypatch.setattr(service.time, "monotonic_ns", lambda: 6_000_000_000)
    assert restarted._status()["rev"] > second


def test_повтор_подъёма_в_статусе_пока_туннель_не_поднят(monkeypatch):
    """17.10 при загрузке ПК первый подъём упал без маршрута по умолчанию, а
    14 с до повтора окно и трей кричали «Не запускается»."""
    core = _core(monkeypatch, up=False)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "home", "name": "Личный", "mode": "all"})
    core.last_error = "нет маршрута по умолчанию — сеть не поднята?"
    core._retry_left = 2

    assert core._status()["retrying"] is True

    core.tunnel.start(None)
    core.prober.probe_fast()
    assert core._status()["retrying"] is False


def test_выключение_во_время_повтора_снимает_ожидание(monkeypatch):
    core = _core(monkeypatch, up=False)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "home", "name": "Личный", "mode": "all"})
    core.last_error = "нет маршрута по умолчанию — сеть не поднята?"
    core._retry_left = 2

    assert core._do_stop() == {"ok": True}

    assert core._status()["retrying"] is False


def test_статус_отдаёт_режим_сети_и_адрес_прокси(monkeypatch):
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "home", "name": "Личный", "mode": "all"})
    core.prober.set(net_mode="proxy", proxy="127.0.0.1:1090", proxy_open=True,
                    tun=None, r_low=False)

    st = core._status()

    assert st["net_mode"] == "proxy"
    assert st["proxy"] == "127.0.0.1:1090"
    assert st["up"] is True


def test_статус_в_proxy_без_входа_не_поднят(monkeypatch):
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "home", "name": "Личный", "mode": "all"})
    core.prober.set(net_mode="proxy", proxy="127.0.0.1:1090", proxy_open=False,
                    tun=None, r_low=False)

    assert core._status()["up"] is False


def test_set_net_mode_пишет_режим(monkeypatch):
    core = _core(monkeypatch, up=False)
    saved, logged = [], []
    monkeypatch.setattr(core, "log", logged.append)
    data = tunnels.validate({"tunnels": []})
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    monkeypatch.setattr(service.tunnels, "save",
                        lambda d: saved.append(tunnels.validate(d)) or d)

    assert core._set_net_mode("proxy") == {"ok": True}

    assert saved[0]["net_mode"] == "proxy"
    assert logged == ["→ режим сети: системный прокси"]


def test_set_net_mode_мусор_отвергается(monkeypatch):
    core = _core(monkeypatch, up=False)
    monkeypatch.setattr(service.tunnels, "save",
                        lambda d: pytest.fail("режим не записан"))

    reply = core._set_net_mode("fast")

    assert reply["ok"] is False
    assert "tun или proxy" in reply["error"]


def test_kill_switch_в_proxy_только_запоминается(monkeypatch):
    core = _core(monkeypatch, up=True)
    data = tunnels.validate({"net_mode": "proxy", "tunnels": []})
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    monkeypatch.setattr(service.tunnels, "save", lambda d: tunnels.validate(d))
    monkeypatch.setattr(service.killguard, "apply",
                        lambda *args, **kwargs: pytest.fail("kill-switch в proxy"))
    core.tunnel.proc = types.SimpleNamespace(poll=lambda: None)

    assert core._set_kill_switch(True) == {"ok": True}


def test_команда_set_net_mode_доходит_до_обработчика(monkeypatch):
    core = _core(monkeypatch, up=False)
    seen = []
    monkeypatch.setattr(core, "_set_net_mode",
                        lambda mode: seen.append(mode) or {"ok": True})

    assert core.handle("set-net-mode", {"mode": "proxy"}, True) == {"ok": True}

    assert seen == ["proxy"]


def test_запуск_снимает_прокси_прошлого_запуска(monkeypatch):
    class _NoThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

    monkeypatch.setattr(service.threading, "Thread", _NoThread)
    monkeypatch.setattr(service.Core, "_autostart_guarded", staticmethod(lambda: False))
    monkeypatch.setattr(service.Core, "_release_guard", lambda *args, **kwargs: "")
    monkeypatch.setattr(service.Core, "_migrate", lambda self: None)
    restored = []
    monkeypatch.setattr(service.sysproxy, "restore",
                        lambda: restored.append(1) or True)
    core = service.Core()
    monkeypatch.setattr(core, "log", lambda line: None)

    core.start()

    assert restored == [1]


def test_запуск_переживает_ошибку_снятия_прокси(monkeypatch):
    class _NoThread:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

    monkeypatch.setattr(service.threading, "Thread", _NoThread)
    monkeypatch.setattr(service.Core, "_autostart_guarded", staticmethod(lambda: False))
    monkeypatch.setattr(service.Core, "_release_guard", lambda *args, **kwargs: "")
    monkeypatch.setattr(service.Core, "_migrate", lambda self: None)
    def fail():
        raise RuntimeError("нет входа")

    monkeypatch.setattr(service.sysproxy, "restore", fail)
    core = service.Core()
    said = []
    monkeypatch.setattr(core, "log", said.append)

    core.start()

    assert any("системный прокси не снять" in line for line in said)


def test_проверка_в_proxy_режиме_перемеряет_выход(monkeypatch):
    asked = []
    core = service.Core.__new__(service.Core)
    core.busy = ""
    core.prober = types.SimpleNamespace(
        snapshot=lambda: {"net_mode": "proxy", "proxy_open": True},
        check_now=lambda: asked.append(1))
    monkeypatch.setattr(core, "_status", lambda: {"up": True})
    monkeypatch.setattr(core, "_remember_check", lambda _st: None)

    assert core._check()["ok"] is True

    assert asked == [1]


def test_ipv6_через_туннель_по_конфигу_работающего_основного(monkeypatch):
    """main_v6 — v6-адрес в активном конфиге включённого основного, а не
    правило брандмауэра: оно на физическом адаптере стоит всегда."""
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    asked = []

    def facts(tid, name, proto="wg"):
        asked.append((tid, name))
        return {"full": True, "awg": False, "v6": name == "v6"}
    monkeypatch.setattr(service, "_conf_facts", facts)
    home = {"id": "home", "name": "Личный", "mode": "all", "active": "v6"}

    _with_tunnels(monkeypatch, home)
    assert core._status()["main_v6"] is True
    assert ("home", "v6") in asked

    _with_tunnels(monkeypatch, {**home, "active": "plain"})
    assert core._status()["main_v6"] is False

    # Выключенный основной и его отсутствие — IPv6 через туннель не идёт.
    _with_tunnels(monkeypatch, {**home, "enabled": False})
    assert core._status()["main_v6"] is False
    _with_tunnels(monkeypatch, {"id": "work", "name": "Работа", "mode": "list"})
    assert core._status()["main_v6"] is False


def test_статус_говорит_что_туннель_ничего_не_несёт(monkeypatch):
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": ["corp"] if tid == "t" else [])
    monkeypatch.setattr(service, "_read_conf", lambda tid, name: buildconfig.parse_text(
        "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n"))
    base = {"id": "t", "name": "Т", "active": "corp"}

    _with_tunnels(monkeypatch, {**base, "mode": "list"})
    assert core._status()["tunnels"][0]["carries"] is False

    _with_tunnels(monkeypatch, {**base, "mode": "list", "include": ["corp.example"]})
    assert core._status()["tunnels"][0]["carries"] is True

    monkeypatch.setattr(service, "_read_conf", lambda tid, name: buildconfig.parse_text(
        "[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\nAllowedIPs = 10.0.0.0/8\n"))
    _with_tunnels(monkeypatch, {**base, "mode": "list"})
    assert core._status()["tunnels"][0]["carries"] is True

    _with_tunnels(monkeypatch, {**base, "mode": "list", "proto": "vless",
                                "active": "p_0123456789abcdef"})
    assert core._status()["tunnels"][0]["carries"] is False

    _with_tunnels(monkeypatch, {**base, "mode": "all"})
    assert core._status()["tunnels"][0]["carries"] is True


def test_статус_отдаёт_туннели_без_их_правил(monkeypatch):
    core = _core(monkeypatch, up=False)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "work", "name": "Работа", "mode": "list",
                                "active": "corp", "include": ["corp.example"],
                                "enabled": False})
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": ["corp", "old"] if tid == "work" else [])

    assert core._status()["tunnels"] == [
        {"id": "work", "name": "Работа", "mode": "list", "proto": "wg",
         "active": "corp",
         "enabled": False, "confs": ["corp", "old"], "rules": 1, "records": 1, "apps": 0,
         "carries": True, "full": False,
         "awg": {"corp": False, "old": False},
         "check": "", "answer": "", "seq": 0, "last": "", "checking": False,
         "tests": {}}]


def test_статус_считает_записи_и_программы_активного_режима(monkeypatch):
    core = _core(monkeypatch, up=False)
    _quiet(monkeypatch, core)
    monkeypatch.setattr(service.tunnels, "list_confs", lambda *_a, **_k: ["corp"])
    base = {"id": "work", "name": "Работа", "active": "corp", "enabled": True,
            "include": ["a.ru", "b.ru"], "exclude": ["c.ru"],
            "include_apps": ["C:\\a.exe"], "exclude_apps": ["D:\\b.exe"]}

    _with_tunnels(monkeypatch, {**base, "mode": "list"})
    t = core._status()["tunnels"][0]
    assert (t["records"], t["apps"], t["rules"]) == (2, 1, 5)

    _with_tunnels(monkeypatch, {**base, "mode": "all"})
    t = core._status()["tunnels"][0]
    assert (t["records"], t["apps"], t["rules"]) == (1, 1, 5)


def test_статус_vless_отдаёт_имена_профилей(monkeypatch):
    core = _core(monkeypatch, up=False)
    _quiet(monkeypatch, core)
    monkeypatch.setattr(service, "_conf_facts",
                        lambda *_a: {"full": False, "awg": False, "v6": False})
    _with_tunnels(monkeypatch, {"id": "v", "name": "VLESS", "mode": "all",
                                "proto": "vless", "active": "p_0123456789abcdef"})
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": ["p_0123456789abcdef"] if tid == "v" else [])
    monkeypatch.setattr(service.subscriptions, "list_profiles",
                        lambda: [{"id": "p_0123456789abcdef", "name": "Токио",
                                  "fingerprint": "current"}])
    reads = []
    monkeypatch.setattr(service.subscriptions, "load",
                        lambda: reads.append(True) or {"profiles": []})
    core._conf_checks = {("v", "p_0123456789abcdef"): {"stamp": "current", "checking": True}}

    t = core._status()["tunnels"][0]

    assert t["active"] == "p_0123456789abcdef"
    assert t["names"] == {"p_0123456789abcdef": "Токио"}
    assert t["tests"]["p_0123456789abcdef"]["checking"] is True
    assert reads == []


def test_отпечаток_vless_профиля_читает_подписки_один_раз(monkeypatch):
    calls = []
    monkeypatch.setattr(service.subscriptions, "load",
                        lambda: calls.append(1) or {"profiles": []})

    assert service.Core._conf_stamp("v", "p_1", "vless") is None
    assert len(calls) == 1

    monkeypatch.setattr(service.subscriptions, "load",
                        lambda: {"profiles": [{"id": "p_2", "fingerprint": "f"}]})
    assert service.Core._conf_stamp("v", "p_1", "vless") is None


def test_основной_поднимается_на_лету_не_запасной_выход(monkeypatch):
    """20.10: personal включили при работающем «по списку» — до «основной
    туннель: personal» 3 с выход ещё direct, и окно писало «Запасной выход ·
    не работает · интернет идёт напрямую»."""
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    monkeypatch.setattr(service, "_conf_facts", lambda *_a: {"full": True, "awg": False, "v6": False})
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": [f"{tid}.conf"])
    _with_tunnels(monkeypatch, {"id": "work", "name": "Работа", "mode": "list"},
                  {"id": "home", "name": "Личный", "mode": "all"})
    core.prober.set(out="direct", exit_state="direct")

    st = core._status()

    assert (st["out"], st["exit_state"]) == ("", "unknown")
    assert [t["checking"] for t in st["tunnels"]] == [False, True]

    # Поднялся — выход снова как есть: настоящий запасной выход виден.
    core.tunnel.main_id = "home"
    st = core._status()
    assert (st["out"], st["exit_state"]) == ("direct", "direct")
    assert [t["checking"] for t in st["tunnels"]] == [False, False]


def test_статус_отдаёт_уровень_журнала_для_галочки_окна(monkeypatch):
    core = _core(monkeypatch, up=False)
    _quiet(monkeypatch, core)
    data = tunnels.validate({"log_level": "debug", "tunnels": []})
    monkeypatch.setattr(service.Core, "_tunnels", staticmethod(lambda: data))

    assert core._status()["log_level"] == "debug"


def test_итог_проверки_по_туннелям_проверенный_уже_не_ждёт(monkeypatch):
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "work", "name": "Работа", "mode": "list"},
                  {"id": "home", "name": "Личный", "mode": "all"})
    core.prober._take_slow()
    seq = core.prober.snapshot()["check_seq"]
    gen = core.prober.route_gen()
    core.prober.set(checks={"home": {"result": "up", "answer": "185.1.2.3", "seq": seq,
                                     "gen": gen, "conf": ""},
                            "work": {"result": "error", "answer": "", "seq": seq - 1,
                                     "gen": gen, "conf": ""}})

    st = core._status()

    work, home = st["tunnels"]
    assert (home["check"], home["answer"], home["checking"]) == ("up", "185.1.2.3", False)
    assert (work["check"], work["checking"]) == ("error", True)
    assert "checks" not in st


def test_итог_прошлого_поколения_не_публикуется(monkeypatch):
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "work", "name": "Работа", "mode": "list"},
                  {"id": "home", "name": "Личный", "mode": "all"})
    gen = core.prober.route_gen()
    core.prober.set(check_seq=1, checking=False, checks={
        "work": {"result": "up", "answer": "10.1.1.5", "seq": 1,
                 "gen": gen, "conf": ""},
        "home": {"result": "up", "answer": "185.1.2.3", "seq": 1,
                 "gen": gen, "conf": ""}})
    core.prober.new_route()

    st = core._status()

    assert [(t["check"], t["answer"], t["seq"]) for t in st["tunnels"]] == [
        ("", "", 0), ("", "", 0)]


def test_итог_другого_конфига_не_публикуется(monkeypatch):
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "work", "name": "Работа", "mode": "list",
                                "active": "w2"})
    core.prober.set(checks={"work": {"result": "up", "answer": "10.1.1.5",
                                     "seq": 1, "gen": core.prober.route_gen(),
                                     "conf": "w1"}})

    [work] = core._status()["tunnels"]

    assert (work["check"], work["answer"], work["seq"]) == ("", "", 0)


def test_прошлый_итог_по_id_туннеля_до_замены_файла(monkeypatch, tmp_path):
    core = _core(monkeypatch, up=True)
    monkeypatch.setattr(service, "LAST_CHECK_FILE", str(tmp_path / "last-check.json"))
    _with_tunnels(monkeypatch, {"id": "work", "name": "Работа", "mode": "list"},
                  {"id": "home", "name": "Личный", "mode": "all"},
                  {"id": "lab", "name": "Лаб", "mode": "list"})
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": [f"{tid}-1"])
    stamp = {"work-1": 1, "home-1": 1, "lab-1": 1}
    monkeypatch.setattr(service.Core, "_conf_stamp",
                        staticmethod(lambda tid, name, proto="wg": stamp[name]))

    core._remember_check({"tunnels": [{"id": "work", "check": "up"},
                                      {"id": "home", "check": "error"},
                                      {"id": "lab", "check": "none"}]})

    assert core._last_results() == {"work": "up", "home": "error", "lab": ""}
    stamp["work-1"] = 2
    assert core._last_results() == {"work": "", "home": "error", "lab": ""}


@pytest.fixture
def run_dir(tmp_path, monkeypatch):
    """Собранные конфиги в state\\run\\: рабочий «по списку» и личный основной."""
    monkeypatch.setattr(paths, "RUN", str(tmp_path))
    monkeypatch.setattr(paths, "CONFIG_JSON", str(tmp_path / "config.json"))
    sets = {"rules-work": {"ip_cidr": ["10.10.0.0/16"]},
            "names-work": {"domain_suffix": ["corp.example"]}}
    for tag, rule in sets.items():
        buildconfig.write_json(buildconfig.rule_set_json(tag), buildconfig.rule_set(rule))
    (tmp_path / "config.json").write_text(json.dumps({
        "outbounds": [
            {"type": "socks", "tag": "socks-work", "password": "секрет"},
            {"type": "socks", "tag": "socks-home", "password": "секрет"},
            {"type": "selector", "tag": "out", "default": "socks-home",
             "outbounds": ["socks-home", "direct"]}],
        "route": {"rules": [{"rule_set": ["rules-work"], "outbound": "socks-work"}],
                  "rule_set": [{"type": "local", "tag": tag, "format": "source",
                                 "path": buildconfig.rule_set_json(tag)} for tag in sets]},
        "dns": {"servers": [{"tag": "dns-work", "server": "10.1.1.5"}],
                "rules": [{"rule_set": ["names-work"], "server": "dns-work"}]},
    }), encoding="utf-8")
    for tid, extra in (("work", {}), ("home", {"jc": 4})):
        buildconfig.write_json(buildconfig.side_json(tid), {"endpoints": [{
            "tag": f"wg-{tid}", "address": ["10.8.0.2/32"], "mtu": 1280,
            "private_key": "ключ", **extra,
            "peers": [{"address": "203.0.113.9", "public_key": "ключ"}]}]})
    return tmp_path


def test_howto_отдаёт_собранное_без_ключей(run_dir, monkeypatch):
    """Окно больше не читает state\\run\\ само — служба отдаёт только показ."""
    reply = _core(monkeypatch, up=False).handle("howto", {}, True)

    assert reply == {"ok": True, "howto": {"endpoints": [
        {"tag": "wg-work", "tid": "work", "address": "10.8.0.2/32", "mtu": 1280, "awg": False,
         "peer": "203.0.113.9", "dns": "10.1.1.5",
         "nets": ["10.10.0.0/16"], "domains": ["corp.example"]},
        {"tag": "wg-home", "tid": "home", "address": "10.8.0.2/32", "mtu": 1280, "awg": True,
         "peer": "203.0.113.9", "dns": "", "nets": [], "domains": []}]}}
    assert "секрет" not in json.dumps(reply) and "ключ" not in json.dumps(reply)


def test_howto_без_прав_без_списков_рабочей_сети(run_dir, monkeypatch):
    """Подсети и домены туннеля — как get-tunnels, только администратору."""
    howto = _core(monkeypatch, up=False).handle("howto", {}, False)["howto"]

    assert all(e["nets"] == [] and e["domains"] == [] for e in howto["endpoints"])
    assert [e["tag"] for e in howto["endpoints"]] == ["wg-work", "wg-home"]


def test_howto_без_выключенного_туннеля(run_dir, monkeypatch):
    """Выключенный собран без процесса — в «Как подключиться» его нет."""
    monkeypatch.setattr(paths, "TUNNELS_JSON", str(run_dir / "tunnels.json"))
    (run_dir / "tunnels.json").write_text(json.dumps({"tunnels": [
        {"id": "work", "name": "Работа", "mode": "list", "enabled": False},
        {"id": "home", "name": "Дом", "mode": "all"}]}), encoding="utf-8")

    howto = service.Core._howto(True)

    assert [e["tag"] for e in howto["endpoints"]] == ["wg-home"]


def test_howto_до_первой_сборки_пуст(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "CONFIG_JSON", str(tmp_path / "нет.json"))

    assert service.Core._howto(True) == {"endpoints": []}


def test_после_включения_снимок_уже_с_туннелем(monkeypatch):
    core = _core(monkeypatch, up=False)

    assert core._do_start("personal") == {"ok": True}

    snap = core.prober.snapshot()
    assert snap["tun"] == 7 and snap["r_low"]


@pytest.mark.parametrize("st, main, kind", [
    ({"up": False}, {"id": "home"}, "off"),
    ({"up": False, "last_error": "нет конфига"}, {"id": "home"}, "error"),
    ({"up": False, "retrying": True}, {"id": "home"}, "waiting"),
    ({"up": True, "v6_leak": "2a00::1"}, {"id": "home"}, "leak"),
    ({"up": True, "out": buildconfig.BLOCK_TAG}, {"id": "home"}, "blocked"),
    ({"up": True, "out": buildconfig.DIRECT_TAG}, {"id": "home"}, "fallback"),
    ({"up": True, "tunnels": [{"enabled": True, "carries": True}]}, None, "list"),
    ({"up": True, "out": buildconfig.DIRECT_TAG,
      "tunnels": [{"enabled": True, "carries": True}]}, None, "list"),
    ({"up": True, "tunnels": [{"enabled": False, "carries": True}]}, None, "idle"),
    ({"up": True, "checking": True, "exit_state": "unknown"},
     {"id": "home"}, "checking"),
    ({"up": True, "exit_state": "tunnel", "exit_is_peer": True},
     {"id": "home"}, "tunnel"),
    ({"up": True, "exit_state": "unknown"}, {"id": "home"}, "checking"),
    ({"up": True, "exit_state": "tunnel", "exit_is_peer": False},
     {"id": "home"}, "main_down"),
])
def test_оценка_связи_по_статусу(monkeypatch, st, main, kind):
    core = _core(monkeypatch, up=True)
    core.prober.set(check_gen=core.prober.route_gen(),
                    check_at=service.time.monotonic())

    assert core._link(st, main) == kind


def test_протухший_успех_не_остаётся_зелёным(monkeypatch):
    core = _core(monkeypatch, up=True)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    core.prober.set(check_gen=core.prober.route_gen(), check_at=clock[0])
    st = {"up": True, "exit_state": "tunnel", "exit_is_peer": True}

    clock[0] += probe.NET_TTL
    assert core._link(st, {"id": "home"}) == "tunnel"

    clock[0] += 0.001
    assert core._link(st, {"id": "home"}) == "checking"


def test_плановая_проверка_не_красит_свежий_ответ_жёлтым(monkeypatch):
    core = _core(monkeypatch, up=True)
    core.prober.set(check_gen=core.prober.route_gen(),
                    check_at=service.time.monotonic())
    st = {"up": True, "checking": True,
          "exit_state": "tunnel", "exit_is_peer": True}

    assert core._link(st, {"id": "home"}) == "tunnel"


def test_первая_проверка_без_прошлого_ответа_жёлтая(monkeypatch):
    core = _core(monkeypatch, up=True)
    core.prober.set(check_gen=core.prober.route_gen(), check_at=0.0)
    st = {"up": True, "checking": True,
          "exit_state": "tunnel", "exit_is_peer": True}

    assert core._link(st, {"id": "home"}) == "checking"


def test_статус_отдаёт_оценку_связи_с_поколением_маршрута(monkeypatch):
    core = _core(monkeypatch, up=True)
    _quiet(monkeypatch, core)
    _with_tunnels(monkeypatch, {"id": "home", "name": "Личный", "mode": "all"})
    core.prober.set(out=buildconfig.DIRECT_TAG, exit_state="direct")

    st = core._status()

    assert st["link"] == {"kind": "fallback", "gen": st["route_gen"]}
