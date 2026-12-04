"""Включение: реальный адрес, два процесса sing-box и их раздельная судьба.

Реальный адрес спрашиваем в фоне, но до старта sing-box. На плохой сети
запрос к ifconfig.me висел до 15 с и держал всё включение. Ждать его после
старта sing-box нельзя: запрос ушёл бы в туннель, адрес выхода записался бы
как «реальный», и пробер показывал бы утечку в рабочем туннеле.

Корп и основной — разные процессы: корп перезапускается один, его
падение не срывает включение, а выход наружу переключается через clash_api.

Систему подменяем целиком: winnet, sing-box и сеть — границы. clash_api
изображает настоящий HTTP-сервер на loopback.
"""

import http.server
import json
import os
import threading
import time
import urllib.request

import pytest

from tunnelvpn import buildconfig, paths, tunnel, tunnels, winnet


class FakeNet:
    last_error = ""

    def __init__(self):
        self.singbox_running = False
        self.tun_mode = True
        self.added = []
        self.gone = set()       # маршруты, которые система потеряла
        self.pids = []          # sing-box из нашей папки в списке процессов
        self.flushed = 0        # сбросов кеша DNS Windows
        # Что ставит на tun sing-box через auto_route: без исключения — половинки.
        self.cover = list(tunnel.HALVES)

    def tun_index(self, _ip):
        return 45 if self.singbox_running and self.tun_mode else None

    def pids_of(self, _exe):
        return list(self.pids)

    def v6_blocked(self):
        return False

    route_error = ""
    ROUTE_OK = getattr(winnet, "ROUTE_OK", "ok")
    ROUTE_NONE = getattr(winnet, "ROUTE_NONE", "none")
    ROUTE_FAILED = getattr(winnet, "ROUTE_FAILED", "failed")

    def default_route(self):
        return 18, "192.168.0.1"

    def route_status(self):
        if self.route_error:
            return self.ROUTE_FAILED, None, ""
        idx, gw = self.default_route()
        state = self.ROUTE_OK if gw else self.ROUTE_NONE
        return state, idx, gw

    def v6_block(self, _idx):
        return True

    def v6_unblock(self):
        return True

    def nrpt_clear(self):
        return True

    def routes_on_interface(self, _idx):
        return []

    def del_route(self, _prefix, _idx=None):
        return None

    def interface_exists(self, _idx):
        return False

    def add_routes(self, routes):
        self.added += routes

    def flush_dns(self):
        self.flushed += 1

    def routes_for(self, prefix):
        if prefix in self.gone:
            return []
        return [{"InterfaceIndex": idx, "NextHop": hop}
                for p, idx, hop, _m in self.added if p == prefix]

    def tun_cover(self, if_index):
        mine = [p for p, idx, _h, _m in self.added if idx == if_index]
        return (list(self.cover) if self.singbox_running else []) + mine


class FakeProc:
    pids = iter(range(5000, 6000))

    def __init__(self, cfg):
        self.cfg = cfg
        self.pid = next(FakeProc.pids)
        self.returncode = None
        self.terminated = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 1

    def kill(self):
        self.returncode = 1

    def wait(self, timeout=None):
        return self.returncode


class FakeBuild:
    """Сборка без conf\\: остальное — настоящий buildconfig."""

    def __init__(self):
        self.on_main = lambda: None

    def main(self, log=print, check_running=True):
        self.on_main()
        self.check_running = check_running
        return BUILT

    def __getattr__(self, name):
        return getattr(buildconfig, name)


class FakeIfconfig:
    """ifconfig.me: отвечает, когда отпустят, или по таймауту падает."""

    def __init__(self, ip):
        self.ip = ip
        self.called = threading.Event()
        self.release = threading.Event()

    def __call__(self, _url, timeout=None):
        self.called.set()
        if not self.release.wait(2):
            raise OSError("timed out")
        return self

    def read(self):
        return self.ip.encode()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


HOME_SOCKS = buildconfig.socks_tag("home")
HOME_VIA = buildconfig.via_tag("home")
BUILT = [("work", "Работа"), ("home", "Личный")]


def _side(tun, tid):
    return next(s for s in tun.sides if s.tid == tid)


def _side_cfg(ip, port=1080):
    return {"inbounds": [{"type": "socks", "tag": "socks-in", "listen_port": port,
                         "users": [{"username": "u", "password": "p"}]}],
            "endpoints": [{"peers": [{"address": ip}]}]}


@pytest.fixture
def env(monkeypatch, tmp_path):
    for name in ("SINGBOX", "WINTUN"):
        f = tmp_path / name
        f.write_text("")
        monkeypatch.setattr(paths, name, str(f))
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({
        "inbounds": [{"type": "mixed", "tag": buildconfig.PROXY_IN,
                      "listen": "127.0.0.1", "listen_port": 1090}],
        "outbounds": [{"type": "selector", "tag": buildconfig.OUT_TAG,
                       "outbounds": [HOME_VIA, buildconfig.DIRECT_TAG],
                       "default": HOME_VIA},
                      {"type": "socks", "tag": "socks-work", "server_port": 1080},
                      {"type": "socks", "tag": HOME_SOCKS, "server_port": 1081},
                      {"type": "socks", "tag": "socks2-work", "server_port": 1082},
                      {"type": "socks", "tag": "socks2-home", "server_port": 1083}],
    }))
    monkeypatch.setattr(paths, "CONFIG_JSON", str(cfg))
    monkeypatch.setattr(paths, "STATE", str(tmp_path))
    monkeypatch.setattr(paths, "RUN", str(tmp_path))
    for tid, ip, port in (("work", "203.0.113.20", 1080), ("home", "203.0.113.10", 1081)):
        with open(buildconfig.side_json(tid), "w", encoding="utf-8") as fh:
            json.dump(_side_cfg(ip, port), fh)
    monkeypatch.setattr(paths, "OWNED_FILE", str(tmp_path / "owned"))
    monkeypatch.setattr(paths, "PROXY_JSON", str(tmp_path / "proxy.json"))
    monkeypatch.setattr(paths, "REAL_IP_FILE", str(tmp_path / "real-ip"))
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(paths, "LOGS", str(logs))
    # Туннели: рабочий «по списку» и личный основной с двумя конфигами.
    monkeypatch.setattr(paths, "CONF", str(tmp_path / "conf"))
    monkeypatch.setattr(paths, "TUNNELS_JSON", str(tmp_path / "conf" / "tunnels.json"))
    monkeypatch.setattr(paths, "CONF_TUNNELS", str(tmp_path / "conf" / "tunnels"))
    for tid, names in (("work", ["corp"]), ("home", ["nl-1", "nl-2"])):
        d = tmp_path / "conf" / "tunnels" / tid
        d.mkdir(parents=True)
        for name in names:
            (d / f"{name}.conf").write_text("[Interface]\n", encoding="utf-8")
    tunnels.save({"tunnels": [
        {"id": "work", "name": "Работа", "mode": "list", "active": "corp"},
        {"id": "home", "name": "Личный", "mode": "all", "active": "nl-1"}]})

    net = FakeNet()
    monkeypatch.setattr(tunnel, "winnet", net)
    build = FakeBuild()
    monkeypatch.setattr(tunnel, "buildconfig", build)
    seen = {"checked": [], "started": [], "dies": set(), "socks": [],
            "socks_open": True}

    def run(cmd, **_k):
        if "check" in cmd:
            seen["checked"].append(cmd[-1])
        return type("R", (), {"returncode": 0})()

    monkeypatch.setattr(tunnel.subprocess, "run", run)
    monkeypatch.setattr(tunnel, "REAL_IP_WAIT", 0.3)
    monkeypatch.setattr(tunnel, "SIDE_WAIT", 0.5)

    # Что лежит в real-ip в момент старта sing-box — это и увидит пробер.
    def popen(cmd, **_k):
        cfg_path = cmd[cmd.index("-c") + 1]
        seen["started"].append(cfg_path)
        proc = seen["proc"] = FakeProc(cfg_path)
        if cfg_path == paths.CONFIG_JSON:
            with open(paths.REAL_IP_FILE, encoding="utf-8") as fh:
                seen["real_ip"] = fh.read()
            net.singbox_running = True
            if seen.get("main_dies"):
                proc.returncode = 1
        elif any(buildconfig.side_json(tid, slot) == cfg_path for tid in seen["dies"]
                 for slot in range(buildconfig.SLOTS)):
            proc.returncode = 1
        return proc

    def port_open(port):
        seen["socks"].append(port)
        return seen["socks_open"]

    monkeypatch.setattr(tunnel.subprocess, "Popen", popen)
    monkeypatch.setattr(tunnel, "_port_open", port_open)

    lines = []
    tun = tunnel.Tunnel(log=lines.append)
    seen["log"] = lines
    seen["net"] = net
    monkeypatch.setattr(tun, "_keep_awake", lambda _on: None)
    # Выбор via-<id> — clash_api основного, здесь его нет.
    seen["picks"] = []
    monkeypatch.setattr(tun, "_select", lambda group, tag: (
        seen["picks"].append((group, tag)), True)[1])
    yield tun, build, seen
    for fh in (tun.logfile, *(side.logfile for side in tun.sides)):
        if fh is not None:
            fh.close()


def test_нет_шлюза_не_ставит_системную_блокировку(env, monkeypatch, wfp):
    tun, _build, seen = env
    data = tunnels.load()
    data["kill_switch"] = True
    tunnels.save(data)
    monkeypatch.setattr(seen["net"], "default_route", lambda: (None, ""))

    assert tun.start() == "нет маршрута по умолчанию — сеть не поднята?"
    assert wfp.rules == []
    assert seen["started"] == []


def test_start_distinguishes_wmi_failure_from_no_route(env, monkeypatch, wfp):
    tun, _build, seen = env
    net = seen["net"]
    net.default_route = lambda: (None, "")

    no_route = tun.start()
    assert no_route
    assert seen["started"] == []
    assert wfp.rules == []

    net.route_error = "WMI: отказ"
    assert net.default_route() == (None, "")
    wmi_failed = tun.start()
    assert wmi_failed and wmi_failed != no_route
    assert seen["started"] == []
    assert wfp.rules == []


def test_адрес_спрашивается_пока_собирается_конфиг(env, monkeypatch):
    tun, build, seen = env
    ifconfig = FakeIfconfig("198.51.100.7")
    monkeypatch.setattr(urllib.request, "urlopen", ifconfig)
    asked = []

    def build_main():
        asked.append(ifconfig.called.wait(1))
        ifconfig.release.set()

    build.on_main = build_main

    assert tun.start() == ""

    assert asked == [True]
    assert seen["real_ip"] == "198.51.100.7"


def test_отмена_посреди_включения_не_запускает_sing_box(env):
    """«Выключить» во время сборки: проверка и запуск уже не нужны."""
    tun, build, seen = env
    build.on_main = tun.cancel.set

    assert tun.start() == tunnel.CANCELLED

    assert seen["checked"] == [] and seen["started"] == []


def test_медленная_сеть_не_держит_включение(env, monkeypatch):
    tun, _build, seen = env
    ifconfig = FakeIfconfig("198.51.100.7")
    monkeypatch.setattr(urllib.request, "urlopen", ifconfig)

    began = time.time()
    assert tun.start() == ""

    assert time.time() - began < 1.5
    assert seen["real_ip"] == ""


def test_опоздавший_ответ_не_записывается(env, monkeypatch):
    """Ответ после старта sing-box мог прийти через туннель — это не реальный адрес."""
    tun, _build, _seen = env
    ifconfig = FakeIfconfig("198.51.100.7")
    monkeypatch.setattr(urllib.request, "urlopen", ifconfig)
    assert tun.start() == ""

    ifconfig.release.set()
    time.sleep(0.2)

    with open(paths.REAL_IP_FILE, encoding="utf-8") as fh:
        assert fh.read() == ""


def test_неудачный_замер_не_стирает_прошлый_реальный_адрес(env, monkeypatch):
    tun, _build, _seen = env
    with open(paths.REAL_IP_FILE, "w", encoding="utf-8") as fh:
        fh.write("198.51.100.7")
    monkeypatch.setattr(urllib.request, "urlopen", FakeIfconfig("198.51.100.7"))

    assert tun.start() == ""

    with open(paths.REAL_IP_FILE, encoding="utf-8") as fh:
        assert fh.read() == "198.51.100.7"


def test_kill_switch_ставится_после_замера_реального_адреса(env, monkeypatch):
    tun, _build, _seen = env
    ifconfig = FakeIfconfig("198.51.100.7")
    ifconfig.release.set()
    monkeypatch.setattr(urllib.request, "urlopen", ifconfig)
    order = []

    def apply(data, tun_index=None):
        order.append("guard")

    monkeypatch.setattr(tunnel.killguard, "apply", apply)
    urlopen = urllib.request.urlopen
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda url, timeout=None: (
                            order.append("fetch"), urlopen(url, timeout))[1])

    assert tun.start() == ""

    assert order.index("fetch") < order.index("guard")


def test_при_чужом_vpn_реальный_адрес_не_записывается(env, monkeypatch):
    """Половинки Amnezia стоят до наших: ifconfig.me ответил её выходом."""
    tun, _build, seen = env
    ifconfig = FakeIfconfig("198.51.100.99")
    ifconfig.release.set()
    monkeypatch.setattr(urllib.request, "urlopen", ifconfig)
    seen["net"].added.append(("0.0.0.0/1", 31, "0.0.0.0", 0))

    assert tun.start() == ""

    assert seen["real_ip"] == ""
    assert any("поднят другой VPN (интерфейс 31)" in line for line in seen["log"])


def test_адрес_даёт_первый_годный_сервис(env, monkeypatch):
    """ifconfig.me молчит, ещё один отвечает v6 — адрес берётся у остальных."""
    tun, _build, seen = env
    answer = FakeIfconfig("198.51.100.8")
    answer.release.set()
    v6 = FakeIfconfig("2001:db8::1")
    v6.release.set()
    asked = []

    def urlopen(url, timeout=None):
        asked.append(url)
        if "ifconfig.me" in url:
            time.sleep(1)
            raise OSError("timed out")
        return v6(url) if "ipify" in url else answer(url)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    began = time.time()
    assert tun.start() == ""

    assert time.time() - began < 0.9
    assert seen["real_ip"] == "198.51.100.8"
    assert sorted(asked) == sorted(tunnel.REAL_IP_URLS)


def test_конфиги_проверяются_разом(env, monkeypatch):
    """По очереди каждый sing-box check прибавлялся ко включению."""
    tun, _build, _seen = env
    monkeypatch.setattr(urllib.request, "urlopen", _no_net)
    together = threading.Barrier(3, timeout=1)

    def run(_cmd, **_k):
        together.wait()     # по очереди — BrokenBarrierError через секунду
        return type("R", (), {"returncode": 0})()

    monkeypatch.setattr(tunnel.subprocess, "run", run)

    assert tun.start() == ""


def test_ошибка_проверки_первая_по_порядку(env, monkeypatch):
    """Не прошли основной и туннель — в ответе основной, как при проверке по очереди."""
    tun, _build, seen = env
    monkeypatch.setattr(urllib.request, "urlopen", _no_net)

    def run(cmd, **_k):
        bad = cmd[-1] in (paths.CONFIG_JSON, buildconfig.side_json("home"))
        return type("R", (), {"returncode": int(bad), "stderr": f"плохо {cmd[-1]}"})()

    monkeypatch.setattr(tunnel.subprocess, "run", run)

    err = tun.start()

    assert err.startswith("конфиг config.json не прошёл проверку")
    assert seen["started"] == []


# ---------------------------------------------------------- три процесса


def test_проверяются_все_конфиги_и_туннели_стартуют_первыми(env):
    """Основной сразу отдаёт трафик в socks — туннели должны уже слушать."""
    tun, _build, seen = env

    assert tun.start() == ""

    sides = [buildconfig.side_json("work"), buildconfig.side_json("home")]
    assert sorted(seen["checked"]) == sorted([paths.CONFIG_JSON, *sides])
    # Туннели стартуют вместе, порядок между ними не задан; основной — после.
    assert sorted(seen["started"][:2]) == sorted(sides)
    assert seen["started"][2:] == [paths.CONFIG_JSON]
    assert sorted(seen["socks"]) == [1080, 1081]
    for side in tun.sides:
        assert side.log_start[0].startswith(paths.LOGS)
        assert f"tunnel-{side.tid}-" in side.log_start[0]
    assert "vpn-" in tun.log_start[0]


def _no_net(_url, timeout=None):
    raise OSError("нет сети")


def test_туннели_ждут_свой_socks_одновременно(env, monkeypatch):
    """По очереди ожидания складывались: ~0.8 с включения на каждый процесс."""
    tun, _build, seen = env
    seen["socks_open"] = False
    monkeypatch.setattr(tunnel, "SIDE_WAIT", 1.0)
    monkeypatch.setattr(tun, "set_out", lambda _tag: True)
    monkeypatch.setattr(urllib.request, "urlopen", _no_net)

    began = time.time()
    assert tun.start() == ""

    # Порознь — два SIDE_WAIT (2 с), вместе — один.
    assert time.time() - began < 1.7


def test_порт_открыт_только_когда_его_слушают():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert tunnel._port_open(port)
    assert not tunnel._port_open(port)


def test_пиры_берутся_из_конфигов_туннелей(env):
    tun, _build, seen = env

    assert tun.start() == ""

    hosts = {r[0] for r in seen["net"].added}
    assert {"203.0.113.10/32", "203.0.113.20/32"} <= hosts


def test_маршруты_к_пирам_на_месте_журнал_молчит(env):
    tun, _build, seen = env

    assert tun.start() == ""

    assert not any("пропал" in l for l in seen["log"])
    assert tun.mend_peer_routes() == []


def test_пропавший_на_старте_маршрут_к_пиру_ставится_заново(env):
    """Без host-маршрута WireGuard уходит в tun петлёй — ни одного рукопожатия."""
    tun, _build, seen = env
    seen["net"].gone = {"203.0.113.10/32"}

    assert tun.start() == ""

    route = ("203.0.113.10/32", 18, "192.168.0.1", 1)
    assert seen["net"].added.count(route) == 2
    assert "!! маршрут к пиру 203.0.113.10 пропал — ставлю заново" in seen["log"]
    assert not any("203.0.113.20 пропал" in l for l in seen["log"])


def test_маршрут_к_пиру_пропал_в_работе_ставится_заново(env):
    tun, _build, seen = env
    assert tun.start() == ""
    assert tun.restart_side(_side(tun, "work")) == ""
    net = seen["net"]
    net.gone = {"203.0.113.10/32", "203.0.113.20/32"}
    before = len(net.added)

    assert tun.mend_peer_routes() == ["203.0.113.10", "203.0.113.20"]
    assert net.added[before:] == [("203.0.113.10/32", 18, "192.168.0.1", 1),
                                  ("203.0.113.20/32", 18, "192.168.0.1", 1)]


def test_журнал_с_петлёй_чистится_до_сверки(env, monkeypatch):
    tun, _build, seen = env
    assert tun.start() == ""
    net = seen["net"]
    deleted = []

    def del_route(prefix, if_index=None):
        deleted.append((prefix, if_index))
        net.added.remove((prefix, if_index, "192.168.0.1", 1))

    monkeypatch.setattr(net, "del_route", del_route, raising=False)
    net.added.append(("127.0.0.1/32", 18, "192.168.0.1", 1))
    tun.own("host", "127.0.0.1", "192.168.0.1", 18)

    assert tun.mend_peer_routes() == []
    assert deleted == [("127.0.0.1/32", 18)]
    assert any("127.0.0.1 в журнале — не адрес сервера, маршрут убираю" in l
               for l in seen["log"])


# Маршруты sing-box в обход пиров 203.0.113.x (route_exclude_address), сокращённо:
# половинки 128.0.0.0/1 среди них нет.
AROUND_PEER = ["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/5", "200.0.0.0/7",
               "202.0.0.0/8", "203.0.0.0/18", "224.0.0.0/3"]


def test_поверх_дробных_маршрутов_половинки_не_добиваются(env):
    """Половинка 0.0.0.0/1 снова накрыла бы пира: пока Wi-Fi моргает и
    host-маршрута нет, SSH к серверу получал бы RST от tun."""
    tun, _build, seen = env
    seen["net"].cover = AROUND_PEER

    assert tun.start() == ""

    assert not any(r[1] == 45 for r in seen["net"].added)
    assert "→ маршруты выставлены: 7 через tun" in seen["log"]


def test_без_маршрутов_sing_box_половинки_ставятся_сами(env, monkeypatch):
    tun, _build, seen = env
    seen["net"].cover = []
    monkeypatch.setattr(tunnel, "TUN_ROUTE_WAIT", 0)

    assert tun.start() == ""

    assert [r for r in seen["net"].added if r[1] == 45] == [
        ("0.0.0.0/1", 45, "0.0.0.0", 1), ("128.0.0.0/1", 45, "0.0.0.0", 1)]


def test_маршруты_sing_box_дожидаются_а_не_добиваются_сразу(env, monkeypatch):
    """Адрес tun появляется раньше маршрутов: проверка в тот же миг добила бы
    половинки поверх дробных."""
    tun, _build, seen = env
    net, asked = seen["net"], []

    def late_cover(if_index):
        asked.append(if_index)
        return AROUND_PEER if len(asked) > 1 else []

    net.tun_cover = late_cover

    assert tun.start() == ""

    assert not any(r[1] == 45 for r in net.added)


def test_уборка_снимает_дробные_маршруты_tun(env, monkeypatch):
    tun, _build, seen = env
    net = seen["net"]
    net.cover = list(AROUND_PEER)
    assert tun.start() == ""
    deleted = []

    def del_route(prefix, if_index=None):
        deleted.append((prefix, if_index))
        if prefix in net.cover:
            net.cover.remove(prefix)

    monkeypatch.setattr(net, "routes_on_interface", lambda _i: list(net.cover),
                        raising=False)
    monkeypatch.setattr(net, "del_route", del_route, raising=False)
    for name in ("v6_unblock", "nrpt_clear"):
        monkeypatch.setattr(net, name, lambda *_a: None, raising=False)
    monkeypatch.setattr(net, "interface_exists", lambda _i: True, raising=False)

    tun.stop()

    assert {(p, 45) for p in AROUND_PEER} <= set(deleted)
    assert not any(l.startswith("!! наши маршруты через tun") for l in seen["log"])


def test_сверка_маршрутов_без_туннеля_ничего_не_делает(env):
    tun, _build, seen = env

    assert tun.mend_peer_routes() == []
    assert seen["net"].added == []


def test_упавший_корп_не_срывает_включение(env):
    """Интернету корп не нужен: без него включение идёт дальше."""
    tun, _build, seen = env
    seen["dies"] = {"work"}

    assert tun.start() == ""

    assert tun.proc is not None
    assert any("процесс «Работа» упал" in l and "туннель «Работа» недоступен" in l
               for l in seen["log"])


def test_упавший_основной_называет_pid(env):
    tun, _build, seen = env
    seen["main_dies"] = True

    err = tun.start()

    assert err.startswith("sing-box упал на старте")
    assert f"pid {seen['proc'].pid}" in err


def test_упавший_личный_включает_выход_напрямую(env, monkeypatch):
    """Интернет работает и без личного: socks без процесса отказывал бы всем."""
    tun, _build, seen = env
    seen["dies"] = {"home"}
    outs = []
    monkeypatch.setattr(tun, "set_out", outs.append)

    assert tun.start() == ""

    assert tun.proc is not None
    assert outs == [buildconfig.DIRECT_TAG]
    assert any("процесс «Личный» упал" in l and "выход напрямую" in l
               for l in seen["log"])


def test_туннель_не_открыл_socks_гасим_его(env, monkeypatch):
    tun, _build, seen = env
    seen["socks_open"] = False
    monkeypatch.setattr(tun, "set_out", lambda _tag: True)

    assert tun.start() == ""

    assert _side(tun, "work").proc is None and tun.main.proc is None
    assert any("не открыл socks" in l for l in seen["log"])


def test_повторное_включение_поднимает_мёртвый_корп(env):
    tun, _build, seen = env
    assert tun.start() == ""
    _side(tun, "work").proc.returncode = 1
    main = tun.proc

    assert tun.start() == ""

    assert tun.proc is main
    assert seen["started"][-1] == buildconfig.side_json("work")
    assert _side(tun, "work").alive()


def test_повторное_включение_возвращает_выход_на_личный(env, monkeypatch):
    tun, _build, seen = env
    assert tun.start() == ""
    tun.main.proc.returncode = 1
    outs = []
    monkeypatch.setattr(tun, "set_out", outs.append)

    assert tun.start() == ""

    assert seen["started"][-1] == buildconfig.side_json("home")
    assert tun.main.alive() and _side(tun, "work").alive()
    assert outs == [HOME_VIA]


@pytest.mark.parametrize("which, rest", [("work", "home"), ("home", "work")])
def test_перезапуск_туннеля_не_трогает_остальные(env, monkeypatch, which, rest):
    tun, _build, seen = env
    assert tun.start() == ""
    side, other = _side(tun, which), _side(tun, rest)
    main, old, other_proc = tun.proc, side.proc, other.proc
    # DNS изнутри туннеля отдал бы другой адрес: 7 октября в офисе корп-имя
    # так стало внешним адресом, и корп час перезапускался впустую.
    for name in ("refresh_peer", "resolve_peer", "peer_host"):
        monkeypatch.setattr(buildconfig, name, lambda *a, **kw: "203.0.113.99",
                            raising=False)
    monkeypatch.setattr(winnet, "resolve4", lambda name: "203.0.113.99")

    picked_while_old = []
    monkeypatch.setattr(tun, "_select", lambda group, tag: (
        picked_while_old.append((group, tag, old.terminated)), True)[1])

    assert tun.restart_side(side) == ""

    assert old.terminated
    assert not main.terminated and not other_proc.terminated
    assert tun.proc is main and other.proc is other_proc
    assert side.proc is not old and side.alive()
    # Без разрыва: новый — на втором слоте, via на него ещё при живом старом.
    assert side.slot == 1
    assert seen["started"][-1] == buildconfig.side_json(which, 1)
    assert picked_while_old == [(buildconfig.via_tag(which),
                                 buildconfig.socks_tag(which, 1), False)]
    slot2 = buildconfig.read_json(buildconfig.side_json(which, 1))
    assert slot2["inbounds"][0]["listen_port"] == {"work": 1082, "home": 1083}[which]
    assert slot2["endpoints"] == buildconfig.read_json(
        buildconfig.side_json(which))["endpoints"]
    assert not any(r[0] == "203.0.113.99/32" for r in seen["net"].added)
    assert not any("203.0.113.99" in parts for parts in tun.owned_lines())


def test_время_старта_процесса_ставят_запуск_и_перезапуск(env, monkeypatch):
    """По нему пробер ждёт свежий процесс (probe.SIDE_SETTLE)."""
    tun, _build, _seen = env
    assert tun.start() == ""
    side = _side(tun, "work")
    assert side.started > 0
    side.started = 1.0
    monkeypatch.setattr(tun, "_select", lambda group, tag: True)

    assert tun.restart_side(side) == ""

    assert side.started > 1.0


def test_процесс_не_открыл_socks_времени_старта_нет(env, monkeypatch):
    tun, _build, seen = env
    seen["socks_open"] = False
    monkeypatch.setattr(tun, "set_out", lambda _tag: True)

    assert tun.start() == ""

    assert _side(tun, "work").started == 0.0


def test_перезапуск_туннеля_без_туннеля_отказ(env):
    tun, _build, seen = env

    assert tun.restart_side(tunnel.Side("work", "Работа")) == "туннель не поднят"
    assert seen["started"] == []


TRIAL_CONF = """[Interface]
PrivateKey = cHJpdmF0ZS1rZXktcHJpdmF0ZS1rZXktcHJpdmF0ZS0=
Address = 10.8.0.2/32
[Peer]
PublicKey = cHVibGljLWtleS1wdWJsaWMta2V5LXB1YmxpYy1rZXk=
Endpoint = 198.51.100.7:51820
AllowedIPs = 0.0.0.0/0
"""


def test_проверка_конфига_не_след_прошлого_запуска(env, monkeypatch):
    """«Проверить все» и сразу «Включить»: уборка гасила проверки как следы,
    а итог выходил «не отвечает»."""
    tun, build, seen = env
    killed = []
    run = tunnel.subprocess.run
    monkeypatch.setattr(tunnel.subprocess, "run", lambda cmd, **k: (
        killed.append(cmd) if "taskkill" in cmd else run(cmd, **k)))

    with tun.trial("home", buildconfig.parse_text(TRIAL_CONF)) as (_link, err):
        assert not err
        trial = seen["proc"]
        seen["net"].pids = [trial.pid]
        assert tun.leftovers() is False
        tun._kill_strays()
        assert not trial.terminated and killed == []
        assert tun.start() == ""

    assert not any("следы прошлого запуска" in line for line in seen["log"])
    assert build.check_running is False
    # Проверка кончилась — её PID больше не пропускаем.
    assert tun._strays() == [trial.pid]


def test_след_прошлого_запуска_добивается_сразу_принудительно(env, monkeypatch):
    """taskkill без /F sing-box без окна не гасит: уборка ждала его 10 с впустую."""
    tun, _build, seen = env
    seen["net"].pids = [4321]
    killed = []

    def run(cmd, **_k):
        killed.append(cmd)
        seen["net"].pids = []

    monkeypatch.setattr(tunnel.subprocess, "run", run)
    monkeypatch.setattr(tunnel.time, "sleep", lambda _s: None)

    tun._kill_strays()

    assert killed == [["taskkill", "/PID", "4321", "/F"]]
    assert "→ sing-box остановлен" in seen["log"]


def test_стоп_гасит_все_процессы(env, monkeypatch):
    tun, _build, _seen = env
    assert tun.start() == ""
    procs = [tun.proc] + [side.proc for side in tun.sides]
    for name in ("routes_on_interface", "v6_unblock", "nrpt_clear",
                 "flush_dns", "del_route"):
        monkeypatch.setattr(tunnel.winnet, name, lambda *_a: [], raising=False)
    monkeypatch.setattr(tunnel.winnet, "interface_exists", lambda _i: False,
                        raising=False)

    tun.stop()

    assert all(p.terminated for p in procs)
    for side in tun.sides:
        assert side.proc is None and side.logfile is None
        assert side.log_start is None
    assert tun.log_start is None


# ------------------------------------------------------------ профиль


def _active(tid):
    return tunnels.find(tunnels.load(), tid)["active"]


def test_профиль_становится_активным_конфигом_основного(env):
    tun, _build, seen = env

    assert tun.start("nl-2") == ""

    assert _active("home") == "nl-2" and _active("work") == "corp"
    assert tun.profile == "nl-2"
    assert "→ профиль «Личный»: nl-2" in seen["log"]


def test_без_профиля_берётся_выбранный_в_tunnels_json(env):
    tun, _build, _seen = env

    assert tun.start() == ""

    assert tun.profile == "nl-1" and _active("home") == "nl-1"
    assert tun.main_id == "home"
    assert [s.tid for s in tun.sides] == ["work", "home"]


def test_профиль_не_затирает_правку_сделанную_за_уборку(env, monkeypatch):
    """Уборка за прошлым запуском идёт секундами, окно тем временем правит
    tunnels.json: запись профиля поверх прочитанного до неё её затёрла бы."""
    tun, _build, _seen = env

    def stop():
        data = tunnels.load()
        tunnels.find(data, "work")["enabled"] = False
        tunnels.save(data)

    monkeypatch.setattr(tun, "leftovers", lambda: True)
    monkeypatch.setattr(tun, "stop", stop)

    assert tun.start("nl-2") == ""

    assert _active("home") == "nl-2"
    assert tunnels.find(tunnels.load(), "work")["enabled"] is False


def test_чужой_профиль_отказ_до_остановки(env):
    tun, _build, seen = env
    assert tun.start() == ""
    main, started = tun.proc, list(seen["started"])

    err = tun.start("..\\nl-1")

    assert "нет профиля" in err
    assert tun.proc is main and not main.terminated
    assert seen["started"] == started
    assert _active("home") == "nl-1"


def test_профиль_без_основного_туннеля_отказ(env):
    tun, _build, _seen = env
    tunnels.save({"tunnels": [{"id": "work", "name": "Работа", "mode": "list"}]})

    assert "нет туннеля для всего остального трафика" in tun.start("nl-1")


def test_испорченный_tunnels_json_отказ_с_причиной(env):
    tun, _build, seen = env
    with open(paths.TUNNELS_JSON, "w", encoding="utf-8") as fh:
        fh.write("{")

    assert "tunnels.json не читается" in tun.start()
    assert seen["started"] == []


def test_тот_же_профиль_второй_раз_уже_работает(env):
    tun, _build, seen = env
    assert tun.start("nl-2") == ""
    main = tun.proc

    assert tun.start("nl-2") == ""
    assert tun.start() == ""

    assert tun.proc is main
    assert seen["log"].count("→ уже работает") == 2


def test_без_основного_упавший_туннель_выход_не_трогает(env, monkeypatch):
    tun, build, seen = env
    monkeypatch.setattr(build, "main", lambda **_k: [("work", "Работа")])
    with open(paths.CONFIG_JSON, "w", encoding="utf-8") as fh:
        json.dump({"outbounds": [
            {"type": "socks", "tag": "socks-work", "server_port": 1080}]}, fh)
    seen["dies"] = {"work"}
    outs = []
    monkeypatch.setattr(tun, "set_out", outs.append)

    assert tun.start() == ""

    assert tun.main is None and [s.tid for s in tun.sides] == ["work"]
    assert outs == []


def test_пиры_после_перезапуска_службы_берутся_из_собранного_конфига(env):
    """Новый Tunnel не знает туннелей, а stop без журнала чистит по пирам."""
    tun, _build, _seen = env

    assert tun.sides == []
    assert sorted(tun._peer_ips()) == ["203.0.113.10", "203.0.113.20"]


def test_включение_не_резолвит_пира_выключенного_туннеля(env, monkeypatch):
    """Имя пира выключенного t1 не отвечало и держало подъём рабочего t2 12 с:
    пира выключенного резолвит его включение (_place_side)."""
    tun, _build, seen = env
    cfg = buildconfig.read_json(paths.CONFIG_JSON)
    cfg["outbounds"].append({"type": "socks", "tag": "socks-off", "server_port": 1084})
    buildconfig.write_json(paths.CONFIG_JSON, cfg)
    buildconfig.write_json(buildconfig.side_json("off"), _side_cfg("t1.example", 1084))
    asked = []
    monkeypatch.setattr(seen["net"], "resolve4", lambda host: asked.append(host),
                        raising=False)

    assert tun.start() == ""

    assert asked == []
    assert "→ пиры (пойдут мимо туннеля): 203.0.113.10, 203.0.113.20" in seen["log"]


def test_имена_пиров_резолвятся_разом(env, monkeypatch):
    """Два имени по 0,3 с — вместе, а не друг за другом."""
    tun, _build, seen = env
    for tid, host in (("work", "corp.example"), ("home", "nl.example")):
        buildconfig.write_json(buildconfig.side_json(tid), _side_cfg(host))

    def resolve4(host):
        time.sleep(0.3)
        return {"corp.example": "203.0.113.20", "nl.example": "203.0.113.10"}[host]

    monkeypatch.setattr(seen["net"], "resolve4", resolve4, raising=False)
    begun = time.monotonic()

    assert tun._peer_ips(["work", "home"]) == ["203.0.113.10", "203.0.113.20"]
    assert time.monotonic() - begun < 0.5


def test_служебные_адреса_не_становятся_пирами(env, monkeypatch):
    tun, _build, seen = env
    buildconfig.write_json(buildconfig.side_json("work"), _side_cfg("127.0.0.1"))
    buildconfig.write_json(buildconfig.side_json("home"), _side_cfg("169.254.5.5"))
    main = buildconfig.read_json(paths.CONFIG_JSON)
    main["outbounds"].append({"type": "socks", "tag": "socks-off", "server_port": 1084})
    buildconfig.write_json(paths.CONFIG_JSON, main)
    buildconfig.write_json(buildconfig.side_json("off"), _side_cfg("nl.example"))
    monkeypatch.setattr(seen["net"], "resolve4", lambda _h: "0.0.0.0", raising=False)

    assert tun._peer_ips() == []
    assert any("не адреса серверов, маршрут не ставлю: 0.0.0.0, 127.0.0.1, 169.254.5.5"
               in l for l in seen["log"])


def test_включение_vless_резолвит_сервер_и_ставит_маршрут(live):
    tun, seen = live
    side = tunnel.Side("v", "VLESS")
    cfg = {"inbounds": [{"type": "mixed", "tag": "socks-in",
                         "listen_port": 1090}],
           "outbounds": [{"type": "vless", "tag": "vless-out",
                          "server": "v.example", "server_port": 443}],
           "route": {"final": "vless-out"}}
    seen["peer"] = "203.0.113.40"

    assert tun._place_side(side, cfg, ("p1", "fp")) == ""

    assert cfg["outbounds"][0]["server"] == "203.0.113.40"
    assert ("203.0.113.40/32", 18, "192.168.0.1", 1) in seen["net"].added
    assert any(parts[:2] == ["host", "203.0.113.40"]
               for parts in tun.owned_lines())


def test_пиры_vless_берутся_из_outbound(live):
    tun, _seen = live
    main = buildconfig.read_json(paths.CONFIG_JSON)
    main["outbounds"].append({"type": "socks",
                              "tag": buildconfig.socks_tag("v"),
                              "server_port": 1090})
    buildconfig.write_json(paths.CONFIG_JSON, main)
    buildconfig.write_json(buildconfig.side_json("v"), {
        "inbounds": [{"type": "mixed", "tag": "socks-in",
                      "listen_port": 1090}],
        "outbounds": [{"type": "vless", "tag": "vless-out",
                       "server": "203.0.113.40", "server_port": 443}]})

    assert "203.0.113.40" in tun._peer_ips()


# ------------------------------------------------- смена конфига на ходу


def _use(tid, name):
    data = tunnels.load()
    tunnels.find(data, tid)["active"] = name
    tunnels.save(data)


@pytest.fixture
def live(env, monkeypatch):
    """Поднятый VPN; сборка отдаёт основной конфиг как у работающего (или
    seen["main_cfg"]) и боковые с пиром по имени, пир резолвится в seen["peer"]."""
    tun, build, seen = env
    assert tun.start() == ""
    running = buildconfig.read_json(paths.CONFIG_JSON)
    seen.update(asked=[], main_cfg=running, sets={}, peer="203.0.113.30")

    def assemble(data, confs, log, links, api, resolve, dns, peers):
        seen["asked"].append({"links": links, "resolve": resolve, "dns": dns,
                              "peers": peers})
        sides = {tid: _side_cfg(f"{tid}.example") for tid, path in confs.items() if path}
        built = [(t["id"], t["name"]) for t in data["tunnels"]
                 if t["enabled"] and confs.get(t["id"])]
        return seen["main_cfg"], sides, seen["sets"], built, []

    def peer_host(host, _tag, _log, net_dns=None):
        seen["net_dns"] = net_dns
        if not seen["peer"]:
            raise SystemExit(f"не удалось разрешить {host}")
        return seen["peer"]

    build.assemble, build.peer_host = assemble, peer_host
    seen["outs"] = []
    monkeypatch.setattr(tun, "set_out", seen["outs"].append)
    monkeypatch.setattr(tunnel, "RULE_SET_WAIT", 0)
    return tun, seen


def _enable(tid, on):
    data = tunnels.load()
    tunnels.find(data, tid)["enabled"] = on
    tunnels.save(data)


def _peer(tid):
    return buildconfig.read_json(buildconfig.side_json(tid))["endpoints"][0]["peers"][0]


def test_смена_конфига_основного_перезапускает_только_его_процесс(live):
    tun, seen = live
    main, work, home = tun.proc, _side(tun, "work").proc, tun.main.proc
    _use("home", "nl-2")

    done = tun.reload_sides()

    assert [(side.tid, err) for side, err in done] == [("home", "")]
    assert home.terminated and tun.main.alive() and tun.main.proc is not home
    assert not main.terminated and not work.terminated and tun.proc is main
    # Без разрыва: выход наружу не уходит напрямую, переключается via основного.
    assert seen["outs"] == []
    assert seen["picks"] == [(HOME_VIA, buildconfig.socks_tag("home", 1))]
    assert _peer("home")["address"] == "203.0.113.30"
    assert ("203.0.113.30/32", 18, "192.168.0.1", 1) in seen["net"].added
    assert any(parts[:2] == ["host", "203.0.113.30"] for parts in tun.owned_lines())
    assert tun.profile == "nl-2"


def test_сборка_берёт_связи_работающего_запуска_без_резолва(live):
    tun, seen = live
    _use("home", "nl-2")

    tun.reload_sides()

    [asked] = seen["asked"]
    assert asked["resolve"] is False
    assert {tid: [link["port"] for link in pair]
            for tid, pair in asked["links"].items()} == {
        "work": [1080, 1082], "home": [1081, 1083]}


def test_сборка_на_лету_берёт_исключение_tun_работающего(live):
    """Пересчёт по новым адресам пиров менял бы основной конфиг и ронял tun."""
    tun, seen = live
    running = {**seen["main_cfg"], "inbounds": [
        {"type": "tun", "tag": "tun-in", "route_exclude_address": ["203.0.113.10/32"]}]}
    buildconfig.write_json(paths.CONFIG_JSON, running)
    seen["main_cfg"] = running
    _use("home", "nl-2")

    tun.reload_sides()

    assert [a["peers"] for a in seen["asked"]] == [["203.0.113.10/32"]]


def test_удалённый_conf_гасит_только_его_процесс_и_ключи(live):
    """Туннель без .conf остаётся в основном заглушкой: VPN не перезапускается,
    его боковые с ключом удалённого конфига — с диска."""
    tun, seen = live
    main, work, home = tun.proc, _side(tun, "work").proc, tun.main.proc
    os.remove(tunnels.active_conf(tunnels.find(tunnels.load(), "work")))
    _use("work", "")

    done = tun.reload_sides()

    assert [(side.tid, err) for side, err in done] == [("work", "")]
    assert work.terminated and not home.terminated and tun.proc is main
    assert [s.tid for s in tun.sides] == ["home"]
    assert not os.path.exists(buildconfig.side_json("work"))
    assert os.path.exists(buildconfig.side_json("home"))
    assert seen["asked"][0]["dns"] == buildconfig.tunnel_dns(seen["main_cfg"])


def test_переписанный_файл_того_же_конфига_тоже_смена(live):
    tun, seen = live
    work = _side(tun, "work").proc
    with open(tunnels.active_conf(tunnels.find(tunnels.load(), "work")), "a",
              encoding="utf-8") as fh:
        fh.write("MTU = 1380\n")

    done = tun.reload_sides()

    assert [side.tid for side, _ in done] == ["work"]
    assert work.terminated
    # Не основной: выход не трогаем.
    assert seen["outs"] == []


def test_замена_конфига_даёт_процессу_новое_имя_туннеля(live):
    """По имени журнал службы зовёт процесс, а окно — метку его строк."""
    tun, _seen = live
    data = tunnels.load()
    tunnels.find(data, "home").update(active="nl-2", name="Дом-2")
    tunnels.save(data)

    tun.reload_sides()

    assert _side(tun, "home").title == "Дом-2"


def test_без_смены_конфигов_никого_не_перезапускает(live):
    tun, seen = live
    _use("home", "nl-2")
    tun.reload_sides()
    started = list(seen["started"])

    assert tun.reload_sides() == []
    assert seen["started"] == started


def test_сменился_основной_конфиг_нужен_полный_перезапуск(live):
    """Подсети или DNS туннеля «по списку» держит основной процесс: он конфиг не перечитывает."""
    tun, seen = live
    seen["main_cfg"] = {**seen["main_cfg"], "route": {"final": "direct"}}
    home = tun.main.proc
    _use("home", "nl-2")

    assert tun.reload_sides() is None

    assert not home.terminated
    assert _peer("home")["address"] == "203.0.113.10"


def test_смена_уровня_журнала_без_полного_перезапуска(live):
    """Основной возьмёт уровень на следующем включении: ради журнала tun не роняем."""
    tun, seen = live
    inner = tunnel.buildconfig.assemble
    level = {"level": "debug", "timestamp": True}

    def assemble(*args, **kw):
        main, sides, sets, built, report = inner(*args, **kw)
        return ({**main, "log": level},
                {tid: {**side, "log": level} for tid, side in sides.items()},
                sets, built, report)

    tunnel.buildconfig.assemble = assemble
    main, work, home = tun.proc, _side(tun, "work").proc, tun.main.proc

    done = tun.reload_sides()

    assert sorted((side.tid, err) for side, err in done) == [("home", ""), ("work", "")]
    assert work.terminated and home.terminated
    assert not main.terminated and tun.proc is main
    assert seen["outs"] == []
    # Работающий конфиг, сменён только журнал: пир заново не резолвился.
    assert _peer("work")["address"] == "203.0.113.20" and _peer("home")["address"] == "203.0.113.10"
    assert all(buildconfig.read_json(buildconfig.side_json(tid))["log"] == level
               for tid in ("work", "home"))
    assert tun.reload_sides() == []


def test_сменился_rule_set_пишется_на_лету(live):
    """Основной конфиг тот же, а туннель «по списку» забирает другое: файл
    rule-set sing-box перечитывает сам, процессы не трогаем."""
    tun, seen = live
    main, started = tun.proc, list(seen["started"])
    rs = buildconfig.rule_set({"ip_cidr": ["10.30.0.0/16"]})
    seen["sets"] = {"rules-work": rs}

    assert tun.reload_sides() == []

    assert buildconfig.read_json(buildconfig.rule_set_json("rules-work")) == rs
    assert tun.proc is main and not main.terminated and seen["started"] == started


def test_отвергнутый_rule_set_на_лету_не_применить(live, monkeypatch):
    """sing-box молча держит старые правила — отказ только в его журнале.
    Правка его ждёт: «на лету» не вышло — служба перезапускает VPN в том же ответе."""
    tun, seen = live
    monkeypatch.setattr(tunnel, "RULE_SET_WAIT", 5)

    def sleep(_s):
        with open(tun.log_start[0], "a", encoding="utf-8") as fh:
            fh.write("ERROR router: reload rule-set names-work: legacy fields\n")

    monkeypatch.setattr(tunnel.time, "sleep", sleep)
    seen["sets"] = {"names-work": buildconfig.rule_set({"domain_suffix": ["x.example"]})}
    began = time.monotonic()

    assert tun.reload_sides() is None

    # Отказ виден сразу — весь срок не ждём.
    assert time.monotonic() - began < 1
    assert any("не принял rule-set" in line for line in seen["log"])
    assert seen["net"].flushed == 0


def test_правка_rule_set_отвечает_после_срока_перечитывания(live, monkeypatch):
    """Успех sing-box не пишет: «Сохранено» раньше срока — правила ещё старые."""
    tun, seen = live
    monkeypatch.setattr(tunnel, "RULE_SET_WAIT", 0.3)
    seen["sets"] = {"rules-work": buildconfig.rule_set({"ip_cidr": ["10.30.0.0/16"]})}

    began = time.monotonic()
    assert tun.reload_sides() == []

    assert time.monotonic() - began >= 0.3
    assert seen["net"].flushed == 1


def test_без_смены_rule_set_не_ждёт_и_кеш_не_трогает(live, monkeypatch):
    tun, seen = live
    monkeypatch.setattr(tunnel, "RULE_SET_WAIT", 5)
    rs = buildconfig.rule_set({"ip_cidr": ["10.30.0.0/16"]})
    buildconfig.write_json(buildconfig.rule_set_json("rules-work"), rs)
    seen["sets"] = {"rules-work": rs}

    began = time.monotonic()
    assert tun.reload_sides() == []

    assert time.monotonic() - began < 1
    assert seen["net"].flushed == 0


def test_выключенный_туннель_пустой_rule_set_потом_стоп_бокового(live, monkeypatch):
    tun, seen = live
    main, work = tun.proc, _side(tun, "work").proc
    alive_at_write = []
    write = tun._write_sets
    monkeypatch.setattr(tun, "_write_sets", lambda sets: (
        alive_at_write.append(not work.terminated), write(sets))[1])
    _enable("work", False)
    seen["sets"] = {"rules-work": buildconfig.rule_set(None)}

    done = tun.reload_sides()

    assert [(side.tid, err) for side, err in done] == [("work", "")]
    assert alive_at_write == [True] and work.terminated
    assert [s.tid for s in tun.sides] == ["home"]
    assert buildconfig.read_json(buildconfig.rule_set_json("rules-work"))["rules"] == []
    assert tun.proc is main and not main.terminated and seen["outs"] == []


def test_включённый_туннель_сначала_боковой_потом_rule_set(live, monkeypatch):
    tun, seen = live
    _enable("work", False)
    seen["sets"] = {"rules-work": buildconfig.rule_set(None)}
    tun.reload_sides()
    started_at_write = []
    write = tun._write_sets
    monkeypatch.setattr(tun, "_write_sets", lambda sets: (
        started_at_write.append(seen["started"][-1]), write(sets))[1])
    _enable("work", True)
    rs = buildconfig.rule_set({"ip_cidr": ["10.10.0.0/16"]})
    seen["sets"] = {"rules-work": rs}

    done = tun.reload_sides()

    assert [(side.tid, err) for side, err in done] == [("work", "")]
    assert started_at_write == [buildconfig.side_json("work")]
    assert [s.tid for s in tun.sides] == ["work", "home"] and _side(tun, "work").alive()
    assert _peer("work")["address"] == "203.0.113.30"
    assert any(parts[:2] == ["host", "203.0.113.30"] for parts in tun.owned_lines())
    assert buildconfig.read_json(buildconfig.rule_set_json("rules-work")) == rs
    assert seen["outs"] == []


def test_основной_выключен_выход_напрямую_без_перезапуска(live):
    """«Всё остальное напрямую» — выбор selector out, config.json с новым default:
    по нему основной находят пробер и следующая правка."""
    tun, seen = live
    main, home = tun.proc, tun.main.proc
    cfg = json.loads(json.dumps(seen["main_cfg"]))
    next(o for o in cfg["outbounds"] if o["tag"] == buildconfig.OUT_TAG)["default"] = (
        buildconfig.DIRECT_TAG)
    seen["main_cfg"] = cfg

    assert tun.reload_sides() == []

    assert seen["outs"] == [buildconfig.DIRECT_TAG]
    assert tun.main_id is None and tun.main is None
    assert buildconfig.main_id(buildconfig.read_json(paths.CONFIG_JSON)) is None
    assert tun.proc is main and not main.terminated and not home.terminated

    seen["main_cfg"] = json.loads(json.dumps(seen["main_cfg"]))
    next(o for o in seen["main_cfg"]["outbounds"]
         if o["tag"] == buildconfig.OUT_TAG)["default"] = HOME_VIA
    assert tun.reload_sides() == []
    assert seen["outs"] == [buildconfig.DIRECT_TAG, HOME_VIA] and tun.main_id == "home"


def test_испорченный_tunnels_json_нужен_полный_перезапуск(live):
    tun, _seen = live
    with open(paths.TUNNELS_JSON, "w", encoding="utf-8") as fh:
        fh.write("{")

    assert tun.reload_sides() is None


def test_без_поднятого_vpn_нужен_полный(env):
    tun, _build, seen = env

    assert tun.reload_sides() is None
    assert seen["started"] == []


def test_пир_не_резолвится_прежний_процесс_работает(live):
    tun, seen = live
    seen["peer"] = ""
    home = tun.main.proc
    _use("home", "nl-2")

    [(side, err)] = tun.reload_sides()

    assert side is tun.main and "не удалось разрешить home.example" in err
    assert not home.terminated and tun.main.proc is home
    assert seen["outs"] == []
    assert _peer("home")["address"] == "203.0.113.10"
    # Метка старая: следующая правка попробует снова.
    seen["peer"] = "203.0.113.30"
    assert [s.tid for s, _ in tun.reload_sides()] == ["home"]


def test_не_поднявшийся_на_новом_конфиге_старый_работает_правка_повторяется(live):
    """Новый процесс упал — туннель везёт старый, via не трогаем; метка
    прежняя, и следующая правка пробует снова."""
    tun, seen = live
    work = _side(tun, "work")
    old = work.proc
    old_config = buildconfig.read_json(buildconfig.side_json("work"))
    seen["dies"] = {"work"}
    with open(tunnels.active_conf(tunnels.find(tunnels.load(), "work")), "a",
              encoding="utf-8") as fh:
        fh.write("MTU = 1380\n")

    [(side, err)] = tun.reload_sides()

    assert side is work and "упал" in err
    assert work.proc is old and not old.terminated and work.slot == 0
    assert buildconfig.read_json(buildconfig.side_json("work")) == old_config
    assert seen["picks"] == []
    seen["dies"] = set()
    assert [(s.tid, e) for s, e in tun.reload_sides()] == [("work", "")]
    assert old.terminated and work.slot == 1


def test_via_не_переключился_новый_гасим_старый_работает(env, monkeypatch):
    tun, _build, seen = env
    assert tun.start() == ""
    work = _side(tun, "work")
    old = work.proc
    monkeypatch.setattr(tun, "_select", lambda _group, _tag: False)

    assert "не переключиться" in tun.restart_side(work)

    assert work.proc is old and not old.terminated and work.slot == 0
    assert seen["proc"].terminated


def test_пир_с_маршрутом_второй_раз_не_ставится(live):
    """Новый конфиг на тот же сервер, что у соседа: маршрут к нему уже наш."""
    tun, seen = live
    seen["peer"] = "203.0.113.20"
    seen["main_cfg"].setdefault("inbounds", []).append(
        {"type": "direct", "tag": buildconfig.PEER_DNS_IN, "listen_port": 5353})
    buildconfig.write_json(paths.CONFIG_JSON, seen["main_cfg"])
    before = list(seen["net"].added)
    _use("home", "nl-2")

    tun.reload_sides()

    assert seen["net"].added == before
    # Имя пира — у DNS сети через DNS-вход основного, не у системного:
    # тот при поднятом VPN смотрит в основной туннель.
    assert seen["net_dns"] == 5353


# ------------------------------------------------------------ выход наружу


class FakeClash(http.server.BaseHTTPRequestHandler):
    """clash_api основного процесса: selector out, замер задержки,
    открытые соединения и кеш DNS."""

    secret = "s3cret"
    now = HOME_SOCKS
    delays = {HOME_SOCKS: 0, buildconfig.DIRECT_TAG: 42}
    paths_seen = []
    conns = []
    changes = []            # (метод, путь) DELETE и POST

    def _auth(self):
        if self.headers.get("Authorization") != f"Bearer {self.secret}":
            self._send(401, {"message": "Unauthorized"})
            return False
        return True

    def _send(self, code, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        FakeClash.paths_seen.append(self.path)
        if not self._auth():
            return
        if self.path == f"/proxies/{buildconfig.OUT_TAG}":
            self._send(200, {"name": "out", "now": FakeClash.now})
            return
        if self.path == "/connections":
            self._send(200, {"connections": FakeClash.conns})
            return
        tag = self.path.split("/")[2]
        ms = self.delays.get(tag)
        if ms:
            self._send(200, {"delay": ms})
        else:
            self._send(504, {"message": "Timeout"})

    def do_PUT(self):
        if not self._auth():
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeClash.now = body["name"]
        self._send(204)

    def do_DELETE(self):
        if self._auth():
            FakeClash.changes.append(("DELETE", self.path))
            self._send(204)

    def do_POST(self):
        if self._auth():
            FakeClash.changes.append(("POST", self.path))
            self._send(204)

    def log_message(self, *_a):
        pass


@pytest.fixture
def clash(env, monkeypatch):
    tun, _build, seen = env
    monkeypatch.delattr(tun, "_select")
    server = http.server.HTTPServer(("127.0.0.1", 0), FakeClash)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    FakeClash.now = HOME_VIA
    FakeClash.paths_seen = []
    FakeClash.conns = []
    FakeClash.changes = []
    with open(paths.CONFIG_JSON, encoding="utf-8") as fh:
        cfg = json.load(fh)
    cfg["experimental"] = {"clash_api": {
        "external_controller": f"127.0.0.1:{server.server_port}",
        "secret": FakeClash.secret}}
    with open(paths.CONFIG_JSON, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh)
    yield tun, seen
    server.shutdown()
    server.server_close()


def test_переключение_выхода_на_direct_и_обратно(clash):
    tun, _seen = clash

    assert tun.out_now() == HOME_VIA
    assert tun.set_out(buildconfig.DIRECT_TAG)
    assert tun.out_now() == buildconfig.DIRECT_TAG
    assert tun.set_out(HOME_VIA)
    assert tun.out_now() == HOME_VIA


def test_задержка_живого_и_мёртвого_выхода(clash):
    tun, _seen = clash

    assert tun.delay(buildconfig.DIRECT_TAG) == 42
    assert tun.delay(HOME_SOCKS) is None
    # Мерить по имени: голый адрес sing-box через selector не меряет.
    assert any("cp.cloudflare.com" in path for path in FakeClash.paths_seen)
    # Один недоступный адрес не вердикт: мёртвый выход спрашивают про запасной.
    assert any("connectivitycheck.gstatic.com" in path for path in FakeClash.paths_seen)


def test_дедлайн_проверки_резерва_ограничивает_http_вызов(clash, monkeypatch):
    tun, _seen = clash
    waits = []

    def request(_path, timeout):
        waits.append(timeout)
        return {"delay": 42}

    monkeypatch.setattr(tun, "_clash", request)

    assert tun.delay(HOME_SOCKS, timeout_ms=3000,
                     deadline=time.monotonic() + 1.0) == 42
    assert waits and all(wait <= 1.0 for wait in waits)
    assert tun.delay(HOME_SOCKS,
                     deadline=time.monotonic() - 1.0) is None


def test_дедлайн_урезает_и_запрос_и_ожидание(clash, monkeypatch):
    tun, _seen = clash
    asked = []

    def request(path, timeout):
        asked.append((int(path.split("timeout=")[1].split("&")[0]), timeout))
        return {"delay": 42}

    monkeypatch.setattr(tun, "_clash", request)

    deadline = time.monotonic() + 0.25
    assert tun.delay(HOME_SOCKS, timeout_ms=3000, deadline=deadline) == 42
    assert asked
    for limit, wait in asked:
        assert 1 <= limit <= 250
        assert wait <= 0.25

    asked.clear()
    assert tun.delay(HOME_SOCKS, deadline=time.monotonic() - 0.001) is None
    assert asked == []


def test_положительный_остаток_дедлайна_меньше_миллисекунды(clash, monkeypatch):
    tun, _seen = clash
    monkeypatch.setattr(tunnel.time, "monotonic", lambda: 100.0)
    monkeypatch.setattr(tun, "_clash",
                        lambda *a, **kw: pytest.fail("спросил без времени"))

    assert tun.delay(HOME_SOCKS, deadline=100.0005) is None


def test_быстрый_адрес_проверки_не_ждёт_медленный(clash, monkeypatch):
    tun, _seen = clash
    primary = threading.Event()
    release = threading.Event()
    ended = threading.Event()

    def request(path, timeout):
        if "cp.cloudflare.com" in path:
            primary.set()
            try:
                assert release.wait(2)
                return {}
            finally:
                ended.set()
        assert primary.wait(1)
        return {"delay": 42}

    monkeypatch.setattr(tun, "_clash", request)

    try:
        assert tun.delay(HOME_SOCKS) == 42
        assert not release.is_set()
    finally:
        release.set()
        assert ended.wait(2)


def test_чужой_секрет_это_отказ_а_не_исключение(clash, monkeypatch):
    tun, seen = clash
    monkeypatch.setattr(FakeClash, "secret", "другой")

    assert tun.set_out(buildconfig.DIRECT_TAG) is False
    assert tun.out_now() == ""
    assert tun.delay(buildconfig.DIRECT_TAG) is None
    assert any("не переключить" in l for l in seen["log"])


def test_системный_прокси_не_перехватывает_clash_api(clash, monkeypatch):
    tun, _seen = clash
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "")

    assert tun.out_now() == HOME_VIA


def _conn(cid, host="", ip="198.51.100.1", path=""):
    return {"id": cid, "metadata": {"host": host, "destinationIP": ip,
                                    "processPath": path}}


def test_правка_правил_закрывает_соединения_по_сменившимся_записям(clash, live):
    """Открытое до правки соединение sing-box ведёт по старым правилам до закрытия,
    а ответ DNS в кеше — от прежнего сервера: «сохранено» без действия.
    Закрываем только те, чьи имя, адрес или программа есть среди сменившихся
    записей: чужие долгие соединения (SSH, звонок) правка не рвёт."""
    tun, seen = live
    buildconfig.write_json(buildconfig.rule_set_json("rules-work"), buildconfig.rule_set(
        buildconfig.tunnel_rule(["10.10.0.0/16"], ["gone.example"])))
    seen["sets"] = {
        "rules-work": buildconfig.rule_set(buildconfig.tunnel_rule(
            ["10.10.0.0/16", "10.20.0.0/16"], ["new.example"])),
        buildconfig.BYPASS_TAG: buildconfig.rule_set(buildconfig.app_rule([r"C:\Apps\Zoom.exe"]))}
    FakeClash.conns = [
        _conn("sub", host="api.new.example"),          # поддомен нового
        _conn("gone", host="gone.example"),            # убранный
        _conn("net", ip="10.20.3.4"),                   # новая подсеть
        _conn("skip", host="a.skip.new.example"),      # новое исключение
        _conn("app", path=r"c:\apps\zoom.exe"),        # программа «мимо»
        _conn("same", ip="10.10.1.1"),                  # подсеть не менялась
        _conn("other", host="notnew.example"),         # не поддомен
    ]

    assert tun.reload_sides() == []

    closed = sorted(p.rsplit("/", 1)[1] for m, p in FakeClash.changes if m == "DELETE")
    assert closed == ["app", "gone", "net", "skip", "sub"]
    assert ("POST", "/cache/dns/flush") in FakeClash.changes
    assert seen["net"].flushed == 1


def test_без_clash_api_выход_не_переключается(env, monkeypatch):
    tun, _build, _seen = env
    monkeypatch.delattr(tun, "_select")

    assert tun.set_out(buildconfig.DIRECT_TAG) is False
    assert tun.out_now() == ""


class FakeSysproxy:
    def __init__(self):
        self.marked = None
        self.applied = []
        self.domains = None
        self.restored = 0

    def mark(self):
        return self.marked

    def port(self):
        return self.marked["port"] if self.marked else None

    def override(self, domains):
        self.domains = list(domains)
        return "override"

    def apply(self, port, override=None):
        self.applied.append((port, override))
        self.marked = {"port": port, "server": f"127.0.0.1:{port}"}

    def restore(self):
        self.restored += 1
        was = self.marked
        self.marked = None
        return bool(was)


def _proxy(env, monkeypatch):
    tun, _build, seen = env
    data = tunnels.load()
    data["net_mode"] = "proxy"
    tunnels.save(data)
    fake = FakeSysproxy()
    monkeypatch.setattr(tunnel, "sysproxy", fake)
    seen["net"].tun_mode = False
    return tun, seen, fake


def test_proxy_режим_ставит_прокси_без_маршрутов(env, monkeypatch):
    tun, seen, fake = _proxy(env, monkeypatch)
    calls = []
    monkeypatch.setattr(tunnel.killguard, "apply", lambda *a: calls.append(a))

    assert tun.start() == ""

    assert tun.net_mode == "proxy"
    assert fake.applied == [(1090, "override")]
    assert tun.proxy == "127.0.0.1:1090"
    assert seen["net"].added == []
    assert tun.uplink == (18, "192.168.0.1")
    assert calls == []


def test_proxy_режим_снимает_прокси_при_остановке(env, monkeypatch):
    tun, _seen, fake = _proxy(env, monkeypatch)
    assert tun.start() == ""

    tun.stop()

    assert fake.restored == 1
    assert tun.proxy == ""


def test_отметка_прокси_считается_следом(env, monkeypatch):
    tun, _seen, fake = _proxy(env, monkeypatch)
    fake.marked = {"port": 1090, "server": "127.0.0.1:1090"}

    assert tun.leftovers() is True


def test_прокси_вход_не_открылся(env, monkeypatch):
    tun, seen, fake = _proxy(env, monkeypatch)
    seen["socks_open"] = False
    monkeypatch.setattr(tunnel, "PROXY_WAIT", 0.3)

    err = tun.start()

    assert "прокси-вход" in err
    assert fake.applied == []
