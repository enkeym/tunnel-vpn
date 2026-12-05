"""Проверка конфига отдельно от VPN (test-config): сервер отвечает или нет —
и при выключенном VPN, и у запасного, не роняя живой туннель."""

import contextlib
import os
import socket
import struct
import threading
import time
import types

import pytest

from tunnelvpn import buildconfig, paths, probe, service, tunnel, tunnels

CONF = """[Interface]
PrivateKey = cHJpdmF0ZS1rZXktcHJpdmF0ZS1rZXktcHJpdmF0ZS0=
Address = 10.8.0.2/32
DNS = 10.8.0.1
[Peer]
PublicKey = cHVibGljLWtleS1wdWJsaWMta2V5LXB1YmxpYy1rZXk=
Endpoint = 198.51.100.7:51820
AllowedIPs = 10.8.0.0/24
"""


# ------------------------------------------------------------- DNS по TCP

def _reply(qid, name, ip=None, rcode=0):
    """Ответ DNS на _dns_query: вопрос и, с ip, A-запись с указателем сжатия."""
    query = probe._dns_query(name, qid)
    an = 1 if ip else 0
    head = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, an, 0, 0)
    body = query[12:]
    if ip:
        body += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip)
    return head + body


def test_адрес_из_ответа_dns():
    assert probe._dns_addr(_reply(7, "corp.example", "10.1.2.3"), 7) == "10.1.2.3"


def test_nxdomain_это_ответ_без_адреса():
    assert probe._dns_addr(_reply(7, "corp.example", rcode=3), 7) == ""


def test_чужой_номер_запроса_не_ответ():
    assert probe._dns_addr(_reply(8, "corp.example", "10.1.2.3"), 7) is None


def test_кириллический_домен_уходит_в_idna():
    assert b"xn--" in probe._dns_query("сайт.рф", 1)


@contextlib.contextmanager
def _proxy(answers):
    """http-вход на loopback: на каждое соединение — CONNECT 200 и ответ DNS
    по очереди из answers: адрес, '' — без адреса (NXDOMAIN), None — молчит
    (закрывает соединение). Отдаёт (связь, [(CONNECT, имя)])."""
    srv = socket.create_server(("127.0.0.1", 0))
    seen = []

    def serve():
        for answer in answers:
            conn, _ = srv.accept()
            with conn:
                head = b""
                while not head.endswith(b"\r\n\r\n"):
                    head += conn.recv(1)
                conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                size = struct.unpack("!H", probe._recv_exact(conn, 2))[0]
                query = probe._recv_exact(conn, size)
                qid = struct.unpack("!H", query[:2])[0]
                name = query[13:13 + query[12]].decode()
                seen.append((head.split(b"\r\n")[0].decode(), name))
                if answer is None:
                    continue
                reply = (_reply(qid, name, answer) if answer
                         else _reply(qid, name, rcode=3))
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield {"port": srv.getsockname()[1], "username": "u", "password": "p"}, seen
    finally:
        srv.close()
        worker.join(2)


def test_dns_через_вход_процесса_спрашивает_его_dns():
    with _proxy(["10.1.2.3"]) as (link, seen):
        assert probe._dns_via_proxy(link, "10.8.0.1", "corp", timeout=2) == "10.1.2.3"
    assert seen == [("CONNECT 10.8.0.1:53 HTTP/1.1", "corp")]


def test_dns_через_вход_потерянный_ответ_повторяется():
    with _proxy([None, "10.1.2.3"]) as (link, seen):
        assert probe._dns_via_proxy(link, "10.8.0.1", "corp", timeout=2) == "10.1.2.3"
    assert len(seen) == 2


def test_dns_через_вход_ответ_без_адреса_окончателен():
    with _proxy([""]) as (link, seen):
        assert probe._dns_via_proxy(link, "10.8.0.1", "corp", timeout=2) == probe.DNS_NO_ADDR
    assert len(seen) == 1


def test_dns_через_вход_молчит_после_всех_попыток_пусто():
    with _proxy([None]) as (link, seen):
        assert probe._dns_via_proxy(link, "10.8.0.1", "corp", tries=1, timeout=2) == ""
    assert len(seen) == 1


# ------------------------------------------------------------ trial_check

LINK = {"port": 1, "username": "u", "password": "p"}


def test_полный_работает_по_204(monkeypatch):
    clock = threading.local()
    monkeypatch.setattr(probe.time, "monotonic", lambda: getattr(clock, "now", 0.0))

    def code(url, proxy=""):
        clock.now = 0.042
        return "204"

    monkeypatch.setattr(probe.Prober, "_http_code", staticmethod(code))

    assert probe.trial_check(LINK, True, "", "") == ("up", "42 мс")


def test_полный_молчит(monkeypatch):
    monkeypatch.setattr(probe.Prober, "_http_code", staticmethod(lambda url, proxy="": ""))
    assert probe.trial_check(LINK, True, "", "") == ("error", "сервер не отвечает")


def test_полный_висячий_адрес_не_держит_ответивший(monkeypatch):
    release = threading.Event()

    def code(url, proxy=""):
        if url == probe.TRIAL_URL:
            release.wait(30)
            return ""
        return "204"

    monkeypatch.setattr(probe.Prober, "_http_code", staticmethod(code))
    got = []
    t = threading.Thread(target=lambda: got.append(probe.trial_check(LINK, True, "", "")),
                         daemon=True)
    t.start()
    try:
        t.join(5)
        assert not t.is_alive()
        assert got[0][0] == "up"
        assert got[0][1].endswith(" мс")
        assert int(got[0][1].split()[0]) > 0
    finally:
        release.set()


def test_по_списку_ответ_dns_без_адреса_сети(monkeypatch):
    """Итог читает любой: адрес домена из рабочей сети в ответ не идёт."""
    monkeypatch.setattr(probe, "_dns_via_proxy", lambda link, server, name: "10.1.2.3")
    assert probe.trial_check(LINK, False, "corp.example", "10.8.0.1") == ("up", probe.BY_DNS)


def test_по_списку_dns_не_знает_домен_это_правила(monkeypatch):
    monkeypatch.setattr(probe, "_dns_via_proxy", lambda *a: probe.DNS_NO_ADDR)
    assert probe.trial_check(LINK, False, "corp.example", "10.8.0.1") == ("rules", "corp.example")


def test_по_списку_без_домена_спрашивает_служебное_имя(monkeypatch):
    asked = []
    monkeypatch.setattr(probe, "_dns_via_proxy",
                        lambda link, server, name: asked.append(name) or probe.DNS_NO_ADDR)
    assert probe.trial_check(LINK, False, "", "10.8.0.1") == ("up", probe.BY_DNS)
    assert asked == [probe.DNS_ASK_NAME]


def test_по_списку_без_dns_по_https(monkeypatch):
    seen = []
    monkeypatch.setattr(probe.Prober, "_http_code",
                        staticmethod(lambda url, proxy="": seen.append((url, proxy)) or "403"))
    assert probe.trial_check(LINK, False, "corp.example", "") == ("up", "HTTP 403")
    assert seen == [("https://corp.example", probe._proxy_url(LINK))]


# -------------------------------------------------------------- check_one

def _plan(monkeypatch, **p):
    item = {"id": "t1", "name": "t", "mode": "list", "host": "", "dns": "",
            "running": True, **p}
    monkeypatch.setattr(probe.Prober, "check_plan", staticmethod(lambda: [item]))


def test_живой_основной_проверяется_задержкой_через_его_via(monkeypatch):
    _plan(monkeypatch, mode="all")
    tags = []
    assert probe.Prober().check_one("t1", lambda tag: tags.append(tag) or 42) == ("up", "42 мс")
    assert tags == [buildconfig.via_tag("t1")]


def test_живой_по_списку_dns_ответил(monkeypatch):
    _plan(monkeypatch, dns="10.8.0.1", host="corp.example")
    asked = []
    monkeypatch.setattr(probe, "_dns_via_proxy",
                        lambda link, server, name, **kw: asked.append((link, server, name))
                        or "10.1.2.3")
    assert probe.Prober(link=lambda tid: LINK).check_one("t1", None) == ("up", probe.BY_DNS)
    assert asked == [(LINK, "10.8.0.1", "corp.example")]


def test_живой_по_списку_без_процесса_молчит_не_спрашивая(monkeypatch):
    # Через tun запрос перехватил бы DNS основного процесса и ответил из кэша:
    # 13 октября нерабочий конфиг «отвечал» адресом от прежнего.
    _plan(monkeypatch, dns="10.8.0.1", host="corp.example")
    monkeypatch.setattr(probe, "_dns_via_proxy",
                        lambda *a, **kw: pytest.fail("спросил без процесса"))
    assert probe.Prober(link=lambda tid: None).check_one("t1", None) == (
        "error", "сервер не отвечает")


def test_живой_по_списку_снимает_прошлый_error_сетевой_проверки(monkeypatch):
    # 13 октября: сетевая проверка попала на процесс сразу после замены конфига,
    # ↻ говорил «работает», а пилюля до следующей проверки — «не отвечает».
    _plan(monkeypatch, dns="10.8.0.1")
    monkeypatch.setattr(probe, "_dns_via_proxy", lambda *a, **kw: "10.1.2.3")
    p = probe.Prober(link=lambda tid: LINK)
    p.set(check_seq=3, checks={"t1": {"result": "error", "answer": "", "seq": 3},
                               "t2": {"result": "up", "answer": "1.2.3.4", "seq": 3}})
    p.check_one("t1", None)
    assert p.snapshot()["checks"] == {"t1": {"result": "up", "answer": "по DNS", "seq": 3,
                                             "gen": 0, "conf": ""},
                                      "t2": {"result": "up", "answer": "1.2.3.4", "seq": 3}}


def test_итог_сменился_за_время_замера_не_затирается(monkeypatch):
    _plan(monkeypatch, dns="10.8.0.1")
    p = probe.Prober(link=lambda tid: LINK)
    p.set(checks={"t1": {"result": "error", "answer": "", "seq": 3}})
    fresh = {"t1": {"result": "up", "answer": "по DNS", "seq": 4}}

    def ask(link, server, name, **kw):
        p.set(checks=fresh)            # сетевая проверка закончила туннель раньше
        return ""

    monkeypatch.setattr(probe, "_dns_via_proxy", ask)
    assert p.check_one("t1", None) == ("error", "сервер не отвечает")
    assert p.snapshot()["checks"] is fresh


def test_живой_основной_итог_сетевой_проверки_не_трогает(monkeypatch):
    _plan(monkeypatch, mode="all")
    p = probe.Prober()
    p.set(checks={"t1": {"result": "up", "answer": "1.2.3.4", "seq": 3}})
    p.check_one("t1", lambda tag: None)
    assert p.snapshot()["checks"] == {"t1": {"result": "up", "answer": "1.2.3.4", "seq": 3}}


def _fresh(monkeypatch, answers, now):
    """Пробер с процессом t1, запущенным в 100.0, часами now (перед
    каждым вопросом) и ответами DNS answers по очереди; asked — число попыток
    каждого вопроса: 1 — короткий, CORP_TRIES — полный."""
    _plan(monkeypatch, dns="10.8.0.1")
    asked = []

    def ask(link, server, name, tries=probe.CORP_TRIES, timeout=probe.CORP_HTTP_TIMEOUT):
        asked.append(tries)
        return answers[len(asked) - 1]

    monkeypatch.setattr(probe, "_dns_via_proxy", ask)
    monkeypatch.setattr(probe.time, "monotonic", lambda: now[len(asked)])
    p = probe.Prober(started=lambda tid: 100.0, link=lambda tid: LINK)
    monkeypatch.setattr(p.stop_event, "wait", lambda timeout: False)
    return p, asked


def test_свежий_процесс_молчит_ждём_его_ответа(monkeypatch):
    # 13 октября: DNS ответил через 10 с после старта, а проверка через секунду
    # записала «не отвечает».
    p, asked = _fresh(monkeypatch, ["", "", "10.1.2.3"], [101.0, 101.5, 102.0])

    assert p.check_one("t1", None) == ("up", probe.BY_DNS)
    assert asked == [1, 1, 1]


def test_свежий_процесс_молчит_весь_срок_не_отвечает(monkeypatch):
    # Срок вышел — полная попытка: короткая теряет пакет и у живого сервера.
    p, asked = _fresh(monkeypatch, ["", "", ""], [105.0, 112.0, 100.0 + probe.SIDE_SETTLE])

    assert p.check_one("t1", None) == ("error", "сервер не отвечает")
    assert asked == [1, 1, probe.CORP_TRIES]


def test_давний_процесс_молчит_с_первого_раза(monkeypatch):
    p, asked = _fresh(monkeypatch, [""], [100.0 + probe.SIDE_SETTLE + 1])

    assert p.check_one("t1", None) == ("error", "сервер не отвечает")
    assert asked == [probe.CORP_TRIES]


# ------------------------------------------------------------ Core._test_conf

class _Tunnel:
    """Туннель без системы: twin — id живого процесса с тем же ключом."""

    def __init__(self, twin=None, err=""):
        self.twin, self.err, self.trials = twin, err, []
        self.sides = []

    def side_with_key(self, key):
        return self.twin

    def delay(self, tag):
        return 10

    @contextlib.contextmanager
    def trial(self, tid, conf):
        self.trials.append(tid)
        yield (None, self.err) if self.err else (LINK, "")

    @contextlib.contextmanager
    def trial_vless(self, tid, profile):
        self.trials.append(tid)
        yield (None, self.err) if self.err else (LINK, "")


@pytest.fixture
def core(monkeypatch):
    core = service.Core.__new__(service.Core)
    core._tests_lock, core._trial_locks = threading.Lock(), {}
    core._test_queues, core._test_workers = {}, {}
    core._test_busy = set()
    core.busy = ""
    core.log = lambda line: None
    core.tunnel = _Tunnel()
    core.prober = probe.Prober()
    return core


@pytest.mark.parametrize("alive, want", [(True, {"port": 2}), (False, None)])
def test_связь_процесса_для_пробера_со_слота_живого(core, monkeypatch, alive, want):
    # После замены конфига процесс на другом слоте: спрашивать прежний — мимо.
    monkeypatch.setattr(buildconfig, "read_json", lambda path: {})
    monkeypatch.setattr(buildconfig, "side_link",
                        lambda cfg, tid, slot=0: {"port": slot + 1})
    side = tunnel.Side("t1", "t")
    side.proc = types.SimpleNamespace(poll=lambda: None if alive else 1)
    side.slot = 1
    core.tunnel = tunnel.Tunnel(core.log)
    core.tunnel.sides = [side]

    assert core._side_link("t1") == want
    assert core._side_link("t2") is None


def _tunnel(monkeypatch, mode="list", include=(), text=CONF):
    data = tunnels.validate({"tunnels": [{"id": "t1", "name": "Работа", "mode": mode,
                                          "include": list(include)}]})
    monkeypatch.setattr(service.Core, "_tunnels", staticmethod(lambda: data))
    os.makedirs(tunnels.conf_dir("t1"), exist_ok=True)
    with open(tunnels.conf_path("t1", "w1"), "w", encoding="utf-8") as fh:
        fh.write(text)
    return data["tunnels"][0]


def test_нет_такого_конфига_отказ(core, monkeypatch):
    _tunnel(monkeypatch)
    reply = core._test_conf("t1", "..\\..\\x")
    assert not reply["ok"] and "нет конфига" in reply["error"]


def test_проверка_вне_vpn_через_временный_процесс(core, monkeypatch):
    _tunnel(monkeypatch, include=["corp.example"])
    seen = []
    monkeypatch.setattr(probe, "trial_check",
                        lambda link, full, host, dns: seen.append((full, host, dns)) or ("up", "по DNS"))

    reply = core._test_conf("t1", "w1")

    assert reply["ok"] and reply["test"]["result"] == "up"
    assert core.tunnel.trials == ["t1"] and seen == [(False, "corp.example", "10.8.0.1")]
    tests = core._tests_of("t1", ["w1"])
    assert tests["w1"]["result"] == "up" and tests["w1"]["checking"] is False


def test_тот_же_ключ_в_живом_процессе_проверяет_пробер(core, monkeypatch):
    """Второй процесс с тем же ключом увёл бы сервер у живого туннеля."""
    _tunnel(monkeypatch)
    core.tunnel = _Tunnel(twin="t1")
    monkeypatch.setattr(core.prober, "check_one", lambda tid, delay: ("up", "по DNS"))

    assert core._test_conf("t1", "w1")["test"]["result"] == "up"
    assert core.tunnel.trials == []


@pytest.mark.parametrize("already_running", [True, False])
def test_живой_конфиг_не_ждёт_очередь_временных_проб(core, monkeypatch, already_running):
    _tunnel(monkeypatch)
    core.tunnel = _Tunnel(twin="t1" if already_running else None)
    monkeypatch.setattr(core.prober, "check_one", lambda tid, delay: ("up", "по DNS"))
    lock = threading.Lock()
    core._trial_locks["t1"] = lock
    finished = threading.Event()
    queried = threading.Event()
    monkeypatch.setattr(core.tunnel, "side_with_key",
                        lambda key: queried.set() or core.tunnel.twin)
    reply = []

    def check():
        reply.append(core._test_conf("t1", "w1"))
        finished.set()

    with lock:
        worker = threading.Thread(target=check, daemon=True)
        worker.start()
        assert queried.wait(1)
        core.tunnel.twin = "t1"
        ready = finished.wait(2)
    worker.join(2)

    assert ready
    assert reply[0]["test"]["result"] == "up"
    assert core.tunnel.trials == []


def test_запасной_с_ключом_не_везущего_основного_идёт_временным(core, monkeypatch):
    """Пробер мерил бы тот самый процесс, от которого уходим."""
    t = _tunnel(monkeypatch, mode="all")
    core.tunnel = _Tunnel(twin="t1")
    monkeypatch.setattr(probe, "trial_check", lambda link, full, host, dns: ("up", "HTTP 204"))

    assert core._finish_test(t, "w1", alone=True)["result"] == "up"
    assert core.tunnel.trials == ["t1"]


def test_добавленный_в_живой_процесс_проверяется_после_перезапуска(core, monkeypatch):
    """13 октября временный sing-box с тем же ключом шёл рядом с новым
    процессом и уводил у него сервер: тот 15 с не соединялся."""
    t = _tunnel(monkeypatch)
    seen = []
    starts = iter([5.0, 5.0, 9.0])
    monkeypatch.setattr(core, "_side_started", lambda tid: seen.append(tid) or next(starts))
    monkeypatch.setattr(service.time, "sleep", lambda s: None)
    core.tunnel = _Tunnel(twin="t1")
    monkeypatch.setattr(core.prober, "check_one", lambda tid, delay: ("up", f"после {len(seen)}"))

    rec = core._finish_test(t, "w1", swap=5.0)

    assert (rec["result"], rec["answer"]) == ("up", "после 3")
    assert core.tunnel.trials == []


def test_перезапуска_не_дождались_проверка_как_есть(core, monkeypatch):
    t = _tunnel(monkeypatch)
    monkeypatch.setattr(service, "SWAP_WAIT", 0.0)
    monkeypatch.setattr(core, "_side_started", lambda tid: 5.0)
    monkeypatch.setattr(probe, "trial_check", lambda *a: ("up", "по DNS"))

    assert core._finish_test(t, "w1", swap=5.0)["result"] == "up"
    assert core.tunnel.trials == ["t1"]


def _clock(monkeypatch, start=0.0):
    now = [start]

    def sleep(seconds):
        now[0] += seconds

    monkeypatch.setattr(service.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(service.time, "sleep", sleep)
    return now


def _settle_scene(core, monkeypatch, start=5.0, started=1.0, tid="t1"):
    monkeypatch.setattr(service, "SWAP_WAIT", 60.0)
    now = _clock(monkeypatch, start)
    core.tunnel.sides = [types.SimpleNamespace(alive=lambda: True, started=started, tid=tid)]
    asked = []
    monkeypatch.setattr(probe, "trial_check", lambda *a: asked.append(now[0]) or ("up", ""))
    return asked


def test_свежий_процесс_проверка_ждёт_стабилизации(core, monkeypatch):
    _tunnel(monkeypatch, include=["corp.example"])
    asked = _settle_scene(core, monkeypatch)

    assert core._test_conf("t1", "w1")["test"]["result"] == "up"
    assert asked == [1.0 + probe.SIDE_SETTLE]


def test_свежий_соседний_туннель_не_задерживает_проверку(core, monkeypatch):
    _tunnel(monkeypatch, include=["corp.example"])
    asked = _settle_scene(core, monkeypatch, tid="other")

    assert core._test_conf("t1", "w1")["test"]["result"] == "up"
    assert asked == [5.0]


def test_давний_процесс_проверка_не_ждёт(core, monkeypatch):
    _tunnel(monkeypatch, include=["corp.example"])
    asked = _settle_scene(core, monkeypatch, start=probe.SIDE_SETTLE + 2.0)

    assert core._test_conf("t1", "w1")["test"]["result"] == "up"
    assert asked == [probe.SIDE_SETTLE + 2.0]


def test_без_живых_процессов_проверка_не_ждёт(core, monkeypatch):
    _tunnel(monkeypatch, include=["corp.example"])
    asked = _settle_scene(core, monkeypatch)
    core.tunnel.sides = []

    assert core._test_conf("t1", "w1")["test"]["result"] == "up"
    assert asked == [5.0]


def test_запасной_не_ждёт_стабилизации(core, monkeypatch):
    t = _tunnel(monkeypatch, mode="all")
    asked = _settle_scene(core, monkeypatch)

    assert core._finish_test(t, "w1", alone=True)["result"] == "up"
    assert asked == [5.0]


def test_ожидание_стабилизации_под_потолком_перезапуска(core, monkeypatch):
    _tunnel(monkeypatch, include=["corp.example"])
    asked = _settle_scene(core, monkeypatch)
    monkeypatch.setattr(service, "SWAP_WAIT", 0.0)

    assert core._test_conf("t1", "w1")["test"]["result"] == "up"
    assert asked == [5.0]


def test_остановка_пробера_прерывает_ожидание(core, monkeypatch):
    _tunnel(monkeypatch, include=["corp.example"])
    asked = _settle_scene(core, monkeypatch)
    core.prober.stop_event.set()

    assert core._test_conf("t1", "w1")["test"]["result"] == "up"
    assert asked == [5.0]


def _vless(core, monkeypatch):
    profile = {"id": "w1", "name": "w1", "proto": "vless"}
    monkeypatch.setattr(service.subscriptions, "load", lambda: {"profiles": []})
    monkeypatch.setattr(service.subscriptions, "find_profile", lambda subs, name: profile)
    monkeypatch.setattr(service.proxy, "fields", lambda p: {"server": "h", "server_port": 443})
    monkeypatch.setattr(core, "_side_with_profile", lambda p: None)
    return {"id": "t1", "name": "Работа", "mode": "list", "proto": "vless", "include": []}


@pytest.mark.parametrize("tid, asked_at", [("t1", 1.0 + probe.SIDE_SETTLE), ("other", 5.0)])
def test_vless_проверка_ждёт_только_свой_процесс(core, monkeypatch, tid, asked_at):
    t = _vless(core, monkeypatch)
    asked = _settle_scene(core, monkeypatch, tid=tid)

    assert core._finish_test(t, "w1", settle=True)["result"] == "up"
    assert asked == [asked_at]
    assert core.tunnel.trials == ["t1"]


def test_vless_запасной_не_ждёт_стабилизации(core, monkeypatch):
    t = _vless(core, monkeypatch)
    asked = _settle_scene(core, monkeypatch)

    assert core._finish_test(t, "w1", alone=True)["result"] == "up"
    assert asked == [5.0]


def test_ждать_перезапуска_только_живого_процесса_с_этим_конфигом(core, monkeypatch):
    _tunnel(monkeypatch)
    monkeypatch.setattr(core, "_side_started", lambda tid: 7.0)
    assert core._swap_from("t1", "w1") == 7.0
    assert core._swap_from("t1", "w2") == 0.0         # выбран другой — процесс не сменится
    monkeypatch.setattr(core, "_side_started", lambda tid: 0.0)
    assert core._swap_from("t1", "w1") == 0.0         # VPN выключен


def test_нечем_проверить_без_запуска(core, monkeypatch):
    _tunnel(monkeypatch, text=CONF.replace("DNS = 10.8.0.1\n", ""))
    assert core._test_conf("t1", "w1")["test"]["result"] == "none"
    assert core.tunnel.trials == []


def test_процесс_не_поднялся_итог_ошибка(core, monkeypatch):
    _tunnel(monkeypatch)
    core.tunnel = _Tunnel(err="sing-box не запустился")
    test = core._test_conf("t1", "w1")["test"]
    assert (test["result"], test["answer"]) == ("error", "sing-box не запустился")


def test_разные_туннели_проверяются_разом(core, monkeypatch):
    """«Проверить все» без VPN: проверка одного туннеля не ждёт другого."""
    t1 = _tunnel(monkeypatch, include=["corp.example"])
    t2 = {**t1, "id": "t2"}
    os.makedirs(tunnels.conf_dir("t2"), exist_ok=True)
    with open(tunnels.conf_path("t2", "w1"), "w", encoding="utf-8") as fh:
        fh.write(CONF)
    both = threading.Barrier(2, timeout=5)

    def meet(*a):
        both.wait()                     # по очереди вторая сюда не дойдёт
        return "up", ""

    monkeypatch.setattr(probe, "trial_check", meet)
    got = {}
    runs = [threading.Thread(target=lambda t=t: got.update({t["id"]: core._finish_test(t, "w1")}))
            for t in (t1, t2)]
    for r in runs:
        r.start()
    for r in runs:
        r.join(10)

    assert [got[i]["result"] for i in ("t1", "t2")] == ["up", "up"]


def test_очередь_проверок_одного_туннеля_не_переставляется(core, monkeypatch):
    """«Проверить все» идёт списком: следующая проверка ждёт своей очереди,
    а не меряется параллельно и не обгоняет ту, что попросили раньше."""
    _tunnel(monkeypatch)
    for name in ("w2", "w3"):
        with open(tunnels.conf_path("t1", name), "w", encoding="utf-8") as fh:
            fh.write(CONF)
    order = []
    started = threading.Event()
    hold = threading.Event()

    def run(t, name, alone=False, settle=False):
        order.append(name)
        if name == "w2":
            started.set()
            assert hold.wait(5), "очередь отпустила первую проверку сама"
        return "up", ""

    monkeypatch.setattr(core, "_run_test", run)

    assert core._test_conf("t1", "w2", wait=False)["ok"]
    assert started.wait(2)
    for name in ("w1", "w3"):
        assert core._test_conf("t1", name, wait=False)["ok"]

    time.sleep(0.05)
    assert order == ["w2"], "остальные стартуют параллельно с первой"

    hold.set()
    deadline = time.monotonic() + 5
    while "t1" in core._test_workers and time.monotonic() < deadline:
        time.sleep(0.02)

    assert order == ["w2", "w1", "w3"]
    tests = core._tests_of("t1", ["w1", "w2", "w3"])
    assert all(tests[n]["result"] == "up" and tests[n]["checking"] is False
               for n in ("w1", "w2", "w3"))


def test_повторная_проверка_не_скрывает_уже_записанный_итог(core, monkeypatch):
    _tunnel(monkeypatch)
    repeated = []
    done = threading.Event()

    def log(line):
        if line.endswith("проверка w1 («Работа»): up"):
            repeated.append(core._test_conf("t1", "w1", wait=False))
            done.set()

    monkeypatch.setattr(core, "log", log)
    monkeypatch.setattr(core, "_run_test", lambda *_: ("up", ""))

    assert core._test_conf("t1", "w1", wait=False)["ok"]
    assert done.wait(5)

    assert repeated == [{"ok": True}]
    check = core._tests_of("t1", ["w1"])["w1"]
    assert check["result"] == "up" and not check["checking"]


def test_vless_быстрый_результат_виден_пока_другой_профиль_проверяется(core, monkeypatch):
    t = _vless(core, monkeypatch)
    names = ("slow", "fast")
    profiles = [{"id": name, "name": name, "proto": "vless", "fingerprint": name}
                for name in names]
    monkeypatch.setattr(core, "_tunnels", lambda: {"tunnels": [t]})
    monkeypatch.setattr(tunnels, "list_confs", lambda tid, proto: names)
    monkeypatch.setattr(service.subscriptions, "load", lambda: {"profiles": profiles})
    monkeypatch.setattr(service.subscriptions, "find_profile",
                        lambda subs, name: next(p for p in profiles if p["id"] == name))
    slow_started = threading.Event()
    release_slow = threading.Event()
    slow_done = threading.Event()
    fast_done = threading.Event()

    @contextlib.contextmanager
    def trial(tid, profile):
        if profile["id"] == "slow":
            slow_started.set()
            assert release_slow.wait(5)
        yield LINK, ""

    def log(line):
        for name, done in zip(names, (slow_done, fast_done)):
            if line.endswith(f"проверка {name} («Работа»): up"):
                done.set()

    monkeypatch.setattr(core.tunnel, "trial_vless", trial)
    monkeypatch.setattr(probe, "trial_check", lambda *_: ("up", ""))
    core.log = log

    try:
        assert core._test_conf("t1", "slow", wait=False)["ok"]
        assert slow_started.wait(2)
        assert core._test_conf("t1", "fast", wait=False)["ok"]

        assert fast_done.wait(2), "быстрый профиль ждёт медленный"
        checks = core._tests_of("t1", names, "vless")
        assert checks["fast"]["result"] == "up" and not checks["fast"]["checking"]
        assert checks["slow"]["checking"]
    finally:
        release_slow.set()
        assert slow_done.wait(2)
        assert fast_done.wait(2)


def test_живой_конфиг_обходит_запасные_в_очереди(core, monkeypatch):
    """↻ на работающей плитке: запрос не встаёт в хвост за временными пробами
    запасных, которые успели в очередь раньше него."""
    t = _tunnel(monkeypatch)
    for name in ("w2", "w3"):
        with open(tunnels.conf_path("t1", name), "w", encoding="utf-8") as fh:
            fh.write(CONF)
    t["active"] = "w1"
    side = tunnel.Side("t1", "Работа")
    side.proc = types.SimpleNamespace(poll=lambda: None)
    side.started = time.monotonic()
    core.tunnel = tunnel.Tunnel(core.log)
    core.tunnel.sides = [side]
    order = []
    started = threading.Event()
    hold = threading.Event()
    live = threading.Event()

    def run(t, name, alone=False, settle=False):
        order.append(name)
        if name == "w2":
            started.set()
            assert hold.wait(5), "очередь отпустила первую проверку сама"
        if name == "w1":
            live.set()
        return "up", ""

    monkeypatch.setattr(core, "_run_test", run)

    assert core._test_conf("t1", "w2", wait=False)["ok"]
    assert started.wait(2)
    assert core._test_conf("t1", "w3", wait=False)["ok"]
    assert core._test_conf("t1", "w1", wait=False)["ok"]

    assert live.wait(2), "живой конфиг ждёт уже начатую пробу запасного"
    assert order == ["w2", "w1"]

    hold.set()
    deadline = time.monotonic() + 5
    while (("t1" in core._test_workers or core._test_busy)
           and time.monotonic() < deadline):
        time.sleep(0.02)

    assert order == ["w2", "w1", "w3"]


def test_живой_конфиг_не_проверяется_дважды_сразу(core, monkeypatch):
    t = _tunnel(monkeypatch)
    t["active"] = "w1"
    side = tunnel.Side("t1", "Работа")
    side.proc = types.SimpleNamespace(poll=lambda: None)
    side.started = time.monotonic()
    core.tunnel = tunnel.Tunnel(core.log)
    core.tunnel.sides = [side]
    order = []
    started = threading.Event()
    hold = threading.Event()

    def run(t, name, alone=False, settle=False):
        order.append(name)
        started.set()
        assert hold.wait(5), "повторная проверка отпустила первую саму"
        return "up", ""

    monkeypatch.setattr(core, "_run_test", run)

    assert core._test_conf("t1", "w1", wait=False)["ok"]
    assert started.wait(2)
    assert core._tests_of("t1", ["w1"])["w1"]["checking"] is True
    assert core._test_conf("t1", "w1", wait=False)["ok"]
    time.sleep(0.05)
    assert order == ["w1"]

    hold.set()
    deadline = time.monotonic() + 5
    while core._test_busy and time.monotonic() < deadline:
        time.sleep(0.02)

    tests = core._tests_of("t1", ["w1"])
    assert tests["w1"]["result"] == "up" and tests["w1"]["checking"] is False


def test_поставленный_в_очередь_конфиг_остаётся_проверяемым(core, monkeypatch):
    _tunnel(monkeypatch)
    with open(tunnels.conf_path("t1", "w2"), "w", encoding="utf-8") as fh:
        fh.write(CONF)
    started = threading.Event()
    hold = threading.Event()

    def run(t, name, alone=False, settle=False):
        if name == "w1":
            started.set()
            assert hold.wait(5), "очередь отпустила первую проверку сама"
        return "up", ""

    monkeypatch.setattr(core, "_run_test", run)

    assert core._test_conf("t1", "w1", wait=False)["ok"]
    assert started.wait(2)
    assert core._test_conf("t1", "w2", wait=False)["ok"]

    tests = core._tests_of("t1", ["w1", "w2"])
    assert tests["w1"]["checking"] is True
    assert tests["w2"]["checking"] is True and tests["w2"]["result"] is None

    hold.set()
    deadline = time.monotonic() + 5
    while (("t1" in core._test_workers or core._test_busy)
           and time.monotonic() < deadline):
        time.sleep(0.02)

    tests = core._tests_of("t1", ["w1", "w2"])
    assert all(tests[n]["result"] == "up" and tests[n]["checking"] is False
               for n in ("w1", "w2"))


def test_заменённый_файл_прежний_итог_не_показывает(core, monkeypatch):
    _tunnel(monkeypatch)
    monkeypatch.setattr(probe, "trial_check", lambda *a: ("up", "по DNS"))
    core._test_conf("t1", "w1")
    path = tunnels.conf_path("t1", "w1")
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
    assert core._tests_of("t1", ["w1"]) == {}


def test_старая_проверка_не_стирает_новую_после_замены_файла(core, monkeypatch):
    _tunnel(monkeypatch)
    pending = []

    def defer(*, target, args=(), kwargs=None, daemon):
        kwargs = kwargs or {}
        return types.SimpleNamespace(
            start=lambda: pending.append(lambda: target(*args, **kwargs)))

    def check(*args):
        if not pending:
            path = tunnels.conf_path("t1", "w1")
            st = os.stat(path)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
            assert core._test_conf("t1", "w1", wait=False)["ok"]
            return "error", "старый результат"
        return "up", "новый результат"

    monkeypatch.setattr(service.threading, "Thread", defer)
    monkeypatch.setattr(probe, "trial_check", check)

    assert core._test_conf("t1", "w1")["test"]["result"] == "error"
    queued = core._tests_of("t1", ["w1"])["w1"]
    assert queued["checking"] is True and queued["result"] is None

    pending[0]()

    result = core._tests_of("t1", ["w1"])["w1"]
    assert result["result"] == "up"
    assert result["answer"] == "новый результат"
    assert result["checking"] is False


# -------------------------------------------------------------- Tunnel.trial

class _Proc:
    pid = 4242

    def poll(self):
        return None

    def terminate(self):
        self.ended = True

    def wait(self, timeout=None):
        return 0


@pytest.fixture
def routes(monkeypatch):
    """Таблица маршрутов: {префикс: [строки]}; added — что ставили."""
    table, added = {}, []
    monkeypatch.setattr(tunnel.winnet, "routes_for", lambda p: table.get(p, []))
    monkeypatch.setattr(tunnel.winnet, "add_routes", lambda rows: added.extend(rows) or [
        table.setdefault(p, []).append({"NextHop": gw, "InterfaceIndex": idx})
        for p, idx, gw, _ in rows])
    monkeypatch.setattr(tunnel.winnet, "del_route",
                        lambda p, idx: table.pop(p, None))
    monkeypatch.setattr(tunnel.subprocess, "Popen", lambda *a, **k: _Proc())
    monkeypatch.setattr(tunnel, "_port_open", lambda port: True)
    monkeypatch.setattr(os.path, "isfile", lambda p: True)
    return types.SimpleNamespace(table=table, added=added)


def test_при_живом_vpn_временный_маршрут_к_пиру_снимается(routes):
    t = tunnel.Tunnel(lambda line: None)
    t.uplink = (5, "192.168.1.1")
    conf = buildconfig.parse_text(CONF)
    with t.trial("t1", conf) as (link, err):
        assert not err and link["port"]
        assert routes.added == [("198.51.100.7/32", 5, "192.168.1.1", 1)]
        cfg = buildconfig.read_json(os.path.join(paths.RUN, "trial-t1.json"))
        assert cfg["inbounds"][0]["type"] == "http"
        assert cfg["endpoints"][0]["peers"][0]["allowed_ips"] == ["0.0.0.0/0"]
    assert "198.51.100.7/32" not in routes.table
    assert not os.path.exists(os.path.join(paths.RUN, "trial-t1.json"))


def test_чужой_маршрут_к_пиру_не_трогает(routes):
    t = tunnel.Tunnel(lambda line: None)
    t.uplink = (5, "192.168.1.1")
    routes.table["198.51.100.7/32"] = [{"NextHop": "192.168.1.1", "InterfaceIndex": 5}]
    with t.trial("t1", buildconfig.parse_text(CONF)):
        pass
    assert routes.added == [] and routes.table["198.51.100.7/32"]


def test_без_vpn_маршрут_не_нужен(routes):
    t = tunnel.Tunnel(lambda line: None)
    with t.trial("t1", buildconfig.parse_text(CONF)) as (link, err):
        assert not err
    assert routes.added == []


def test_общий_пир_маршрут_снимает_последняя_проверка(routes):
    """Два туннеля с одним сервером: закончившая первой не снимает маршрут
    из-под второй — иначе её пакеты ушли бы в tun."""
    t = tunnel.Tunnel(lambda line: None)
    t.uplink = (5, "192.168.1.1")
    first = t.trial("t1", buildconfig.parse_text(CONF))
    second = t.trial("t2", buildconfig.parse_text(CONF))
    first.__enter__()
    second.__enter__()
    first.__exit__(None, None, None)
    assert "198.51.100.7/32" in routes.table
    second.__exit__(None, None, None)
    assert "198.51.100.7/32" not in routes.table
    assert routes.added == [("198.51.100.7/32", 5, "192.168.1.1", 1)]


def test_журнал_проверки_свой_у_туннеля(routes, monkeypatch):
    """Проверки разных туннелей идут разом: один файл перемешал бы их строки."""
    t = tunnel.Tunnel(lambda line: None)
    opened = []
    real = t.open_log
    monkeypatch.setattr(t, "open_log", lambda prefix: opened.append(prefix) or real(prefix))
    with t.trial("t1", buildconfig.parse_text(CONF)):
        pass
    assert opened == ["trial-t1"]


def test_vless_пробы_одного_туннеля_изолируют_файлы_и_делят_маршрут(routes):
    t = tunnel.Tunnel(lambda line: None)
    t.uplink = (5, "192.168.1.1")
    profile = service.proxy.parse_link(
        "vless://11111111-1111-4111-8111-111111111111@198.51.100.7:443"
        "?security=tls&type=ws&sni=example.com")

    with t.trial_vless("t1", profile) as (first, error):
        assert not error
        with t.trial_vless("t1", profile) as (second, error):
            assert not error
            assert first["port"] != second["port"]
            configs = [buildconfig.read_json(os.path.join(paths.RUN, name))
                       for name in os.listdir(paths.RUN) if name.startswith("trial-t1_")]
            assert {cfg["inbounds"][0]["listen_port"] for cfg in configs} == {
                first["port"], second["port"]}
            logs = paths.log_files("trial-t1")
            for link in (first, second):
                assert sum(path.endswith(f"_{link['username']}.log") for path in logs) == 1
        assert "198.51.100.7/32" in routes.table

    assert routes.added == [("198.51.100.7/32", 5, "192.168.1.1", 1)]
    assert "198.51.100.7/32" not in routes.table
    assert not any(name.startswith("trial-t1_") for name in os.listdir(paths.RUN))
