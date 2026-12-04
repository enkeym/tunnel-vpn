"""Пробер: сетевые проверки идут по событию и не накапливаются.

Сеть и WMI здесь не трогаем — подменяем probe_fast (туннель «поднят»),
probe_slow (висит, пока тест не отпустит), запись status.json и HTTP-клиент.
"""

import json
import threading
import time
import types
import urllib.error
import urllib.request

import pytest

from tunnelvpn import buildconfig, probe


def _wait(cond, timeout=2.0):
    deadline = time.monotonic() + timeout
    while not cond() and time.monotonic() < deadline:
        time.sleep(0.01)
    return cond()


def _run_loop(monkeypatch, net, slow):
    """Цикл пробера с «сетью» net.up вместо WMI и slow вместо сети."""
    monkeypatch.setattr(probe, "FAST_EVERY", 0.01)
    monkeypatch.setattr(probe.Prober, "probe_fast",
                        lambda self: self.set(tun=net["up"], r_low=net["up"]))
    monkeypatch.setattr(probe.Prober, "probe_slow", slow)
    monkeypatch.setattr(probe.Prober, "write_status", lambda self: None)
    p = probe.Prober()
    loop = threading.Thread(target=p.run, daemon=True)
    loop.start()
    return p, loop


@pytest.mark.parametrize("cover, low, high", [
    (["0.0.0.0/2", "64.0.0.0/3", "128.0.0.0/1"], True, True),
    (["0.0.0.0/0"], True, True),
    (["0.0.0.0/1"], True, False),
    ([], False, False),
])
def test_половины_под_tun_и_по_дробным_маршрутам(monkeypatch, cover, low, high):
    """В обход пиров sing-box ставит дробные префиксы: половинки 0.0.0.0/1 нет,
    а туннель поднят — иначе служба считала бы его лежащим."""
    monkeypatch.setattr(probe, "winnet", types.SimpleNamespace(
        default_route=lambda: (18, "192.168.0.1"), tun_index=lambda _ip: 45,
        tun_cover=lambda _i: cover, pids_of=lambda _exe: [], v6_blocked=lambda: True))
    monkeypatch.setattr(probe.Prober, "current_profile", staticmethod(lambda: ""))
    p = probe.Prober()

    p.probe_fast()

    assert (p.snapshot()["r_low"], p.snapshot()["r_high"]) == (low, high)


@pytest.mark.parametrize("out, state", [("direct", "direct"), ("personal-socks", "leak")])
def test_адрес_провайдера_на_запасном_выходе_не_утечка(monkeypatch, tmp_path, out, state):
    real = tmp_path / "real-ip"
    real.write_text("5.6.7.8", encoding="utf-8")
    monkeypatch.setattr(probe.paths, "REAL_IP_FILE", str(real))
    monkeypatch.setattr(probe.Prober, "peer_addrs", lambda self: {})
    monkeypatch.setattr(probe.Prober, "_exit_info", lambda self: {"ip": "5.6.7.8"})
    monkeypatch.setattr(probe.Prober, "main_tag", staticmethod(lambda: "wg-home"))
    p = probe.Prober()
    p.set(out=out)

    p._slow_exit()

    assert p.snapshot()["exit_state"] == state


@pytest.mark.parametrize("out, state", [("block", "blocked"), ("direct", "unknown")])
def test_kill_switch_без_адреса_выхода_закрыт_а_не_неизвестно(monkeypatch, out, state):
    monkeypatch.setattr(probe.Prober, "peer_addrs", lambda self: {})
    monkeypatch.setattr(probe.Prober, "_exit_info", lambda self: {})
    monkeypatch.setattr(probe.Prober, "main_tag", staticmethod(lambda: "wg-home"))
    p = probe.Prober()
    p.set(out=out)

    p._slow_exit()

    assert p.snapshot()["exit_state"] == state


def test_первый_https_через_выход_пишет_фазу_с_длительностью(monkeypatch):
    monkeypatch.setattr(probe.Prober, "peer_addrs",
                        lambda self: {"wg-home": "185.12.4.9"})
    monkeypatch.setattr(probe.Prober, "_exit_info",
                        lambda self: {"ip": "185.12.4.9"})
    monkeypatch.setattr(probe.Prober, "main_tag", staticmethod(lambda: "wg-home"))
    said = []
    p = probe.Prober(log=said.append)

    p._slow_exit()

    [line] = [text for text in said
              if "фаза «первый HTTPS через выход»" in text]
    assert " с · tunnel" in line


def test_основной_за_kill_switch_не_работает():
    p = {"running": True, "mode": "all", "id": "home"}
    st = {"exit_ip": "185.12.4.9", "out": "block", "exit_state": "tunnel"}

    assert probe._check_result(p, {}, st)[0] == "error"


def _stop_loop(p, loop):
    p.stop()
    loop.join(2)
    # Поток проверки не должен пережить снятие подмен monkeypatch.
    _wait(lambda: not p.slow_busy.is_set())


def test_сетевая_проверка_один_раз_на_подъёме_а_не_по_расписанию(monkeypatch):
    net = {"up": True}
    calls = []
    p, loop = _run_loop(monkeypatch, net, lambda self: calls.append(1))
    try:
        assert _wait(lambda: calls)
        time.sleep(0.3)               # десятки кругов — повторов быть не должно
        assert calls == [1]

        # Туннель упал и поднялся — новый подъём меряем заново.
        net["up"] = False
        time.sleep(0.1)
        net["up"] = True
        assert _wait(lambda: len(calls) == 2)
        time.sleep(0.2)
        assert calls == [1, 1]
    finally:
        _stop_loop(p, loop)


def test_remeasure_проверяет_заново_без_видимого_падения(monkeypatch):
    net = {"up": True}
    calls = []
    p, loop = _run_loop(monkeypatch, net, lambda self: calls.append(1))
    try:
        assert _wait(lambda: calls)

        # Переподключение уложилось между кругами — цикл туннель упавшим не видел.
        p.remeasure()
        assert _wait(lambda: len(calls) == 2)
        time.sleep(0.2)
        assert calls == [1, 1]
    finally:
        _stop_loop(p, loop)


def test_remeasure_будит_цикл_не_дожидаясь_круга(monkeypatch):
    """После включения и правки проверка стартовала спустя до FAST_EVERY."""
    net = {"up": True}
    calls = []
    p, loop = _run_loop(monkeypatch, net, lambda self: calls.append(1))
    try:
        assert _wait(lambda: calls)
        monkeypatch.setattr(probe, "FAST_EVERY", 30)
        p.wake()                      # круг уже спит на старом FAST_EVERY
        time.sleep(0.1)

        began = time.monotonic()
        p.remeasure()
        assert _wait(lambda: len(calls) == 2, timeout=1)
        assert time.monotonic() - began < 0.5
    finally:
        _stop_loop(p, loop)
    assert not loop.is_alive()        # stop будит спящий круг


def test_проверка_на_подъёме_при_занятой_идёт_после_её_конца(monkeypatch):
    release = threading.Event()
    calls = []

    def slow(self):
        calls.append(1)
        if len(calls) == 1:
            release.wait(5)

    net = {"up": False}
    p, loop = _run_loop(monkeypatch, net, slow)
    first = threading.Thread(target=p.check_now, daemon=True)
    try:
        first.start()
        assert _wait(lambda: calls)
        # Туннель поднялся, пока шла проверка по запросу: её ответ мерил
        # ещё прежнее состояние, своя проверка не теряется, а ждёт.
        net["up"] = True
        time.sleep(0.2)
        assert calls == [1]

        release.set()
        assert _wait(lambda: len(calls) == 2)
        time.sleep(0.2)
        assert calls == [1, 1]
    finally:
        release.set()
        first.join(2)
        _stop_loop(p, loop)


def test_check_now_при_идущей_проверке_ждёт_её_а_не_запускает_вторую(monkeypatch):
    release = threading.Event()
    calls = []

    def slow(self):
        calls.append(1)
        release.wait(5)

    monkeypatch.setattr(probe.Prober, "probe_slow", slow)
    p = probe.Prober()

    first = threading.Thread(target=p.check_now, daemon=True)
    first.start()
    time.sleep(0.1)
    second = threading.Thread(target=p.check_now, daemon=True)
    second.start()
    time.sleep(0.3)
    # Второй вызов ждёт первую проверку, своей не запускает.
    assert calls == [1] and second.is_alive()

    release.set()
    first.join(2)
    second.join(2)
    assert not second.is_alive() and calls == [1]
    assert not p.slow_busy.is_set()


def test_check_now_без_идущей_проверки_проверяет_сразу(monkeypatch):
    calls = []
    monkeypatch.setattr(probe.Prober, "probe_slow", lambda self: calls.append(1))
    p = probe.Prober()
    p.check_now()
    p.check_now()
    assert calls == [1, 1]


def _plan(monkeypatch, *items):
    """Что проверять — без tunnels.json и собранного конфига."""
    monkeypatch.setattr(probe.Prober, "check_plan", staticmethod(lambda: list(items)))


def _p_work(**over):
    p = {"id": "work", "name": "Работа", "mode": "list", "conf": "",
         "host": "git.corp.example", "dns": "10.0.0.1", "running": True}
    p.update(over)
    return p


def _p_home(**over):
    p = {"id": "home", "name": "Личный", "mode": "all", "conf": "",
         "host": "", "dns": "", "running": True}
    p.update(over)
    return p


def _checks(p):
    return {tid: (c["result"], c["answer"]) for tid, c in p.snapshot()["checks"].items()}


def test_части_probe_slow_идут_параллельно_а_не_складываются(monkeypatch):
    started = []

    def part(name):
        def run(self, *p):
            started.append((name, *(x["id"] for x in p if isinstance(x, dict))))
            time.sleep(0.3)
        return run

    for name in ("_slow_exit", "_slow_v6", "_slow_dns", "_slow_http"):
        monkeypatch.setattr(probe.Prober, name, part(name))
    monkeypatch.setattr(probe.Prober, "probe_fast", lambda self: None)
    _plan(monkeypatch, _p_work(), _p_work(id="work-2", dns=""), _p_home())

    t0 = time.monotonic()
    probe.Prober().probe_slow()

    assert time.monotonic() - t0 < 0.9
    assert sorted(started) == [("_slow_dns", "work"), ("_slow_exit",),
                               ("_slow_http", "work-2"), ("_slow_v6",)]


def test_основной_проверен_раньше_молчащего_рабочего(monkeypatch):
    work_go = threading.Event()
    for name in ("_slow_exit", "_slow_v6"):
        monkeypatch.setattr(probe.Prober, name, lambda self, *a: None)
    monkeypatch.setattr(probe.Prober, "_slow_dns",
                        lambda self, p: work_go.wait(2) and "")
    monkeypatch.setattr(probe.Prober, "probe_fast", lambda self: None)
    _plan(monkeypatch, _p_work(), _p_home())
    p = probe.Prober()
    check = threading.Thread(target=p.check_now, daemon=True)
    check.start()

    assert _wait(lambda: (p.snapshot().get("checks") or {}).get("home", {}).get("seq") == 1)
    s = p.snapshot()
    assert s["check_seq"] == 1
    assert "work" not in s["checks"]

    work_go.set()
    check.join(2)
    s = p.snapshot()
    assert s["checks"]["work"] == {"result": "error", "answer": "", "seq": 1,
                                   "gen": 0, "conf": ""}


def _exit_services(monkeypatch, answers):
    """Сервисы адреса выхода без сети: url → (через сколько, ответ)."""
    def get(url, _timeout, proxy=""):
        wait, text = answers.get(url, (0.0, ""))
        time.sleep(wait)
        return text

    monkeypatch.setattr(probe.Prober, "_get", staticmethod(get))


def test_сервисы_выхода_спрашиваются_разом_а_не_по_очереди(monkeypatch):
    _exit_services(monkeypatch, {
        "https://ipinfo.io/json": (0.3, ""),
        "https://ipwho.is/": (0.3, "429"),
        "https://api.ipify.org": (0.3, ""),
        "https://ifconfig.me/ip": (0.3, "5.6.7.8"),
    })

    t0 = time.monotonic()
    info = probe.Prober()._exit_info()

    assert info == {"ip": "5.6.7.8"}
    assert time.monotonic() - t0 < 0.9


def test_быстрый_голый_адрес_не_перебивает_адрес_со_страной(monkeypatch):
    _exit_services(monkeypatch, {
        "https://ipinfo.io/json": (0.2, '{"ip": "1.2.3.4", "country": "NL"}'),
        "https://api.ipify.org": (0.0, "1.2.3.4"),
    })

    info = probe.Prober()._exit_info()

    assert info == {"ip": "1.2.3.4", "country": "NL"}


def test_ipwho_разбирается_в_поля_ipinfo(monkeypatch):
    _exit_services(monkeypatch, {
        "https://ipwho.is/": (0.0, '{"ip": "1.2.3.4", "country_code": "NL", '
                                   '"city": "Amsterdam", "connection": {"org": "AS1"}}'),
    })

    info = probe.Prober()._exit_info()

    assert info == {"ip": "1.2.3.4", "country": "NL", "city": "Amsterdam", "org": "AS1"}


def _slow_parts(monkeypatch, up=True, dns=None, http=None, **st):
    """Части probe_slow без сети: выход и IPv6 кладут в снимок свою долю
    st, DNS и HTTPS туннеля отвечают из dns/http {id: ответ}. Быстрый опрос
    после них видит туннель поднятым, если up. Возвращает список вопросов."""
    asked = []

    def part(*keys):
        def run(self, *a):
            self.set(**{k: st[k] for k in keys if k in st})
        return run

    def answer(how, table):
        def run(self, p):
            asked.append((how, p["id"]))
            return (table or {}).get(p["id"], "")
        return run

    monkeypatch.setattr(probe.Prober, "_slow_exit",
                        part("exit_ip", "exit_country", "exit_org", "exit_state"))
    monkeypatch.setattr(probe.Prober, "_slow_v6", part("v6_leak"))
    monkeypatch.setattr(probe.Prober, "_slow_dns", answer("dns", dns))
    monkeypatch.setattr(probe.Prober, "_slow_http", answer("http", http))
    monkeypatch.setattr(probe.Prober, "probe_fast",
                        lambda self: self.set(tun=45 if up else None, r_low=up))
    return asked


def _work(**over):
    t = {"id": "work", "name": "Работа", "mode": "list", "include": []}
    t.update(over)
    return t


def _home(**over):
    t = {"id": "home", "name": "Личный", "mode": "all"}
    t.update(over)
    return t


def _tunnels(monkeypatch, *items):
    """tunnels.json с этими туннелями — без записи на диск."""
    data = probe.tunnels.validate({"tunnels": list(items)})
    monkeypatch.setattr(probe.tunnels, "load", lambda: data)


def test_итог_проверки_сети_в_журнале(monkeypatch):
    _slow_parts(monkeypatch, exit_ip="185.1.2.3", exit_country="NL",
                exit_state="tunnel", v6_leak="2a00::1", dns={"work": "10.1.1.1"},
                http={"work-2": "403"})
    _plan(monkeypatch, _p_work(), _p_work(id="work-2", name="Вики", dns=""), _p_home())
    logged = []

    probe.Prober(logged.append).probe_slow()

    [line] = logged
    parts = line.split("; ")
    assert "выход 185.1.2.3 (NL), tunnel" in line
    assert any(x.startswith("«Работа» DNS 10.1.1.1 (") and "HTTPS" not in x for x in parts)
    assert any(x.startswith("«Вики» HTTPS 403 (") for x in parts)
    assert "утечка IPv6 2a00::1" in line


def test_итоги_по_туннелям_и_старые_поля_первого_по_списку(monkeypatch):
    _slow_parts(monkeypatch, exit_ip="185.1.2.3", exit_state="tunnel",
                dns={"work": "10.1.1.1"}, http={"work-2": "403"})
    _plan(monkeypatch, _p_work(), _p_work(id="work-2", dns=""), _p_home())
    p = probe.Prober()

    p.probe_slow()

    assert _checks(p) == {"work": ("up", "10.1.1.1"), "work-2": ("up", "HTTP 403"),
                          "home": ("up", "185.1.2.3")}
    s = p.snapshot()
    assert (s["corp_dns"], s["corp_ip"], s["corp_http"]) == ("10.0.0.1", "10.1.1.1", "")


def test_по_списку_с_dns_проверяется_только_dns(monkeypatch):
    # HTTPS к домену мог бы уйти в соседний туннель: его адрес бывает в «не пускать».
    asked = _slow_parts(monkeypatch, dns={"work": "203.0.113.9"})
    _plan(monkeypatch, _p_work())
    p = probe.Prober()

    p.probe_slow()

    assert asked == [("dns", "work")]
    assert _checks(p) == {"work": ("up", "203.0.113.9")}
    assert p.snapshot()["corp_http"] == ""


def test_по_списку_без_dns_проверяется_только_https(monkeypatch):
    asked = _slow_parts(monkeypatch)
    _plan(monkeypatch, _p_work(dns=""))
    p = probe.Prober()

    p.probe_slow()

    assert asked == [("http", "work")]
    assert _checks(p) == {"work": ("error", "")}


@pytest.mark.parametrize("st", [
    {},
    {"exit_ip": "5.6.7.8", "exit_state": "leak"},
    {"exit_ip": "5.6.7.8", "exit_state": "direct"},
])
def test_основной_без_выхода_с_утечкой_или_напрямую_молчит(monkeypatch, st):
    _slow_parts(monkeypatch, **st)
    _plan(monkeypatch, _p_home())
    p = probe.Prober()

    p.probe_slow()

    assert _checks(p)["home"][0] == "error"


def test_запасной_выход_напрямую_у_основного_молчит(monkeypatch):
    _slow_parts(monkeypatch, exit_ip="185.1.2.3", exit_state="tunnel")
    _plan(monkeypatch, _p_home())
    p = probe.Prober()
    p.set(out=probe.buildconfig.DIRECT_TAG)

    p.probe_slow()

    assert _checks(p)["home"][0] == "error"


def test_не_поднятый_туннель_не_проверяется_и_без_итога(monkeypatch):
    asked = _slow_parts(monkeypatch, exit_ip="185.1.2.3", exit_state="tunnel")
    _plan(monkeypatch, _p_work(running=False), _p_home(running=False))
    logged = []
    p = probe.Prober(logged.append)

    p.probe_slow()

    assert asked == []
    assert _checks(p) == {"work": ("", ""), "home": ("", "")}
    assert "«Работа»" not in logged[0]


def test_итоги_удалённых_туннелей_не_остаются(monkeypatch):
    _slow_parts(monkeypatch, exit_ip="185.1.2.3", exit_state="tunnel")
    _plan(monkeypatch, _p_home())
    p = probe.Prober()
    p.set(checks={"gone": {"result": "up", "answer": "10.0.0.8", "seq": 1}})

    p.probe_slow()

    assert set(p.snapshot()["checks"]) == {"home"}


def test_туннель_опустился_итоги_стираются_номера_остаются(monkeypatch):
    net = {"up": False}
    p, loop = _run_loop(monkeypatch, net, lambda self: None)
    p.set(checks={"work": {"result": "up", "answer": "10.0.0.8", "seq": 3}})

    try:
        assert _wait(lambda: p.snapshot()["checks"]["work"]["result"] == "")
        assert p.snapshot()["checks"]["work"] == {"result": "", "answer": "", "seq": 3}
    finally:
        _stop_loop(p, loop)


def test_опускание_туннеля_меняет_поколение_маршрута(monkeypatch):
    net = {"up": True}
    p, loop = _run_loop(monkeypatch, net, lambda self: None)
    try:
        assert _wait(lambda: p.snapshot().get("r_low"))
        gen = p.route_gen()
        net["up"] = False
        assert _wait(lambda: p.route_gen() != gen)
    finally:
        _stop_loop(p, loop)


def test_туннель_опустился_во_время_проверки_выход_не_tunnel(monkeypatch):
    # 13:52 06.10: проверку начали при живом туннеле, кончили после его
    # остановки — адрес провайдера ушёл в журнал с меткой «tunnel».
    _slow_parts(monkeypatch, up=False, exit_ip="46.242.14.241", exit_state="tunnel")
    _plan(monkeypatch)
    logged = []
    p = probe.Prober(logged.append)

    p.probe_slow()

    assert p.snapshot()["exit_state"] == "unknown"
    assert "выход 46.242.14.241, unknown" in logged[0]


def test_итог_без_dns_и_домена_в_пускать_так_и_пишет(monkeypatch):
    asked = _slow_parts(monkeypatch)
    _plan(monkeypatch, _p_work(host="", dns=""), _p_home())
    logged = []
    p = probe.Prober(logged.append)

    p.probe_slow()

    [line] = logged
    assert "выход не узнал" in line
    assert "«Работа» не проверял (ни DNS в конфиге, ни домена в «пускать»)" in line
    assert "IPv6 без утечки" in line
    assert asked == []
    assert _checks(p)["work"] == ("none", "")


def test_без_домена_в_пускать_конфиг_проверяется_по_dns(monkeypatch):
    # wg0-korolev: «не с чем проверить», хотя его DNS отвечал — конфиг жив.
    asked = _slow_parts(monkeypatch, dns={"work": probe.DNS_NO_ADDR})
    _plan(monkeypatch, _p_work(host=""))
    logged = []
    p = probe.Prober(logged.append)

    p.probe_slow()

    assert asked == [("dns", "work")]
    assert _checks(p) == {"work": ("up", "по DNS")}
    assert "«Работа» DNS отвечает (" in logged[0]


def test_dns_отвечает_а_домена_не_знает_это_правила(monkeypatch):
    # В «пускать» личного конфига вписали рабочий домен: сервер жив, не те правила.
    _slow_parts(monkeypatch, dns={"work": probe.DNS_NO_ADDR})
    _plan(monkeypatch, _p_work())
    logged = []
    p = probe.Prober(logged.append)

    p.probe_slow()

    assert _checks(p) == {"work": ("rules", "git.corp.example")}
    assert p.snapshot()["corp_ip"] == ""
    assert "«Работа» DNS отвечает, но «git.corp.example» не знает (" in logged[0]


class _Resp:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _opener(monkeypatch, *answers):
    """HTTP-клиент отвечает по очереди: исключением или ответом."""
    calls = []

    class _Opener:
        def open(self, req, timeout):
            calls.append(req.get_method())
            a = answers[len(calls) - 1]
            if isinstance(a, Exception):
                raise a
            return a

    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: _Opener())
    return calls


def _http_error(code):
    return urllib.error.HTTPError("https://corp/", code, "", {}, None)


def test_http_code_редирект_и_403_значат_сервер_достижим(monkeypatch):
    for code in (302, 403):
        calls = _opener(monkeypatch, _http_error(code))

        assert probe.Prober._http_code("https://corp/") == str(code)
        assert calls == ["HEAD"]


def test_http_code_потерянная_попытка_повторяется(monkeypatch):
    calls = _opener(monkeypatch, TimeoutError(), _Resp())

    assert probe.Prober._http_code("https://corp/") == "200"
    assert len(calls) == 2


def test_http_code_нет_ответа_после_всех_попыток_пусто(monkeypatch):
    calls = _opener(monkeypatch, *[urllib.error.URLError("down")] * probe.CORP_TRIES)

    assert probe.Prober._http_code("https://corp/") == ""
    assert len(calls) == probe.CORP_TRIES


@pytest.mark.parametrize("plan, name", [
    ([_p_work(), _p_work(id="work-2", host="wiki.corp.example", dns="10.0.0.2")],
     "wiki.corp.example"),
    ([_p_work(id="work-2", host="", dns="10.0.0.2")], probe.DNS_ASK_NAME),
])
def test_tunnel_answer_спрашивает_dns_этого_туннеля(monkeypatch, plan, name):
    asked = []
    _plan(monkeypatch, *plan)
    monkeypatch.setattr(probe, "_dns_via_proxy",
                        lambda link, server, name, **kw: asked.append((link, name, server))
                        or "10.0.0.8")
    links = {"work": {"port": 1}, "work-2": {"port": 2}}

    assert probe.Prober(link=links.get).tunnel_answer("work-2") == "10.0.0.8"
    assert asked == [({"port": 2}, name, "10.0.0.2")]


@pytest.mark.parametrize("tid, plan", [
    ("work", [_p_work(dns="")]),
    ("gone", [_p_work()]),
])
def test_tunnel_answer_не_спрашивает_когда_нечем(monkeypatch, tid, plan):
    _plan(monkeypatch, *plan)
    monkeypatch.setattr(probe, "_dns_via_proxy",
                        lambda *a, **kw: pytest.fail("спросил без DNS"))

    assert probe.Prober(link=lambda tid: {"port": 1}).tunnel_answer(tid) == ""


def test_check_plan_по_tunnels_json_и_собранному_конфигу(monkeypatch, tmp_path):
    _tunnels(monkeypatch,
             _work(include=["198.51.100.7", "*.corp.example", "git.corp.example"]),
             _work(id="work-2", include=["other.example"]),
             _home(include=["home.example"]))
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({
        "outbounds": [{"type": "socks", "tag": "socks-work"},
                      {"type": "socks", "tag": "socks-home"}],
        # dns-home сборка кладёт ради смены основного на лету; основной
        # проверяется выходом, а не DNS.
        "dns": {"servers": [{"tag": "dns", "server": "1.1.1.1"},
                            {"tag": "dns-work", "server": "10.0.0.1"},
                            {"tag": "dns-home", "server": "9.9.9.9"}]}}),
        encoding="utf-8")
    monkeypatch.setattr(probe.paths, "CONFIG_JSON", str(cfg))
    monkeypatch.setattr(probe.tunnels, "active_conf", lambda t: f"{t['id']}.conf")

    plan = probe.Prober.check_plan()

    assert plan == [
        _p_work(),
        _p_work(id="work-2", host="other.example", dns="", running=False),
        _p_home(),
    ]


def test_check_plan_туннель_без_conf_не_работает(monkeypatch, tmp_path):
    """Удалённый на ходу .conf оставляет туннель в собранном конфиге
    заглушкой без процесса: сторож и пробер его не спрашивают."""
    _tunnels(monkeypatch, _work(), _home())
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"outbounds": [{"type": "socks", "tag": "socks-work"},
                                             {"type": "socks", "tag": "socks-home"}]}),
                   encoding="utf-8")
    monkeypatch.setattr(probe.paths, "CONFIG_JSON", str(cfg))
    monkeypatch.setattr(probe.tunnels, "active_conf",
                        lambda t: None if t["id"] == "work" else "home.conf")

    assert [(p["id"], p["running"]) for p in probe.Prober.check_plan()] == [
        ("work", False), ("home", True)]


def test_check_plan_испорченный_tunnels_json_пусто(monkeypatch):
    def broken():
        raise ValueError("tunnels.json не читается")
    monkeypatch.setattr(probe.tunnels, "load", broken)

    assert probe.Prober.check_plan() == []


def test_испорченный_tunnels_json_проверку_не_роняет(monkeypatch):
    def broken():
        raise ValueError("tunnels.json не читается")
    monkeypatch.setattr(probe.tunnels, "load", broken)

    assert probe.Prober.check_plan() == []
    assert probe.Prober.current_profile() == ""


def test_профиль_это_активный_конфиг_основного_туннеля(monkeypatch):
    _tunnels(monkeypatch, _work(active="corp"), _home(active="nl-1"))
    assert probe.Prober.current_profile() == "nl-1"

    _tunnels(monkeypatch, _work(active="corp"))
    assert probe.Prober.current_profile() == ""

    _tunnels(monkeypatch, _work(active="corp"), _home(active="nl-1", enabled=False))
    assert probe.Prober.current_profile() == ""


def test_выключенный_основной_выход_напрямую_а_не_утечка(monkeypatch, tmp_path):
    """Сборка с выключенным основным: out смотрит в direct, тега основного нет —
    адрес провайдера на выходе ожидаем."""
    cfg = {"outbounds": [{"type": "selector", "tag": probe.buildconfig.OUT_TAG,
                          "outbounds": ["socks-work", "socks-home", "direct"],
                          "default": probe.buildconfig.DIRECT_TAG}]}
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(json.dumps(cfg), encoding="utf-8")
    monkeypatch.setattr(probe.paths, "CONFIG_JSON", str(cfg_file))

    assert probe.Prober.main_tag() == ""
    assert _exit(monkeypatch, tmp_path, "5.6.7.8", "5.6.7.8", None) == "direct"


def _exit(monkeypatch, tmp_path, ip, real, main_id):
    """Проверка выхода: сервис отвечает ip, без VPN наш адрес real."""
    real_file = tmp_path / "real_ip"
    real_file.write_text(real, encoding="utf-8")
    monkeypatch.setattr(probe.paths, "REAL_IP_FILE", str(real_file))
    monkeypatch.setattr(probe.Prober, "_exit_info", lambda self: {"ip": ip})
    monkeypatch.setattr(probe.Prober, "peer_addrs", lambda self: {
        "wg-work": "198.51.100.7", "wg-home": "203.0.113.9"})
    monkeypatch.setattr(probe.Prober, "main_tag",
                        staticmethod(lambda: probe.buildconfig.ep_tag(main_id)
                                     if main_id else ""))
    p = probe.Prober()
    p._slow_exit()
    return p.snapshot()["exit_state"]


def test_выход_адресом_сервера_основного_это_туннель(monkeypatch, tmp_path):
    # Одноногий сервер: адрес выхода совпал с адресом пира основного туннеля.
    assert _exit(monkeypatch, tmp_path, "203.0.113.9", "203.0.113.9", "home") == "tunnel"


def test_адрес_сервера_не_основного_туннеля_выходом_не_считается(monkeypatch, tmp_path):
    assert _exit(monkeypatch, tmp_path, "198.51.100.7", "198.51.100.7", "home") == "leak"


@pytest.mark.parametrize("ip", ["203.0.113.9", "5.6.7.8"])
def test_без_основного_туннеля_выход_напрямую_а_не_утечка(monkeypatch, tmp_path, ip):
    # Всё, что не забрал туннель «по списку», без основного идёт напрямую —
    # так задумано: адрес провайдера не «Трафик мимо туннеля».
    assert _exit(monkeypatch, tmp_path, ip, ip, None) == "direct"


def test_dns_через_туннель_молчит_после_провалов(monkeypatch):
    p = probe.Prober()
    monkeypatch.setattr(probe.winnet, "dns_ask_via", lambda *a, **k: (False, ""))
    monkeypatch.setattr(probe, "time", types.SimpleNamespace(
        monotonic=lambda: 100.0 + probe.TUN_DNS_GAP + 1))
    p._dns_ok = 100.0

    p._dns_ask(p.route_gen())

    assert p.tun_dns_dead()


def test_ответ_dns_снимает_молчание(monkeypatch):
    p = probe.Prober()
    monkeypatch.setattr(probe.winnet, "dns_ask_via",
                        lambda *a, **k: (True, "93.184.216.34"))
    monkeypatch.setattr(probe, "time", types.SimpleNamespace(
        monotonic=lambda: 100.0 + probe.TUN_DNS_GAP + 1))
    p._dns_ok = 100.0
    p._dns_said = True

    p._dns_ask(p.route_gen())

    assert not p.tun_dns_dead()
    assert not p._dns_said


def test_dns_через_туннель_спрашивает_существующее_имя(monkeypatch):
    p = probe.Prober()
    asked = []

    def ask(name, *_args, **_kw):
        asked.append(name)
        return True, "93.184.216.34"

    monkeypatch.setattr(probe.winnet, "dns_ask_via", ask)

    p._dns_ask(p.route_gen())

    assert asked == [buildconfig.DNS_PROBE_NAME]
    assert p.tun_dns_fails() == 0


def test_ответ_dns_без_a_записи_это_отказ(monkeypatch):
    p = probe.Prober()
    monkeypatch.setattr(probe.winnet, "dns_ask_via", lambda *a, **k: (True, ""))

    p._dns_ask(p.route_gen())

    assert p.tun_dns_fails() == 1


def test_отказы_dns_считаются_подряд_и_сбрасываются(monkeypatch):
    p = probe.Prober()
    monkeypatch.setattr(probe.winnet, "dns_ask_via", lambda *a, **k: (False, ""))
    p._dns_ask(p.route_gen())
    p._dns_ask(p.route_gen())
    assert p.tun_dns_fails() == 2

    monkeypatch.setattr(probe.winnet, "dns_ask_via",
                        lambda *a, **k: (True, "93.184.216.34"))
    p._dns_ask(p.route_gen())
    assert p.tun_dns_fails() == 0

    monkeypatch.setattr(probe.winnet, "dns_ask_via", lambda *a, **k: (False, ""))
    p._dns_ask(p.route_gen())
    assert p.tun_dns_fails() == 1
    p.set(out="via-t1")
    assert p.tun_dns_fails() == 0


def test_поздний_ответ_dns_старого_поколения_не_считается(monkeypatch):
    p = probe.Prober()
    p._dns_busy = True

    def ask(*a, **k):
        p.new_route()
        return False, ""

    monkeypatch.setattr(probe.winnet, "dns_ask_via", ask)
    monkeypatch.setattr(probe, "time", types.SimpleNamespace(monotonic=lambda: 100.0))

    p._dns_ask(p.route_gen())

    assert not p._dns_busy
    assert p.tun_dns_fails() == 0
    assert not p.tun_dns_dead()


def test_результат_старого_поколения_не_пишется():
    p = probe.Prober()
    gen = p.route_gen()
    p.new_route()

    assert not p.set_if(gen, exit_state="direct")
    assert "exit_state" not in p.snapshot()


def test_смена_выхода_меняет_поколение():
    p = probe.Prober()
    p.set(out="via-t1")
    gen = p.route_gen()
    p.set(out="via-t1")
    assert p.route_gen() == gen
    p.set(out="direct")
    assert p.route_gen() != gen


def test_протухший_результат_просит_свежую_проверку():
    p = probe.Prober()
    gen = p.route_gen()
    p.set(check_gen=gen, check_at=time.monotonic())
    assert not p._net_stale()
    p.set(check_at=time.monotonic() - probe.NET_TTL - 1)
    assert p._net_stale()
    p.set(check_at=time.monotonic())
    p.new_route()
    assert p._net_stale()


def test_сетевой_результат_обновляется_до_истечения_срока():
    p = probe.Prober()
    p.set(check_gen=p.route_gen(),
          check_at=time.monotonic() - probe.NET_REFRESH_AT - 1)

    assert p.net_fresh()
    assert p._net_stale()


def test_границы_обновления_и_срока_годности(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(probe.time, "monotonic", lambda: clock[0])
    p = probe.Prober()
    p.set(check_gen=p.route_gen(), check_at=clock[0])

    clock[0] += probe.NET_REFRESH_AT
    assert p.net_fresh() and p._net_stale()

    clock[0] = 1000.0 + probe.NET_TTL
    assert p.net_fresh()

    clock[0] += 0.001
    assert not p.net_fresh() and p._net_stale()


def test_ожидание_проверки_выходит_по_остановке():
    p = probe.Prober()
    p.slow_busy.set()
    p.stop()
    began = time.monotonic()
    p.check_now(wait=5)
    assert time.monotonic() - began < 1


def test_ответ_выхода_старого_поколения_не_пишется(monkeypatch):
    p = probe.Prober()
    gen = p.route_gen()
    monkeypatch.setattr(p, "_exit_info", lambda: {})
    p.new_route()

    p._slow_exit(gen)

    assert "exit_state" not in p.snapshot()


def test_возврат_выхода_на_туннель_заново_отсчитывает_молчание_dns():
    p = probe.Prober()
    p.st["out"] = "block"
    p._dns_ok = 1.0
    assert p.tun_dns_dead()

    p.set(out="via-t1")

    assert not p.tun_dns_dead()


def test_увод_выхода_не_забывает_молчание_dns():
    p = probe.Prober()
    p.st["out"] = "via-t1"
    p._dns_ok = 1.0

    p.set(out="block")

    assert p.tun_dns_dead()


def test_remeasure_заново_отсчитывает_молчание_dns():
    p = probe.Prober()
    p._dns_ok = 1.0
    assert p.tun_dns_dead()

    p.remeasure()

    assert not p.tun_dns_dead()


@pytest.mark.parametrize("st, up", [
    ({"tun": 45, "r_low": True}, True),
    ({"tun": 45, "r_low": False}, False),
    ({"net_mode": "proxy", "proxy_open": True, "tun": None}, True),
    ({"net_mode": "proxy", "proxy_open": False}, False),
    ({"net_mode": "proxy"}, False),
])
def test_формула_up_по_режиму(st, up):
    assert probe.is_up(st) is up


def _proxy_fast(monkeypatch, open_, port=1090):
    monkeypatch.setattr(probe.Prober, "_net_mode", staticmethod(lambda: "proxy"))
    monkeypatch.setattr(probe.Prober, "current_profile", staticmethod(lambda: ""))
    monkeypatch.setattr(probe, "winnet", types.SimpleNamespace(
        default_route=lambda: (18, "192.168.0.1"), pids_of=lambda _exe: [42],
        v6_blocked=lambda: True))
    return types.SimpleNamespace(port=lambda: port, port_open=lambda _p: open_,
                                 applied=lambda: True)


def test_в_proxy_режиме_поднят_пока_открыт_вход(monkeypatch):
    monkeypatch.setattr(probe, "sysproxy", _proxy_fast(monkeypatch, True))
    p = probe.Prober()

    p.probe_fast()

    s = p.snapshot()
    assert s["net_mode"] == "proxy"
    assert s["proxy"] == "127.0.0.1:1090"
    assert s["proxy_open"] is True
    assert not s["r_low"] and s["tun"] is None
    assert probe.is_up(s)


def test_в_proxy_режиме_закрытый_вход_не_поднят(monkeypatch):
    monkeypatch.setattr(probe, "sysproxy", _proxy_fast(monkeypatch, False))
    p = probe.Prober()

    p.probe_fast()

    assert probe.is_up(p.snapshot()) is False


def test_порт_прокси_спрашивается_не_каждый_круг(monkeypatch):
    calls = []
    fake = _proxy_fast(monkeypatch, True)
    fake.port_open = lambda port: calls.append(port) or True
    monkeypatch.setattr(probe, "sysproxy", fake)
    p = probe.Prober()

    p.probe_fast()
    p.probe_fast()

    assert calls == [1090]
    assert p.snapshot()["proxy_open"] is True


def test_неудачная_проверка_порта_не_кэшируется(monkeypatch):
    calls = []
    answers = [False, True]

    def port_open(port):
        calls.append(port)
        return answers.pop(0)

    fake = _proxy_fast(monkeypatch, True)
    fake.port_open = port_open
    monkeypatch.setattr(probe, "sysproxy", fake)
    p = probe.Prober()

    assert p._proxy_alive() == (1090, False)
    assert p._proxy_alive() == (1090, True)

    assert calls == [1090, 1090]


def test_прокси_другого_пользователя_не_поднят(monkeypatch):
    fake = _proxy_fast(monkeypatch, True)
    fake.applied = lambda: False
    monkeypatch.setattr(probe, "sysproxy", fake)
    p = probe.Prober()

    p.probe_fast()

    assert probe.is_up(p.snapshot()) is False


def test_в_proxy_днс_туннеля_не_спрашивается(monkeypatch):
    asked = []
    monkeypatch.setattr(probe, "FAST_EVERY", 0.01)
    monkeypatch.setattr(probe.Prober, "probe_fast",
                        lambda self: self.set(net_mode="proxy", proxy_open=True))
    monkeypatch.setattr(probe.Prober, "write_status", lambda self: None)
    monkeypatch.setattr(probe.Prober, "_tun_dns", lambda self: asked.append(1))
    p = probe.Prober()
    loop = threading.Thread(target=p.run, daemon=True)
    loop.start()

    assert _wait(lambda: p.snapshot().get("net_mode") == "proxy")
    p.stop()
    loop.join(2)

    assert asked == []


def test_адрес_выхода_в_proxy_спрашивается_через_mixed(monkeypatch):
    seen = []

    def get(url, timeout, proxy=""):
        seen.append(proxy)
        return ""

    p = probe.Prober()
    monkeypatch.setattr(p, "_get", get)
    p.set(net_mode="proxy", proxy="127.0.0.1:1090")

    p._exit_info()

    assert seen and set(seen) == {"127.0.0.1:1090"}


@pytest.mark.parametrize("st, expected", [
    ({}, False),
    ({"net_mode": "proxy", "proxy": "127.0.0.1:1090"}, True),
])
def test_ipv6_проверяется_мимо_прокси_только_в_proxy_режиме(monkeypatch, st, expected):
    seen = []

    def get(url, timeout, proxy="", direct=False):
        seen.append((url, timeout, proxy, direct))
        return ""

    p = probe.Prober()
    monkeypatch.setattr(p, "_get", get)
    p.set(**st)

    p._slow_v6()

    assert seen == [("https://api6.ipify.org", 6, "", expected)]


def test_status_пишет_режим_и_up_по_нему(monkeypatch, tmp_path):
    status = tmp_path / "status.json"
    monkeypatch.setattr(probe.paths, "STATUS_JSON", str(status))
    p = probe.Prober()
    p.set(net_mode="proxy", proxy="127.0.0.1:1090", proxy_open=True,
          tun=None, r_low=False)

    p.write_status()

    data = json.loads(status.read_text(encoding="utf-8"))
    assert data["up"] is True
    assert data["net_mode"] == "proxy"
    assert data["proxy"] == "127.0.0.1:1090"
