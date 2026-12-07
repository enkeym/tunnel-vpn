"""Сторож сети: смена аплинка и упавший sing-box поднимают туннель заново,
мигание сети и команда человека — нет, повторы конечны.

Core без службы: туннель — заглушка, аплинк кладём в снимок пробера руками,
круги сторожа гоняем вызовом _watch_once без ожиданий."""

import inspect
import json
import os
import threading
import types

import pytest

from conftest import SyncThread
from tunnelvpn import buildconfig, killguard, paths, probe, service, tunnel, tunnels

OFFICE = (12, "192.168.19.1")
HOME = (7, "192.168.0.1")
GUARD_TRIES = 3
# Выход через основной туннель home.
HOME_VIA = buildconfig.via_tag("home")


@pytest.fixture(autouse=True)
def _paths_file(monkeypatch, tmp_path):
    """Статистика адресов — во временную папку, не в настоящий state."""
    path = tmp_path / "paths.json"
    monkeypatch.setattr(service, "PATHS_FILE", str(path))
    return path


@pytest.fixture(autouse=True)
def _dns_file(monkeypatch, tmp_path):
    """Отметка отказа DoH — своя на тест: иначе TCP остался бы соседям."""
    path = tmp_path / "dns-fallback"
    monkeypatch.setattr(service.paths, "DNS_FALLBACK", str(path))
    return path


def _timeout(addr, tag="wg-home"):
    return (f"+0300 2026-10-05 09:59:57 ERROR [2478390845 15.1s] connection: open "
            f"connection to {addr} using outbound/wireguard[{tag}]: "
            f"context deadline exceeded\n")


def _vless_timeout(addr):
    return (f"+0300 2026-11-18 09:16:23 ERROR [2343778703 5.0s] connection: open "
            f"connection to {addr} using outbound/vless[vless-out]: "
            f"dial tcp 157.228.74.184:41559: i/o timeout\n")


class _Proc:
    returncode = 1

    def poll(self):
        return self.returncode


class _Alive:
    returncode = None

    def poll(self):
        return None


class _Tunnel:
    # Как у настоящего: основной — по main_id.
    main = tunnel.Tunnel.main

    def __init__(self, prober):
        self.prober = prober
        self.uplink = OFFICE
        self.proc = None
        self.log_start = None
        self.fail = False
        self.starts = 0
        self.work = tunnel.Side("work", "Работа")
        self.home = tunnel.Side("home", "Личный")
        self.sides = [self.work, self.home]
        self.main_id = "home"
        for side in self.sides:
            side.proc = _Alive()
        self.out = HOME_VIA
        self.outs = []           # переключения выхода по порядку
        self.restarts = []       # id перезапущенных туннелей
        self.side_fail = ""
        self.delay_ms = None     # что ответит проверка через основной
        self.kill_switch = False  # что away() прочла бы из tunnels.json
        self.mends = 0           # сверок маршрутов к пирам
        self.cancel = threading.Event()

    def start(self, _profile):
        self.starts += 1
        if self.fail:
            return "не поднялся"
        s = self.prober.snapshot()
        self.uplink = (s["iface"], s["gw"])
        return ""

    def stop(self):
        self.uplink = None

    def restart_side(self, side):
        self.restarts.append(side.tid)
        if self.side_fail:
            side.proc = None
            return self.side_fail
        side.proc = _Alive()
        return ""

    def mend_peer_routes(self):
        self.mends += 1
        return []

    def out_now(self, deadline=None):
        return self.out

    def set_out(self, tag, deadline=None):
        self.out = tag
        self.outs.append(tag)
        return True

    def away(self):
        return buildconfig.BLOCK_TAG if self.kill_switch else buildconfig.DIRECT_TAG

    def delay(self, _tag, timeout_ms=3000, deadline=None):
        return self.delay_ms


def _core(monkeypatch):
    core = service.Core.__new__(service.Core)
    core.lock = threading.Lock()
    core.busy = ""
    core.last_error = ""
    core.log_lock = threading.Lock()
    core._paths, core._ip_names = {}, {}
    core._log_at, core._side_after, core._side_noted = {}, {}, {}
    core._side_said = set()
    core._dns_said = set()
    core._long_hits, core._conn_tid, core._long_said = (), {}, set()
    core._tests_lock, core._trial_locks = threading.Lock(), {}
    core._test_queues, core._test_workers = {}, {}
    core._test_busy = set()
    monkeypatch.setattr(core, "_test_active", lambda *args, **kwargs: None)
    core.prober = probe.Prober()
    core.tunnel = _Tunnel(core.prober)
    core.logged = []
    monkeypatch.setattr(core, "log", core.logged.append)
    # Запасных конфигов нет: иначе сторож читал бы tunnels.json других тестов.
    monkeypatch.setattr(core, "_spares", lambda tid, *a, **k: (None, []))
    monkeypatch.setattr(core, "_any_conf", lambda enabled_only=False: True)
    # Автоподключение выключено, пока тест не скажет иначе: не флаг этой машины.
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: False))
    monkeypatch.setattr(core.prober, "probe_fast", lambda: None)
    monkeypatch.setattr(probe.Prober, "current_profile", staticmethod(lambda: "p"))
    monkeypatch.setattr(service, "RECONNECT_GAP", 0.0)
    def route():
        st = core.prober.snapshot()
        gw = st["gw"]
        state = service.winnet.ROUTE_OK if gw else service.winnet.ROUTE_NONE
        return state, st["iface"], gw
    monkeypatch.setattr(service.winnet, "default_route",
                        lambda: route()[1:])
    monkeypatch.setattr(service.winnet, "route_status", route)
    monkeypatch.setattr(service.winnet, "iface_addrs", lambda _idx: ["192.168.0.10"])
    # Новая сеть пропускает трафик, пока тест не скажет иначе: без сокетов наружу.
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: True)
    _net(core, OFFICE)
    return core


def _sing_log(core, tmp_path, old=""):
    """Журнал основного sing-box: old — строки прошлого запуска до начала текущего."""
    path = tmp_path / "vpn.log"
    path.write_bytes(old.encode())
    core.tunnel.log_start = (str(path), len(old.encode()))
    return path


def _side_log(core, tmp_path, tid="home", old=""):
    """Журнал процесса туннеля: таймауты туннеля теперь там."""
    side = next(s for s in core.tunnel.sides if s.tid == tid)
    path = tmp_path / f"{tid}.log"
    path.write_bytes(old.encode())
    side.log_start = (str(path), len(old.encode()))
    return path


def _append(path, *lines):
    with open(path, "a", encoding="utf-8") as fh:
        fh.writelines(lines)


def _net(core, uplink):
    core.prober.set(iface=uplink[0], gw=uplink[1])


def _rounds(core, n, state=(None, 0, 0.0)):
    for _ in range(n):
        state = core._watch_once(*state)
    return state


def test_новая_сеть_после_устойчивых_кругов_переподключает(monkeypatch):
    core = _core(monkeypatch)
    _net(core, HOME)

    state = _rounds(core, service.UPLINK_SETTLE - 1)
    assert core.tunnel.starts == 0

    _rounds(core, 1, state)
    assert core.tunnel.starts == 1
    assert core.tunnel.uplink == HOME
    assert core.busy == ""
    # Ответы корпа и адрес выхода мерили старую сеть — нужна новая проверка.
    assert core.prober._remeasure.is_set()


def test_сеть_без_трафика_не_переподключает_пока_не_оживёт(monkeypatch):
    """14 октября в 15:17 сторож перешёл на Ethernet без сети и уронил VPN через Wi-Fi."""
    core = _core(monkeypatch)
    ready = {HOME[0]: False}
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda idx: ready[idx])
    _net(core, HOME)

    state = _rounds(core, service.UPLINK_SETTLE * 3)

    assert core.tunnel.starts == 0
    assert core.tunnel.uplink == OFFICE
    # Одна строка, а не каждый круг.
    assert sum("не пропускает трафик" in line for line in core.logged) == 1

    ready[HOME[0]] = True
    _rounds(core, 1, state)

    assert core.tunnel.starts == 1
    assert core.tunnel.uplink == HOME


def test_сеть_без_трафика_пропала_счёт_кругов_снова(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda idx: idx != HOME[0])
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE + 1)

    _net(core, OFFICE)
    state = _rounds(core, 1, state)

    assert state[:2] == (None, 0)
    assert any("так и не пропустив трафик" in line for line in core.logged)
    assert core.tunnel.starts == 0


def test_неудачное_переподключение_проверку_не_просит(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.fail = True
    core.tunnel.proc = _Proc()

    _rounds(core, 1)

    assert not core.prober._remeasure.is_set()


def test_мигание_сети_не_переподключает(monkeypatch):
    core = _core(monkeypatch)

    state = (None, 0, 0.0)
    for _ in range(5):
        _net(core, HOME)
        state = _rounds(core, service.UPLINK_SETTLE - 1, state)
        _net(core, OFFICE)
        state = _rounds(core, 1, state)

    assert core.tunnel.starts == 0


def test_пропавший_шлюз_не_переподключает(monkeypatch):
    core = _core(monkeypatch)
    core.prober.set(iface=None, gw="")

    _rounds(core, service.UPLINK_SETTLE * 3)

    assert core.tunnel.starts == 0


@pytest.mark.parametrize("back, starts", [(HOME, 1), (OFFICE, 0)])
def test_сеть_пропала_и_вернулась(monkeypatch, back, starts):
    """Вернулась другой — переподключаемся после устойчивых кругов, как при
    прямой смене; вернулась та же и основной отвечает — туннель не трогаем."""
    core = _core(monkeypatch)
    core.tunnel.delay_ms = 120
    core.prober.set(iface=None, gw="")
    state = _rounds(core, service.UPLINK_SETTLE * 2)

    _net(core, back)
    _rounds(core, service.UPLINK_SETTLE, state)

    assert core.tunnel.starts == starts
    assert core.tunnel.uplink == back


def test_сам_упавший_sing_box_поднимается_заново(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.proc = _Proc()

    _rounds(core, 1)

    assert core.tunnel.starts == 1


def test_маршруты_к_пирам_сверяются_каждый_круг(monkeypatch):
    core = _core(monkeypatch)

    _rounds(core, 3)

    assert core.tunnel.mends == 3


def test_на_новой_сети_и_без_шлюза_маршруты_не_сверяются(monkeypatch):
    """Ставить пира через старый шлюз бессмысленно: маршруты поставит переподключение."""
    core = _core(monkeypatch)
    _net(core, HOME)
    _rounds(core, service.UPLINK_SETTLE - 1)
    core.prober.set(iface=None, gw="")
    _rounds(core, 2)

    assert core.tunnel.mends == 0


def test_выключенный_туннель_не_трогаем(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    core.tunnel.proc = _Proc()
    _net(core, HOME)

    _rounds(core, service.UPLINK_SETTLE * 3)

    assert core.tunnel.starts == 0


def test_повторы_после_неудачи_конечны(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.fail = True
    _net(core, HOME)

    _rounds(core, service.UPLINK_SETTLE + service.RECONNECT_TRIES * 3)

    assert core.tunnel.starts == 1 + service.RECONNECT_TRIES
    assert core._retry_left == 0


def test_повторы_ждут_рабочую_сеть(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    core._retry_left = service.RECONNECT_TRIES
    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: (None, ""))

    state = _rounds(core, service.RECONNECT_TRIES + 1)

    assert core.tunnel.starts == 0
    assert core._retry_left == service.RECONNECT_TRIES

    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: False)
    state = _rounds(core, service.RECONNECT_TRIES + 1, state)

    assert core.tunnel.starts == 0
    assert core._retry_left == service.RECONNECT_TRIES

    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: True)
    _rounds(core, 2, state)

    assert core.tunnel.starts == 1
    assert core.tunnel.uplink == HOME
    assert core._retry_left == 0


def test_поднялся_на_повторе_повторы_прекращаются(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.fail = True
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE)
    assert core.tunnel.starts == 1

    core.tunnel.fail = False
    _rounds(core, service.RECONNECT_TRIES * 3, state)

    assert core.tunnel.starts == 2
    assert core.tunnel.uplink == HOME
    assert core._retry_left == 0


def test_guarded_reconnect_keeps_filters_through_failure(monkeypatch, wfp):
    core = _core(monkeypatch)
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "exclude_apps": []}]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.11"])
    killguard.apply(data, 42)
    before = list(wfp.rules)
    assert before

    core.tunnel.fail = True
    _net(core, HOME)
    _rounds(core, service.UPLINK_SETTLE + service.RECONNECT_TRIES * 3)

    assert core.tunnel.starts >= 1 + service.RECONNECT_TRIES
    assert core.tunnel.uplink is None
    assert wfp.rules == before


def test_guarded_retry_recovers_on_same_uplink(monkeypatch):
    core = _core(monkeypatch)
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "active": "", "exclude_apps": []}]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    core.tunnel.uplink = None
    core._retry_left = service.RECONNECT_TRIES
    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: False)
    monkeypatch.setattr(service.winnet, "iface_addrs", lambda _idx: [])

    state = _rounds(core, 2)
    assert core.tunnel.starts == 0
    assert core._retry_left == service.RECONNECT_TRIES

    monkeypatch.setattr(service.winnet, "iface_addrs", lambda _idx: ["192.168.0.10"])
    core.tunnel.fail = True
    state = _rounds(core, 1, state)
    assert core.tunnel.starts == 1
    assert core._retry_left == service.RECONNECT_TRIES - 1

    core.tunnel.fail = False
    _rounds(core, 1, state)
    assert core.tunnel.starts == 2
    assert core.tunnel.uplink == HOME
    assert core._retry_left == 0


def test_guarded_watch_recovers_on_changed_uplink(monkeypatch, wfp):
    core = _core(monkeypatch)
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "active": "", "exclude_apps": []}]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    killguard.apply(data, 42)
    before = list(wfp.rules)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: False)
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])

    _net(core, (HOME[0], ""))
    state = _rounds(core, service.UPLINK_SETTLE + 1)
    assert core.tunnel.starts == 0
    assert core.tunnel.uplink == OFFICE

    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE - 1, state)
    assert core.tunnel.starts == 0

    _rounds(core, 1, state)
    assert core.tunnel.starts == 1
    assert core.tunnel.uplink == HOME
    assert wfp.rules == before


def test_unguarded_retry_respects_tcp_readiness(monkeypatch):
    core = _core(monkeypatch)
    data = {"kill_switch": False, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "active": "", "exclude_apps": []}]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    core.tunnel.uplink = None
    core._retry_left = service.RECONNECT_TRIES
    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])
    ready = {HOME[0]: False}
    monkeypatch.setattr(service.winnet, "passes_traffic",
                        lambda idx: ready[idx])

    state = _rounds(core, 2)
    assert core.tunnel.starts == 0
    assert core._retry_left == service.RECONNECT_TRIES

    ready[HOME[0]] = True
    _rounds(core, 1, state)
    assert core.tunnel.starts == 1
    assert core.tunnel.uplink == HOME
    assert core._retry_left == service.RECONNECT_TRIES - 1


def test_stop_cancels_guarded_retry(monkeypatch):
    core = _core(monkeypatch)
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "active": "", "exclude_apps": []}]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    core.tunnel.uplink = None
    core._retry_left = service.RECONNECT_TRIES
    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: False)
    monkeypatch.setattr(service.winnet, "iface_addrs", lambda _idx: [])

    state = _rounds(core, 2)
    assert core.tunnel.starts == 0
    assert core._retry_left == service.RECONNECT_TRIES

    assert core._do_stop() == {"ok": True}
    assert core._retry_left == 0

    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])
    _rounds(core, service.RECONNECT_TRIES * 3, state)
    assert core.tunnel.starts == 0
    assert core.tunnel.uplink is None
    assert core._retry_left == 0


@pytest.mark.parametrize("mode", ["ready", "stop", "race"])
def test_guarded_retry_rejects_stale_generation(monkeypatch, mode):
    core = _core(monkeypatch)
    data = _mains_data()
    data["kill_switch"] = True
    switched = _failover_env(core, monkeypatch, data)
    core.tunnel.uplink = None
    core._retry_left = service.RECONNECT_TRIES
    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: False)
    core.tunnel.fail = True
    replaced, stopped, started = [], [], []
    stop = None

    if mode == "ready":
        def ready(_idx):
            if not replaced:
                replaced.append(core._do_start(retries=1))
            return ["192.168.0.10"]
        monkeypatch.setattr(service.winnet, "iface_addrs", ready)
    elif mode == "stop":
        core._retry_left = 1
        monkeypatch.setattr(service.winnet, "iface_addrs",
                            lambda _idx: ["192.168.0.10"])
        stop = threading.Thread(target=lambda: stopped.append(core._do_stop()),
                                daemon=True)
        real_stop = core.tunnel.stop

        def stop_and_replace():
            if not started:
                started.append(True)
                stop.start()
                assert core.tunnel.cancel.wait(5)
            return real_stop()

        monkeypatch.setattr(core.tunnel, "stop", stop_and_replace)
    else:
        monkeypatch.setattr(service.winnet, "iface_addrs",
                            lambda _idx: ["192.168.0.10"])
        triggered = []

        class RacyLock:
            def __init__(self, real):
                self.real = real

            def locked(self):
                return self.real.locked()

            def acquire(self, *args, **kwargs):
                if not triggered:
                    triggered.append(True)
                    replaced.append(core._do_start(retries=1))
                return self.real.acquire(*args, **kwargs)

            def release(self):
                self.real.release()

            def __enter__(self):
                self.acquire()
                return self

            def __exit__(self, *exc):
                self.real.release()

        reads = []

        class RacyCore(service.Core):
            def __getattribute__(self, name):
                if name == "_retry_left" and not triggered:
                    reads.append(True)
                    lock = object.__getattribute__(self, "lock")
                    if len(reads) > 1 and not lock.locked():
                        triggered.append(True)
                        replaced.append(object.__getattribute__(
                            self, "_do_start")(retries=1))
                return super().__getattribute__(name)

        core.__class__ = RacyCore
        core.lock = RacyLock(core.lock)

    _rounds(core, 1)
    if stop is not None:
        stop.join(5)

    assert core.tunnel.starts == 1
    assert core.tunnel.uplink is None
    assert switched == []
    assert core._main_tried == frozenset()
    if mode in ("ready", "race"):
        assert replaced == [{"ok": False, "error": "не поднялся"}]
        assert core._retry_left == 1
    else:
        assert stopped == [{"ok": True}]
        assert core._retry_left == 0


@pytest.mark.parametrize("mode", ["base", "busy", "stale", "stop"])
def test_guarded_recovery_continues_after_retry_budget(monkeypatch, wfp, mode):
    core = _core(monkeypatch)
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service, "RECONNECT_GAP", 10.0)
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "active": "", "exclude_apps": []}]}
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": ["c"])
    killguard.apply(data, 42)
    before = list(wfp.rules)
    core.tunnel.uplink = None
    core._retry_left = service.RECONNECT_TRIES
    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: False)
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])
    core.tunnel.fail = True

    def failover(verify=False, locked=False):
        core._human += 1
        if mode == "stale":
            core._retry_left = 3
        else:
            core._retry_left = 0
            core.tunnel.cancel.set()
        return None

    if mode in ("stale", "stop"):
        monkeypatch.setattr(core, "_failover_main", failover)

    state = (None, 0, 0.0)
    if mode == "busy":
        core.lock.acquire()
        try:
            state = core._watch_once(*state)
        finally:
            core.lock.release()
        assert core.tunnel.starts == 0
        assert core._retry_left == service.RECONNECT_TRIES

    state = core._watch_once(*state)
    assert core.tunnel.starts == 1
    assert state[2] == clock[0] + service.RECONNECT_GAP

    clock[0] = state[2]
    state = core._watch_once(*state)
    assert core.tunnel.starts == service.RECONNECT_TRIES
    assert core.tunnel.uplink is None
    assert data["tunnels"][0]["enabled"] is True
    assert wfp.rules == before
    assert core._guard_on()

    if mode == "stale":
        assert core._retry_left == 3
        return

    if mode == "stop":
        assert core._retry_left == 0
        started = core.tunnel.starts
        _rounds(core, 2, (state[0], state[1], state[2] + service.RECONNECT_GAP))
        assert core.tunnel.starts == started
        assert core.tunnel.uplink is None
        assert core._retry_left == 0
        return

    assert core._retry_left
    assert state[2] == clock[0] + service.RECONNECT_GAP

    started = core.tunnel.starts
    state = core._watch_once(*state)
    assert core.tunnel.starts == started

    clock[0] = state[2]
    core.tunnel.fail = False
    state = core._watch_once(*state)
    assert core.tunnel.starts == started + 1
    assert core.tunnel.uplink == HOME
    assert core._retry_left == 0
    assert data["tunnels"][0]["enabled"] is True
    assert wfp.rules == before
    assert core._guard_on()


def test_запасные_перебираются_после_ошибки_применения(monkeypatch):
    core = _core(monkeypatch)
    t = {"id": "home", "name": "Личный", "active": "old", "proto": "wg"}
    monkeypatch.setattr(core, "_spares", lambda tid, *a, **k: (t, ["bad", "good"]))
    monkeypatch.setattr(core, "_finish_test",
                        lambda *args, **kwargs: {"result": "up"})
    attempted = []

    def take(target, name):
        attempted.append(name)
        return {"ok": name == "good", "retry": name != "good"}

    monkeypatch.setattr(core, "_take_spare", take)

    assert core._fallback(core.tunnel.home)
    assert attempted == ["bad", "good"]


@pytest.mark.parametrize("ready_at", [0.0, 10.0, None])
def test_готовность_проверяется_сразу_без_ожидания_соседнего(
        monkeypatch, ready_at):
    core = _core(monkeypatch)
    clock = [100.0]
    core.tunnel.home.started = clock[0]
    core.tunnel.work.started = clock[0] + 10
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])

    def wait(seconds):
        clock[0] += seconds
        return False

    monkeypatch.setattr(service.time, "sleep", wait)
    monkeypatch.setattr(core.tunnel.cancel, "wait", wait)
    monkeypatch.setattr(core.tunnel, "delay",
                        lambda tag, timeout_ms=3000, deadline=None:
                        25 if ready_at is not None
                        and clock[0] >= 100 + ready_at else None)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)

    assert core._spare_works("home") is (ready_at is not None)
    assert clock[0] - 100 == (probe.SIDE_SETTLE if ready_at is None else ready_at)


def test_отмена_во_время_ожидания_готовности_не_переключает_выход(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.home.started = service.time.monotonic()
    core.tunnel.out = buildconfig.BLOCK_TAG

    def cancel(seconds):
        core.tunnel.cancel.set()
        return True

    monkeypatch.setattr(core.tunnel.cancel, "wait", cancel)
    monkeypatch.setattr(service.time, "sleep", cancel)

    assert not core._spare_works("home")
    assert core.tunnel.outs == []


def test_повторные_отказы_dns_ускоряют_обнаружение(monkeypatch):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "TUN_DNS_EVERY", 100.0)
    monkeypatch.setattr(core.prober, "check_now", lambda **kwargs: None)
    core.prober._dns_ok = probe.time.monotonic()
    core.prober._dns_fails = service.DNS_FAIL_HITS

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    assert core._confirm_ask
    core.prober.set(check_seq=1, check_gen=core.prober.route_gen(),
                    check_at=clock[0], exit_ip="", exit_state="unknown")
    clock[0] += service.SILENT_FAST
    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    clock[0] += service.SILENT_FAST
    assert core._silent_main(core.tunnel.home, HOME_VIA)
    assert any("не отвечает" in line for line in core.logged)


def test_guarded_unknown_exit_with_healthy_main_does_not_restart(monkeypatch, wfp):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "TUN_DNS_EVERY", 100.0)
    monkeypatch.setattr(core.prober, "check_now", lambda **kwargs: None)
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "active": "", "exclude_apps": []}]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    killguard.apply(data, 42)
    before = list(wfp.rules)
    core.tunnel.kill_switch = True
    core.tunnel.out = HOME_VIA
    core.prober._dns_ok = clock[0]
    core.prober._dns_fails = service.DNS_FAIL_HITS
    core.prober.set(check_seq=1, check_gen=core.prober.route_gen(),
                    check_at=clock[0], exit_ip="", exit_state="unknown")
    delays = []

    def delay(tag, timeout_ms=3000, deadline=None):
        delays.append(tag)
        return 120

    monkeypatch.setattr(core.tunnel, "delay", delay)
    fallen = []
    monkeypatch.setattr(core, "_fallback",
                        lambda side: (fallen.append(side.tid), True)[1])

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    clock[0] += service.SILENT_FAST
    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    clock[0] += service.SILENT_FAST
    assert not core._silent_main(core.tunnel.home, HOME_VIA)

    assert delays == [HOME_VIA]
    st = core.prober.snapshot()
    assert st["exit_ip"] == ""
    assert st["exit_state"] == "unknown"
    assert core.tunnel.outs == []
    assert core.tunnel.restarts == []
    assert wfp.rules == before

    clock[0] += service.SILENT_FAST
    core._mind_sides([], [])
    assert fallen == []
    assert core.tunnel.outs == []
    assert core.tunnel.restarts == []
    assert core.prober.snapshot()["out"] == HOME_VIA
    assert wfp.rules == before


def test_guarded_unhealthy_main_still_recovers(monkeypatch, wfp):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "TUN_DNS_EVERY", 100.0)
    monkeypatch.setattr(core.prober, "check_now", lambda **kwargs: None)
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "active": "", "exclude_apps": []}]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    killguard.apply(data, 42)
    before = list(wfp.rules)
    core.tunnel.kill_switch = True
    core.tunnel.out = HOME_VIA
    core.prober.set(out=HOME_VIA)
    core.prober._dns_ok = clock[0]
    core.prober._dns_fails = service.DNS_FAIL_HITS
    core.prober.set(check_seq=1, check_gen=core.prober.route_gen(),
                    check_at=clock[0], exit_ip="", exit_state="unknown")
    delays = []

    def delay(tag, timeout_ms=3000, deadline=None):
        delays.append(tag)
        return None

    monkeypatch.setattr(core.tunnel, "delay", delay)

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    clock[0] = 1000.0 + service.SILENT_FAST - 0.001
    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    assert delays == []
    assert core.tunnel.outs == []
    assert core.tunnel.restarts == []

    clock[0] = 1000.0 + service.SILENT_FAST
    assert core._silent_main(core.tunnel.home, HOME_VIA)
    core._mind_sides([], [])

    assert delays == [HOME_VIA, HOME_VIA]
    assert core.tunnel.outs == [buildconfig.BLOCK_TAG]
    assert core.tunnel.restarts == ["home"]
    assert core.prober.snapshot()["out"] == buildconfig.BLOCK_TAG
    st = core.prober.snapshot()
    assert st["exit_ip"] == ""
    assert st["exit_state"] == "unknown"
    assert wfp.rules == before
    assert core._guard_on()


def test_идущая_проверка_выхода_откладывает_увод_по_dns(monkeypatch):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(core.prober, "check_now", lambda **kwargs: None)
    core.prober._dns_ok = clock[0]
    core.prober._dns_fails = service.DNS_FAIL_HITS
    core.prober.slow_busy.set()

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    clock[0] += service.SILENT_FAST * 2
    assert clock[0] - core.prober._dns_ok < probe.TUN_DNS_GAP
    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    assert core._confirm_ask


def test_дошедшая_проверка_выхода_отменяет_увод_по_dns(monkeypatch):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service.threading, "Thread", SyncThread)
    asked = []
    monkeypatch.setattr(core.prober, "check_now",
                        lambda **kwargs: asked.append(kwargs))
    core.prober._dns_ok = clock[0]
    core.prober._dns_fails = service.DNS_FAIL_HITS
    core.prober.set(check_seq=1, check_gen=core.prober.route_gen(),
                    check_at=1000.0, exit_ip="203.0.113.9",
                    exit_state="tunnel")

    assert not core._silent_main(core.tunnel.home, HOME_VIA)

    assert asked == [{"wait": 0}]
    assert core._silent_at == 0.0
    assert core._confirm_ask == 0.0
    assert any("проверка выхода дошла" in line for line in core.logged)


def test_проверка_выхода_не_перезапрашивается_до_итога(monkeypatch):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service.threading, "Thread", SyncThread)
    asked = []
    monkeypatch.setattr(core.prober, "check_now",
                        lambda **kwargs: asked.append(kwargs))
    core.prober._dns_ok = clock[0]
    core.prober._dns_fails = service.DNS_FAIL_HITS

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    first = core._confirm_ask
    clock[0] += 2.0
    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    assert core._confirm_ask == first
    assert asked == [{"wait": 0}]

    core.prober.set(check_gen=core.prober.route_gen(), check_at=first + 1,
                    exit_ip="203.0.113.9", exit_state="tunnel")
    clock[0] += 1.0
    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    assert core._confirm_ask == 0.0
    assert any("проверка выхода дошла" in line for line in core.logged)


def test_проверка_выхода_чужого_маршрута_не_подтверждает(monkeypatch):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service.threading, "Thread", SyncThread)
    asked = []
    monkeypatch.setattr(core.prober, "check_now",
                        lambda **kwargs: asked.append(kwargs))
    core.prober._dns_ok = clock[0]
    core.prober._dns_fails = service.DNS_FAIL_HITS

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    core.prober.set(check_gen=core.prober.route_gen(), check_at=1001.0,
                    exit_ip="203.0.113.9", exit_state="tunnel")
    core.prober.new_route()
    clock[0] += probe.TUN_DNS_EVERY + 1

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    assert core._confirm_ask == clock[0]
    assert len(asked) == 2


def test_после_перезапуска_перебор_не_ждёт_back_every(monkeypatch):
    core = _core(monkeypatch)
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    core.tunnel.home.started = 90.0
    core.tunnel.out = buildconfig.BLOCK_TAG
    core._kicked = ("home",)
    def delay(tag, timeout_ms=3000, deadline=None):
        wait = timeout_ms / 1000 + 2
        clock[0] += wait if deadline is None else min(wait, deadline - clock[0])
        return None

    monkeypatch.setattr(core.tunnel, "delay", delay)

    def wait(seconds):
        clock[0] += seconds
        return False

    monkeypatch.setattr(core.tunnel.cancel, "wait", wait)
    fallen = []
    monkeypatch.setattr(core, "_fallback",
                        lambda side: (fallen.append(side.tid), True)[1])

    core._mind_sides([], [])

    assert fallen == ["home"]
    assert clock[0] - 100.0 <= service.RETRY_BACK_BUDGET


@pytest.mark.parametrize("out", [buildconfig.DIRECT_TAG, buildconfig.BLOCK_TAG])
@pytest.mark.parametrize("change", ["", "stamp", "route", "out"])
def test_готовит_резерв_параллельно_возврату_и_проверяет_актуальность(
        monkeypatch, out, change):
    core = _core(monkeypatch)
    core.tunnel.out = out
    core._kicked = ("home",)
    core.tunnel.home.started = 1.0
    main = {"id": "home", "name": "Личный", "mode": "all",
            "proto": "vless", "active": "old"}
    profile = {"id": "spare", "fingerprint": "original"}
    stamp = ["original"]
    monkeypatch.setattr(core, "_spares", lambda *_a: (main, ["spare"]))
    monkeypatch.setattr(core, "_last_up_here", lambda *_a: True)
    monkeypatch.setattr(core, "_conf_stamp", lambda *_a: stamp[0])
    monkeypatch.setattr(core, "_auto_profiles", lambda *_a: [])
    monkeypatch.setattr(core, "_side_with_profile", lambda *_a: None)
    monkeypatch.setattr(service.subscriptions, "load", lambda: {"profiles": [profile]})
    checked = threading.Event()
    taken, sequential = [], []
    locked_reads = []

    def out_now(deadline=None):
        if core.lock.locked():
            locked_reads.append(core.tunnel.out)
        return core.tunnel.out

    def worker(target, daemon):
        def run():
            try:
                target()
            finally:
                checked.set()
        return threading.Thread(target=run, daemon=daemon)

    @service.contextlib.contextmanager
    def trial(_tid, _profile, **kwargs):
        assert not taken
        yield {"port": 10080}, ""

    def recovery(_main, _out, budget=0):
        if budget:
            assert checked.wait(1)
            assert not taken
            if change == "stamp":
                stamp[0] = "changed"
            elif change == "route":
                core.prober.new_route()
            elif change == "out":
                core.tunnel.out = (buildconfig.BLOCK_TAG if out == buildconfig.DIRECT_TAG
                                   else buildconfig.DIRECT_TAG)
            return _out, False
        return _out, None

    monkeypatch.setattr(core.tunnel, "trial_vless", trial, raising=False)
    monkeypatch.setattr(core.tunnel, "out_now", out_now)
    monkeypatch.setattr(service, "threading",
                        types.SimpleNamespace(Thread=worker, Event=threading.Event))
    monkeypatch.setattr(probe, "trial_check", lambda *_a: ("up", "1 мс"))
    monkeypatch.setattr(core, "_try_back", recovery)
    monkeypatch.setattr(core, "_finish_test", lambda *_a, **_kw:
                        sequential.append(1) or {"result": "up"})
    monkeypatch.setattr(core, "_take_spare", lambda t, name, **_kw:
                        taken.append(name) or {"ok": True})

    core._mind_sides([], [])

    assert taken == ["spare"]
    assert sequential == ([1] if change else [])
    assert core._conf_checks == {}
    assert locked_reads == []


def test_проверка_резерва_ограничена_бюджетом(monkeypatch):
    core = _core(monkeypatch)
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "SIDE_SETTLE", 60.0)
    monkeypatch.setattr(service, "SPARE_VERIFY_BUDGET", 3.0)
    core.tunnel.home.started = clock[0]

    def delay(tag, timeout_ms=3000, deadline=None):
        clock[0] += timeout_ms / 1000
        return None

    def wait(seconds):
        clock[0] += seconds
        return False

    monkeypatch.setattr(core.tunnel, "delay", delay)
    monkeypatch.setattr(core.tunnel.cancel, "wait", wait)

    assert not core._spare_works("home")
    assert clock[0] - 100.0 <= service.SPARE_VERIFY_BUDGET + 0.1
    assert any("не уложилась" in line for line in core.logged)


def test_поздний_ответ_резерва_после_бюджета_не_принят(monkeypatch):
    core = _core(monkeypatch)
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "SIDE_SETTLE", 60.0)
    monkeypatch.setattr(service, "SPARE_VERIFY_BUDGET", 3.0)
    core.tunnel.home.started = clock[0]
    outs = []
    monkeypatch.setattr(core.tunnel, "set_out",
                        lambda tag: (outs.append(tag), True)[1])

    def delay(_tag, timeout_ms=3000, deadline=None):
        clock[0] += 4.0
        return 120

    monkeypatch.setattr(core.tunnel, "delay", delay)

    assert not core._spare_works("home")
    assert outs == []
    assert any("не уложилась" in line for line in core.logged)


def test_резерв_ответил_но_пользовательский_путь_не_подтвердился(monkeypatch):
    core = _core(monkeypatch)
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "SIDE_SETTLE", 60.0)
    monkeypatch.setattr(service, "SPARE_VERIFY_BUDGET", 3.0)
    core.tunnel.home.started = clock[0]
    core.tunnel.out = buildconfig.BLOCK_TAG
    monkeypatch.setattr(core.tunnel, "delay",
                        lambda _tag, timeout_ms=3000, deadline=None: 25)

    def wait(seconds):
        clock[0] += seconds
        return False

    monkeypatch.setattr(core.tunnel.cancel, "wait", wait)

    assert not core._spare_works("home")
    assert core.tunnel.outs == [HOME_VIA]
    assert clock[0] - 100.0 <= service.SPARE_VERIFY_BUDGET + 0.1
    assert any("трафик через него" in line for line in core.logged)


def test_позднее_подтверждение_резерва_после_бюджета_не_принято(monkeypatch):
    core = _core(monkeypatch)
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "SIDE_SETTLE", 60.0)
    monkeypatch.setattr(service, "SPARE_VERIFY_BUDGET", 3.0)
    core.tunnel.home.started = clock[0]
    core.tunnel.out = buildconfig.BLOCK_TAG
    monkeypatch.setattr(core.tunnel, "delay",
                        lambda _tag, timeout_ms=3000, deadline=None: 25)

    def wait(seconds):
        clock[0] += seconds
        return False

    late = []
    monkeypatch.setattr(core.tunnel.cancel, "wait", wait)

    def confirm(_st):
        late.append(clock[0])
        clock[0] = 100.0 + service.SPARE_VERIFY_BUDGET + 0.1
        return True

    monkeypatch.setattr(core, "_user_path_ok", confirm)

    assert not core._spare_works("home")
    assert late == [100.0]
    assert any("не принимаю" in line for line in core.logged)
    assert not any("резерв подтверждён" in line for line in core.logged)


def test_фаза_журнала_отличает_ручную_команду_от_сторожа(monkeypatch):
    core = _core(monkeypatch)
    core._human, core._round_human = 1, 0
    core._mark("ручная проба", 0.0, "ok", src=True)
    core._human = core._round_human = 0
    core._mark("проба сторожа", 0.0, "ok", src=True)
    core._mark("проба без источника", 0.0)

    assert any("фаза «ручная проба»" in l and "ручная" in l for l in core.logged)
    assert any("фаза «проба сторожа»" in l and "сторож" in l for l in core.logged)
    assert any("фаза «проба без источника»" in l and "ручная" not in l
               and "сторож" not in l for l in core.logged)


def _mains_data():
    return {"tunnels": [
        {"id": "t1", "name": "Первый", "mode": "all", "proto": "wg", "enabled": True},
        {"id": "t2", "name": "Второй", "mode": "all", "proto": "wg", "enabled": False},
        {"id": "s1", "name": "Боковой", "mode": "split", "proto": "wg", "enabled": True},
    ]}


def _failover_env(core, monkeypatch, data, confs=None, only_err=""):
    switched = []
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    monkeypatch.setattr(service.tunnels, "list_confs",
                        confs or (lambda tid, proto: ["c"]))

    def only(tid):
        switched.append(tid)
        if only_err:
            return None, only_err
        was = {x["id"]: x["enabled"] for x in data["tunnels"]}
        for x in data["tunnels"]:
            x["enabled"] = x["id"] == tid
        return was, ""

    monkeypatch.setattr(core, "_only", only)
    return switched


def test_авто_подписка_ограничивает_запасные_своими_профилями(monkeypatch):
    core = service.Core.__new__(service.Core)
    core._conf_checks = {}
    data = {"tunnels": [{"id": "home", "name": "Первый", "mode": "all",
                         "proto": "vless", "active": "p1", "enabled": True}]}
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto: ["manual", "p1", "p2", "p3"])
    monkeypatch.setattr(core, "_auto_profiles",
                        lambda t, data=None: [{"id": "p1"}, {"id": "p2"},
                                              {"id": "p3"}])

    t, names = core._spares("home")

    assert t["id"] == "home"
    assert names == ["p2", "p3"]


def test_отказ_основного_берёт_другой_профиль_авто_подписки(monkeypatch):
    core = _core(monkeypatch)
    data = {"tunnels": [{"id": "home", "name": "Первый", "mode": "all",
                         "proto": "vless", "active": "p1", "enabled": True}]}
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    t = data["tunnels"][0]
    monkeypatch.setattr(core, "_spares", lambda tid, *a, **k: (t, ["p1", "p2"]))
    monkeypatch.setattr(core, "_finish_test",
                        lambda tt, name, **kw: {
                            "result": "up" if name == "p2" else "down"})
    taken = []

    def take(tt, name):
        taken.append(name)
        return {"ok": True}
    monkeypatch.setattr(core, "_take_spare", take)
    core.last_error = "было"

    assert core._fallback(core.tunnel.home) is True
    assert taken == ["p2"]
    assert core.last_error == ""


def test_сбой_переподключения_после_пробы_не_даёт_ложного_успеха(monkeypatch):
    core = _core(monkeypatch)
    data = {"tunnels": [{"id": "home", "name": "Первый", "mode": "all",
                         "proto": "vless", "active": "p1", "enabled": True}]}
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    t = data["tunnels"][0]
    monkeypatch.setattr(core, "_spares", lambda tid, *a, **k: (t, ["p1", "p2"]))
    monkeypatch.setattr(core, "_finish_test",
                        lambda tt, name, **kw: {
                            "result": "up" if name == "p2" else "down"})
    monkeypatch.setattr(core, "_take_spare",
                        lambda tt, name: {"ok": False, "retry": True})
    fallback = []
    monkeypatch.setattr(core, "_failover_main",
                        lambda verify=False: fallback.append(verify) or None)
    core.last_error = ""

    assert core._fallback(core.tunnel.home) is False
    assert core.last_error
    assert fallback == [True]



def test_основной_не_поднялся_основным_становится_следующий(monkeypatch):
    core = _core(monkeypatch)
    data = _mains_data()
    switched = _failover_env(core, monkeypatch, data)
    core.tunnel.fail = True
    _net(core, HOME)

    state = _rounds(core, service.UPLINK_SETTLE + service.RECONNECT_TRIES + 1)

    assert switched == ["t2"]
    assert any("основным ставлю «Второй»" in m for m in core.logged)
    assert data["tunnels"][0]["enabled"] is False
    assert data["tunnels"][1]["enabled"] is True

    _rounds(core, service.RECONNECT_TRIES + 1, state)

    assert switched == ["t2"]
    assert core._main_tried == frozenset({"t1", "t2"})
    assert core._retry_left == 0


def test_полных_основных_больше_нет_переключения_нет(monkeypatch):
    core = _core(monkeypatch)
    data = _mains_data()
    switched = _failover_env(core, monkeypatch, data,
                             confs=lambda tid, proto: ["c"] if tid == "t1" else [])
    core.tunnel.fail = True
    _net(core, HOME)

    _rounds(core, service.UPLINK_SETTLE + service.RECONNECT_TRIES + 1)

    assert switched == []
    assert core._main_tried == frozenset({"t1"})
    assert not any("основным ставлю" in m for m in core.logged)
    assert data["tunnels"][0]["enabled"] is True


def test_поднявшийся_туннель_сбрасывает_пробы_основных(monkeypatch):
    core = _core(monkeypatch)
    data = _mains_data()
    switched = _failover_env(core, monkeypatch, data)
    core.tunnel.fail = True
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE + service.RECONNECT_TRIES + 1)
    assert switched == ["t2"]
    assert core._main_tried == frozenset({"t1"})

    core.tunnel.fail = False
    _rounds(core, 2, state)

    assert core.tunnel.uplink == HOME
    assert core._main_tried == frozenset()
    assert core._retry_left == 0


def test_флаги_не_переключить_основной_остаётся(monkeypatch):
    core = _core(monkeypatch)
    data = _mains_data()
    switched = _failover_env(core, monkeypatch, data, only_err="VPN уже включён")
    core.tunnel.fail = True
    _net(core, HOME)

    _rounds(core, service.UPLINK_SETTLE + service.RECONNECT_TRIES + 1)

    assert switched == ["t2"]
    assert any("основной не переключить" in m for m in core.logged)
    assert data["tunnels"][0]["enabled"] is True
    assert core._main_tried == frozenset({"t1"})


@pytest.mark.parametrize("route_first", [False, True])
def test_автоподключение_без_сети_ждёт_шлюз_и_повторяет(monkeypatch, wfp, route_first):
    """Служба стартует при загрузке раньше сети: 9 октября первая попытка упала
    на «нет маршрута по умолчанию», и VPN стоял выключенным до ручного включения."""
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    _net(core, HOME if route_first else (None, ""))
    addresses = []
    monkeypatch.setattr(service.winnet, "iface_addrs", lambda _idx: addresses)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: bool(addresses))
    core.server = types.SimpleNamespace(serve_forever=lambda: None)
    started = []
    selections = []
    monkeypatch.setattr(core, "_auto_select",
                        lambda only: (selections.append(only) or "", "", None))

    def thread(target, kwargs=None, daemon=None):
        return types.SimpleNamespace(
            start=lambda: started.append((target, kwargs or {})))

    monkeypatch.setattr(service, "threading",
                        types.SimpleNamespace(Thread=thread, Event=threading.Event))
    monkeypatch.setattr(service.winnet, "on_error", None)
    monkeypatch.setattr(core, "_migrate", lambda: None)
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: True))
    wfp.rules = [("старое правило",)]
    wfp.layer = True
    core.start()
    assert wfp.rules == []
    target, kwargs = started[-1]

    wfp.rules = [("правило после неудачного включения",)]
    wfp.layer = True
    core.tunnel.fail = True
    target(**kwargs)
    assert wfp.rules == []
    state = _rounds(core, service.UPLINK_SETTLE * 3)
    assert core.tunnel.starts == 0
    assert selections == []
    assert core._retry_left == service.RECONNECT_TRIES

    core.tunnel.fail = False
    _net(core, HOME)
    addresses.append("192.168.0.10")
    _rounds(core, 1, state)

    assert core.tunnel.starts == 1
    assert selections == [""]
    assert core.tunnel.uplink == HOME


def test_автоподключение_при_сбое_чтения_маршрута_не_запускает_пробу(monkeypatch, wfp):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_FAILED, None, ""))
    selections = []
    monkeypatch.setattr(core, "_auto_select",
                        lambda only: (selections.append(only) or "", "", None))

    reply = core._do_start(boot=True, auto=True, retries=service.RECONNECT_TRIES)

    assert reply["error"] == service.tunnel.ROUTE_UNKNOWN
    assert core.tunnel.starts == 0
    assert selections == []
    assert core._boot_pending == ""
    assert core._retry_left == service.RECONNECT_TRIES


@pytest.mark.parametrize(("boot", "temporary", "left"), [
    (True, True, service.RECONNECT_TRIES),
    (True, False, service.RECONNECT_TRIES - 1),
    (False, True, service.RECONNECT_TRIES - 1),
])
def test_временный_dns_при_автозапуске_даёт_один_быстрый_повтор(
        monkeypatch, boot, temporary, left):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    _net(core, HOME)
    monkeypatch.setattr(service, "RECONNECT_GAP", 10.0)
    core.tunnel.fail = True
    core.tunnel.start_dns_temporary = temporary

    core._do_start(boot=boot, retries=service.RECONNECT_TRIES)
    assert core.tunnel.starts == 1
    assert core._retry_left == service.RECONNECT_TRIES

    state = _rounds(core, 1)

    assert core.tunnel.starts == 2
    assert core._retry_left == left
    _rounds(core, 2, state)
    assert core.tunnel.starts == 2


def test_старт_без_сети_не_держит_защиту_до_аплинка(monkeypatch, wfp, tmp_path):
    core, _, _ = _start_only_env(monkeypatch, tmp_path)
    core.prober.set(iface=None, gw="")
    core.server = types.SimpleNamespace(serve_forever=lambda: None)
    started = []

    def thread(target, args=(), kwargs=None, daemon=None):
        return types.SimpleNamespace(
            start=lambda: started.append((target, kwargs or {})))

    monkeypatch.setattr(service, "threading",
                        types.SimpleNamespace(Thread=thread, Event=threading.Event))
    monkeypatch.setattr(service.winnet, "on_error", None)
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda idx: ["192.168.0.10"] if idx else [])
    monkeypatch.setattr(core, "_migrate", lambda: None)
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: True))
    attempts = []

    def guarded_start(profile):
        attempts.append(profile)
        if service.winnet.route_status()[0] != service.winnet.ROUTE_OK:
            return tunnel.NO_ROUTE
        err = _Tunnel.start(core.tunnel, profile)
        if not err:
            killguard.apply(tunnels.load(), 42)
        return err

    monkeypatch.setattr(core.tunnel, "start", guarded_start)
    killguard.apply(tunnels.load(), 42)
    assert wfp.present()

    core.start()

    assert not wfp.present()
    assert any("аплинк" in line for line in core.logged)
    assert not any("защита действует" in line for line in core.logged)
    target, kwargs = started[-1]
    assert kwargs["keep_guard"] is True
    target(**kwargs)
    assert attempts == []
    assert core._retry_left
    assert not wfp.present()

    _net(core, HOME)
    _rounds(core, 1, (None, 0, 0.0))

    assert attempts == [""]
    assert wfp.present()


@pytest.mark.parametrize("failures", [1, 2, GUARD_TRIES])
def test_startup_guard_cleanup_failure(monkeypatch, wfp, failures):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    core.server = types.SimpleNamespace(serve_forever=lambda: None)

    def thread(target, kwargs=None, daemon=None):
        return types.SimpleNamespace(start=lambda: None)

    monkeypatch.setattr(service, "threading",
                        types.SimpleNamespace(Thread=thread, Event=threading.Event))
    monkeypatch.setattr(service.winnet, "on_error", None)
    monkeypatch.setattr(core, "_migrate", lambda: None)
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: False))
    wfp.rules = [("старое правило",)]
    wfp.layer = True
    wfp.clear_failures = failures

    core.start()

    expected = failures + 1 if failures < GUARD_TRIES else failures
    assert wfp.clears == expected
    if failures < GUARD_TRIES:
        assert wfp.rules == []
        assert core.last_error == ""
        assert not any("не снят" in line for line in core.logged)
    else:
        assert wfp.rules == [("старое правило",)]
        assert wfp.layer
        assert core.last_error
        assert any("не снят" in line for line in core.logged)
        wfp.clear_failures = 0
        assert core._release_guard() == ""
        assert wfp.rules == []


@pytest.mark.parametrize("scope", ["main", "list"])
@pytest.mark.parametrize("protection",
                         ["present", "absent", "failing",
                          "partial-allow", "partial-block"])
@pytest.mark.parametrize("outcome", ["recover", "stop"])
def test_startup_keeps_existing_guard_during_autostart(
        monkeypatch, wfp, tmp_path, scope, protection, outcome):
    if scope == "main":
        data = {"kill_switch": True, "tunnels": [
            {"id": "home", "name": "Личный", "mode": "all", "enabled": True},
            {"id": "work", "name": "Работа", "mode": "list", "enabled": False}]}
    else:
        data = {"kill_switch": True, "kill_switch_main": "home", "tunnels": [
            {"id": "home", "name": "Личный", "mode": "all", "enabled": False},
            {"id": "work", "name": "Работа", "mode": "list", "enabled": True}]}
    core, _, _ = _start_only_env(monkeypatch, tmp_path, data)
    core.server = types.SimpleNamespace(serve_forever=lambda: None)
    started = []
    attempts = []

    def thread(target, args=(), kwargs=None, daemon=None):
        return types.SimpleNamespace(
            start=lambda: started.append((target, kwargs or {})))

    monkeypatch.setattr(service, "threading",
                        types.SimpleNamespace(Thread=thread, Event=threading.Event))
    monkeypatch.setattr(service.winnet, "on_error", None)
    monkeypatch.setattr(core, "_migrate", lambda: None)
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: True))
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda idx: ["192.168.0.10"] if idx else [])

    def guarded_start(profile):
        attempts.append(profile)
        if service.winnet.route_status()[0] != service.winnet.ROUTE_OK:
            return tunnel.NO_ROUTE
        err = _Tunnel.start(core.tunnel, profile)
        if not err:
            killguard.apply(tunnels.load(), 42)
        return err

    monkeypatch.setattr(core.tunnel, "start", guarded_start)
    if protection == "present":
        killguard.apply(tunnels.load(), 42)
    elif protection == "failing":
        wfp.failure = True
    elif protection == "partial-allow":
        wfp.add(killguard.LAYERS[0], killguard.PERMIT)
    elif protection == "partial-block":
        wfp.add(killguard.LAYERS[0], killguard.BLOCK)
    wfp.trace.clear()

    core.start()
    if protection == "absent":
        assert wfp.present()
        adds = [entry for entry in wfp.trace if entry[0] == "add"]
        assert any(action == killguard.BLOCK and count == 0
                   for _, _, action, count in adds)
        assert not any(action == killguard.PERMIT and count == 0
                       for _, _, action, count in adds)
    elif protection in ("partial-allow", "partial-block"):
        assert wfp.present()
        assert wfp.trace[0][0] == "clear"
        blocks = {(layer, action) for layer, action, conditions in wfp.rules
                  if action == killguard.BLOCK and not conditions}
        assert {(layer, killguard.BLOCK) for layer in killguard.LAYERS} <= blocks
        assert not any(action == killguard.PERMIT and not conditions
                       for _, action, conditions in wfp.rules)
    elif protection == "failing":
        assert not wfp.present()
        assert core.last_error == "Не удалось установить системную блокировку трафика"
        assert any("не установлена" in line for line in core.logged)
        assert not any("сохранена" in line for line in core.logged)
        assert sum(kind == "clear" for kind, *_ in wfp.trace) == service.START_GUARD_TRIES
        assert tunnels.load()["kill_switch"] is True
        if scope == "list":
            assert tunnels.load()["kill_switch_main"] == "home"
    else:
        assert wfp.present()
        assert wfp.trace == []

    target, kwargs = started[-1]
    assert kwargs["keep_guard"] is True
    _net(core, (None, ""))
    assert target(**kwargs)["ok"] is False
    assert attempts == []
    assert wfp.present() is (protection != "failing")
    if protection == "present":
        assert wfp.trace == []
    assert core.last_error
    assert core._retry_left

    state = _rounds(core, service.UPLINK_SETTLE * 3)
    if protection == "present":
        assert wfp.trace == []
    assert wfp.present() is (protection != "failing")
    if outcome == "stop":
        assert core._stop_locked(release_guard=True)["ok"]
        assert core._retry_left == 0
        assert not wfp.present()
        assert wfp.trace[-1][0] == "clear"
        if protection == "present":
            assert [kind for kind, *_ in wfp.trace] == ["clear"]
        _net(core, HOME)
        _rounds(core, 2, state)
        assert attempts == []
        assert not wfp.present()
        return

    if protection == "failing":
        wfp.failure = False
    _net(core, HOME)
    _rounds(core, 1, state)

    assert attempts == [""]
    assert wfp.present()
    adds = [entry for entry in wfp.trace if entry[0] == "add"]
    assert any(action == killguard.BLOCK and count == 0
               for _, _, action, count in adds)
    assert not any(action == killguard.PERMIT and count == 0
                   for _, _, action, count in adds)
    assert core.last_error == ""

    assert core._stop_locked(release_guard=True)["ok"]
    assert not wfp.present()


def _startup_policy(wfp, policy):
    if policy == "legacy":
        wfp.sublayer()
        for layer in killguard.LAYERS:
            wfp.add(layer, killguard.BLOCK)
    elif policy == "partial":
        wfp.sublayer()
        wfp.add(killguard.LAYERS[0], killguard.BLOCK)
    else:
        killguard.apply(tunnels.load())
        key, field, value = {
            "wrong-port": (killguard.PORT, "u16", 68),
            "wrong-proto": (killguard.PROTOCOL, "u8", 6),
        }.get(policy, ("", "", 0))
        if key:
            guid = bytes(killguard.GUID.parse(key))
            for _, _, conditions in wfp.rules:
                for condition in conditions:
                    if bytes(condition.key) == guid:
                        setattr(condition.value, field, value)


@pytest.mark.parametrize("policy", ["complete", "legacy", "partial",
                                    "wrong-port", "wrong-proto"])
def test_запуск_обновляет_защиту_без_dhcp(monkeypatch, wfp, tmp_path, policy):
    data = {"kill_switch": True, "tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True}]}
    core, _, _ = _start_only_env(monkeypatch, tmp_path, data)
    core.server = types.SimpleNamespace(serve_forever=lambda: None)
    guard_at_thread = []

    def thread(target, args=(), kwargs=None, daemon=None):
        guard_at_thread.append(wfp.present())
        return types.SimpleNamespace(start=lambda: None)

    monkeypatch.setattr(service, "threading",
                        types.SimpleNamespace(Thread=thread, Event=threading.Event))
    monkeypatch.setattr(service.winnet, "on_error", None)
    monkeypatch.setattr(core, "_migrate", lambda: None)
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: True))

    _startup_policy(wfp, policy)
    wfp.trace.clear()

    core.start()

    if policy == "complete":
        assert wfp.trace == []
    else:
        assert wfp.trace[0][0] == "clear"
    assert wfp.present()
    assert guard_at_thread and all(guard_at_thread)
    assert core.tunnel.uplink is None


def test_выключение_человеком_отменяет_повторы(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.fail = True
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE)
    assert core._retry_left == service.RECONNECT_TRIES

    assert core._do_stop() == {"ok": True}
    _rounds(core, service.RECONNECT_TRIES * 3, state)

    assert core.tunnel.starts == 1


def test_выключение_посреди_круга_новую_сеть_не_включает(monkeypatch):
    core = _core(monkeypatch)
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE - 1)
    # Последний круг ждёт проверку личного, а человек тем временем выключает.
    core.tunnel.out = buildconfig.DIRECT_TAG
    monkeypatch.setattr(core.tunnel, "delay",
                        lambda _tag, timeout_ms=3000: core._do_stop() and None)

    _rounds(core, 1, state)

    assert core.tunnel.starts == 0
    assert core.tunnel.uplink is None


def _in_thread(fn, **kwargs):
    """fn в потоке; ответ ляжет в список, когда она закончится."""
    out = []
    t = threading.Thread(target=lambda: out.append(fn(**kwargs)), daemon=True)
    t.start()
    return t, out


def _held_start(core):
    """start туннеля ждёт, пока его отпустят; entered — он уже идёт."""
    entered, release = threading.Event(), threading.Event()
    start = core.tunnel.start

    def held(profile):
        entered.set()
        release.wait(5)
        return start(profile)

    core.tunnel.start = held
    return entered, release


def test_правка_во_время_полного_перезапуска_ждёт_его(monkeypatch):
    """Перезапуск правки отдавал замок между stop и start: вторая правка видела
    выключенный VPN («off»), а start, заставший её под замком, отказывал —
    и VPN оставался выключенным."""
    core = _core(monkeypatch)
    core.tunnel.live_plan = lambda: None
    entered, release = _held_start(core)
    first, first_out = _in_thread(core._apply)
    assert entered.wait(5)

    second, second_out = _in_thread(core._apply)
    second.join(0.2)
    assert second.is_alive()
    release.set()
    first.join(5)
    second.join(5)

    assert [first_out[0]["applied"], second_out[0]["applied"]] == ["full", "full"]
    assert core.tunnel.uplink == OFFICE


def test_повторное_включение_ждёт_идущее_и_отдаёт_его_итог(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    entered, release = _held_start(core)
    first, first_out = _in_thread(core._do_start)
    assert entered.wait(5)

    second, second_out = _in_thread(core._do_start)
    second.join(0.2)
    assert second.is_alive()
    release.set()
    first.join(5)
    second.join(5)

    assert first_out == second_out == [{"ok": True}]
    assert core.tunnel.starts == 1


def test_без_конфигов_включать_нечего_и_это_не_ошибка(monkeypatch):
    """Свежая установка: трей и автоподключение жмут «Включить» сами —
    окно без last_error пишет «Добавьте конфиг», а не «Не запускается»."""
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    core.last_error = "прежняя"
    monkeypatch.setattr(core, "_any_conf", lambda enabled_only=False: False)
    core.tunnel.start = lambda _profile: pytest.fail("собирал без конфигов")

    out = core._do_start(retries=service.RECONNECT_TRIES, wake=True)

    assert out == {"ok": False, "error": service.NO_CONFS}
    assert core.last_error == "" and core._retry_left == 0 and core.busy == ""


def test_есть_ли_конфиги_по_папкам_туннелей(monkeypatch):
    monkeypatch.setattr(service.tunnels, "load",
                        lambda: {"tunnels": [{"id": "a"}, {"id": "b"}]})
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": ["x"] if tid == "b" else [])
    assert service.Core._any_conf() is True
    monkeypatch.setattr(service.tunnels, "list_confs", lambda tid, proto="wg": [])
    assert service.Core._any_conf() is False


def test_выключение_посреди_включения_отменяет_его(monkeypatch):
    """Включение идёт до 30 с, а «Выключить» отвечало «уже идёт»."""
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    entered = threading.Event()

    def start(_profile):
        entered.set()
        return tunnel.CANCELLED if core.tunnel.cancel.wait(5) else ""

    core.tunnel.start = start
    began, out = _in_thread(core._do_start, retries=service.RECONNECT_TRIES)
    assert entered.wait(5)

    assert core._do_stop() == {"ok": True}
    began.join(5)

    assert out == [{"ok": True, "cancelled": True}]
    assert core.tunnel.uplink is None and core.last_error == ""
    assert core._retry_left == 0 and not core.tunnel.cancel.is_set()


def test_выключение_между_проверкой_и_повтором_повторы_не_зацикливает(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.fail = True
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE)
    starts = core.tunnel.starts
    real = service.time.monotonic
    stopped = []
    # «Выключить» зовётся в потоке сторожа, замок уже у него: дальше счётчика
    # решений человека команда не пройдёт, а ждала бы замка все 40 с.
    monkeypatch.setattr(service, "APPLY_WAIT", 0.05)

    def monotonic():
        # «Выключить» успевает между проверкой счётчика повторов и его уменьшением.
        if not stopped:
            stopped.append(None)
            stopped[0] = core._do_stop()
        return real()

    monkeypatch.setattr(service, "time", type(
        "T", (), {"monotonic": staticmethod(monotonic), "time": service.time.time}))

    _rounds(core, service.RECONNECT_TRIES * 3, state)

    assert core.tunnel.starts == starts
    assert core._retry_left == 0


def test_после_остановки_службы_туннель_не_поднимается(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.proc = _Proc()
    core.prober.stop_event.set()

    _rounds(core, 1)

    assert core.tunnel.starts == 0


def test_занятая_служба_сторожа_не_пускает(monkeypatch):
    core = _core(monkeypatch)
    core.busy = "включаю"
    _net(core, HOME)

    _rounds(core, service.UPLINK_SETTLE * 3)

    assert core.tunnel.starts == 0


# ------------------------------------------------------- мёртвый туннель

def test_таймауты_личного_уводят_выход_и_перезапускают_только_его(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, _timeout("34.117.59.81:443"), _timeout("172.217.23.238:443"))
    state = _rounds(core, 1)
    assert core.tunnel.restarts == []

    _append(log, _timeout("160.79.104.10:443"))
    _rounds(core, 1, state)

    assert core.tunnel.restarts == ["home"]
    assert core.tunnel.outs == [buildconfig.DIRECT_TAG]
    assert core.tunnel.starts == 0
    assert core.busy == ""


def test_таймауты_в_основном_журнале_туннель_не_трогают(monkeypatch, tmp_path):
    """Таймауты туннеля пишет его процесс; основной их не видит."""
    core = _core(monkeypatch)
    _append(_sing_log(core, tmp_path), *_three_dead())

    _rounds(core, 2)

    assert core.tunnel.restarts == [] and core.tunnel.starts == 0


def test_таймауты_к_одному_адресу_при_живой_задержке_не_трогают(monkeypatch, tmp_path):
    """Лежит один сайт, а не туннель: личный отвечает через свой socks."""
    core = _core(monkeypatch)
    core.tunnel.delay_ms = 120
    log = _side_log(core, tmp_path)
    _append(log, *[_timeout("160.79.104.10:443")] * 5)

    _rounds(core, 3)

    assert core.tunnel.restarts == [] and core.tunnel.outs == []


def test_таймауты_к_одному_адресу_без_задержки_уводят_выход_и_перезапускают(
        monkeypatch, tmp_path):
    """13:25 6 октября: таймауты шли к одному адресу, личный молчал."""
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, *[_timeout("2.16.106.32:80")] * 3)

    _rounds(core, 1)

    assert core.tunnel.restarts == ["home"]
    assert core.tunnel.outs == [buildconfig.DIRECT_TAG]


def test_таймауты_vless_уводят_выход_и_перезапускают_основной(monkeypatch, tmp_path):
    """18 ноября: VLESS-основной писал «dial ... i/o timeout», а сторож ждал
    только «context deadline exceeded» и мёртвого туннеля не видел."""
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, *[_vless_timeout("43.134.158.182:443")] * 3)

    _rounds(core, 1)

    assert core.tunnel.restarts == ["home"]
    assert core.tunnel.outs == [buildconfig.DIRECT_TAG]


def test_таймауты_разных_туннелей_не_складываются(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    _append(_side_log(core, tmp_path, "work"), _timeout("10.10.0.5:443", "wg-work"))
    _append(_side_log(core, tmp_path), _timeout("34.117.59.81:443"),
            _timeout("172.217.23.238:443"))

    _rounds(core, 1)

    assert core.tunnel.restarts == []


def test_повтор_раньше_паузы_не_перезапускает(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, *_three_dead())
    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["home"]

    core.tunnel.out = HOME_VIA
    _append(log, *_three_dead())
    _rounds(core, 3, state)

    assert core.tunnel.restarts == ["home"]
    # Выход уводим и внутри паузы: интернет перезапуска не ждёт.
    assert core.tunnel.out == buildconfig.DIRECT_TAG


def test_ошибки_прошлого_запуска_не_в_счёт(monkeypatch, tmp_path):
    """open_log продолжает свежий файл: строки до заголовка — чужой сеанс."""
    core = _core(monkeypatch)
    _side_log(core, tmp_path, old="".join(_three_dead()))

    _rounds(core, 3)

    assert core.tunnel.restarts == []


def test_недописанная_строка_дочитывается_на_следующем_круге(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    line = _timeout("9.9.9.9:443")
    _append(log, _timeout("1.1.1.1:443"), _timeout("8.8.8.8:443"), line[:40])
    state = _rounds(core, 1)
    assert core.tunnel.restarts == []

    _append(log, line[40:])
    _rounds(core, 1, state)

    assert core.tunnel.restarts == ["home"]


def test_упавший_корп_перезапускается_один(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.work.proc = _Proc()

    _rounds(core, 1)

    assert core.tunnel.restarts == ["work"]
    assert core.tunnel.outs == [] and core.tunnel.starts == 0
    [line] = _said(core, "перезапускаю процесс «Работа»")
    assert "код 1" in line
    assert core.prober._remeasure.is_set()


def test_упавший_личный_выход_напрямую_и_перезапуск(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.home.proc = _Proc()

    _rounds(core, 1)

    assert core.tunnel.outs == [buildconfig.DIRECT_TAG]
    assert core.tunnel.restarts == ["home"]
    assert core.prober.snapshot()["out"] == buildconfig.DIRECT_TAG


def test_мёртвый_конфиг_перезапускается_раз_в_паузу(monkeypatch):
    """Человек выбрал: без предела попыток, но не чаще DEAD_GAP."""
    core = _core(monkeypatch)
    core.tunnel.side_fail = "процесс «Личный» упал на старте: bad config"
    core.tunnel.home.proc = _Proc()
    state = _rounds(core, 5)
    assert core.tunnel.restarts == ["home"]
    assert _said(core, "bad config")
    assert len(_said(core, "жду")) == 1

    core._side_after["home"] = 0.0              # пауза прошла
    _rounds(core, 1, state)

    assert core.tunnel.restarts == ["home", "home"]
    assert core.tunnel.starts == 0


def test_ожил_личный_выход_возвращается_на_него(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.out = buildconfig.DIRECT_TAG
    core.tunnel.delay_ms = 120

    _rounds(core, 1)

    assert core.tunnel.outs == [HOME_VIA]
    assert core.tunnel.restarts == []
    assert _said(core, "«Личный» отвечает (проверка за 120 мс)")
    assert core.prober.snapshot()["out"] == HOME_VIA


def test_возврат_выхода_подтверждает_только_свежая_проверка(monkeypatch):
    core = _core(monkeypatch)
    core._kicked = ("home",)
    core.tunnel.out = HOME_VIA
    core.prober.set(check_gen=core.prober.route_gen(), check_at=0.0,
                    exit_ip="203.0.113.9", exit_state="tunnel",
                    exit_is_peer=True)

    _rounds(core, 1)

    assert core._kicked == ("home",)
    assert not _said(core, "подтверждён проверкой")

    core.prober.set(check_gen=core.prober.route_gen(),
                    check_at=service.time.monotonic(),
                    exit_ip="203.0.113.9", exit_state="tunnel",
                    exit_is_peer=True)
    _rounds(core, 1)

    assert core._kicked == ()
    assert _said(core, "выход через него подтверждён проверкой")


def test_возврат_без_подтверждения_уводит_выход_в_безопасный(monkeypatch):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    core._kicked = ("home",)
    core.tunnel.kill_switch = True
    core.tunnel.out = HOME_VIA
    core.prober.set(check_gen=core.prober.route_gen(), check_at=0.0,
                    exit_ip="203.0.113.9", exit_state="tunnel",
                    exit_is_peer=True)

    assert core._confirm_back(core.tunnel.home, HOME_VIA) == HOME_VIA
    clock[0] += service.BACK_CONFIRM

    assert core._confirm_back(core.tunnel.home, HOME_VIA) == buildconfig.BLOCK_TAG
    assert core.tunnel.out_now() == buildconfig.BLOCK_TAG
    assert core._kicked == ("home",)
    assert core._back_wait == 0.0
    assert _said(core, "не подтвердился")


def test_упавший_личный_с_kill_switch_выход_в_block(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.kill_switch = True
    core.tunnel.home.proc = _Proc()

    _rounds(core, 1)

    assert core.tunnel.outs == [buildconfig.BLOCK_TAG]
    assert core.tunnel.restarts == ["home"]
    assert core.prober.snapshot()["out"] == buildconfig.BLOCK_TAG


def test_ожил_личный_выход_из_block_возвращается_на_него(monkeypatch):
    """Задержка меряется через via-<id>, а не через out: из block видно, что основной ожил."""
    core = _core(monkeypatch)
    core.tunnel.kill_switch = True
    core.tunnel.out = buildconfig.BLOCK_TAG
    core.tunnel.delay_ms = 120

    _rounds(core, 1)

    assert core.tunnel.outs == [HOME_VIA]
    assert core.prober.snapshot()["out"] == HOME_VIA


def test_возврат_из_block_не_блокирует_по_устаревшему_молчанию_dns(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.kill_switch = True
    core.tunnel.out = buildconfig.BLOCK_TAG
    core.tunnel.delay_ms = 120
    core.prober._dns_ok = 1.0

    _rounds(core, 1)

    assert core.tunnel.outs == [HOME_VIA]
    assert core.tunnel.restarts == []
    assert core.prober.snapshot()["out"] == HOME_VIA


@pytest.mark.parametrize("changed", [
    lambda core: setattr(core, "_human", core._human + 1),
    lambda core: core.prober.new_route(),
    lambda core: setattr(core.tunnel, "out", buildconfig.BLOCK_TAG),
])
def test_возврат_отменяется_если_за_пробу_изменился_маршрут(monkeypatch, changed):
    core = _core(monkeypatch)
    core.tunnel.out = buildconfig.DIRECT_TAG

    def delay(_tag, timeout_ms=3000, deadline=None):
        changed(core)
        return 25
    monkeypatch.setattr(core.tunnel, "delay", delay)

    assert core._try_back(core.tunnel.home, buildconfig.DIRECT_TAG) == (
        buildconfig.DIRECT_TAG, None)
    assert core.tunnel.outs == []
    assert any("возврат отменён" in line for line in core.logged)


def test_личный_не_ожил_выход_остаётся_в_block(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.kill_switch = True
    core.tunnel.out = buildconfig.BLOCK_TAG

    _rounds(core, 1)

    assert core.tunnel.outs == []
    assert core.tunnel.restarts == ["home"]
    assert core.prober.snapshot()["out"] == buildconfig.BLOCK_TAG


def test_уведённый_выход_не_мечется_обратно_раньше_паузы(monkeypatch, tmp_path):
    """7 октября в 10:37 выход за 40 с прыгал direct ↔ personal-socks пять раз:
    одна удачная проверка через 2 с после увода возвращала трафик в полуживой туннель."""
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, *_three_dead())
    state = _rounds(core, 1)
    assert core.tunnel.outs == [buildconfig.DIRECT_TAG]

    core.tunnel.delay_ms = 300
    state = _rounds(core, 3, state)
    assert core.tunnel.outs == [buildconfig.DIRECT_TAG]

    core._back_at = 0.0                          # пауза прошла
    _rounds(core, 1, state)

    assert core.tunnel.outs == [buildconfig.DIRECT_TAG, HOME_VIA]


def test_живой_но_не_везущий_личный_перезапускается(monkeypatch):
    """Выход напрямую — трафика через личный нет, таймаутов не будет: решает проверка."""
    core = _core(monkeypatch)
    core.tunnel.out = buildconfig.DIRECT_TAG

    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["home"]
    assert core.tunnel.outs == []

    core._side_after["home"] = 0.0
    _rounds(core, 3, state)                     # проверка не чаще BACK_EVERY
    assert core.tunnel.restarts == ["home"]


def test_выключение_посреди_круга_перезапуск_не_делает(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.work.proc = _Proc()
    core.lock.acquire()                          # идёт «Выключить»

    _rounds(core, 1)

    assert core.tunnel.restarts == []


def test_выключил_и_включил_посреди_круга_новый_туннель_не_перезапускает(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.out = buildconfig.DIRECT_TAG

    def delay(_tag, timeout_ms=3000, deadline=None):
        # Пока круг ждёт проверку личного, человек выключает и включает снова.
        core._do_stop()
        core._do_start()
        return None

    monkeypatch.setattr(core.tunnel, "delay", delay)

    _rounds(core, 1)

    assert core.tunnel.restarts == []


def test_таймауты_прочитанные_до_перезапуска_vpn_свежий_туннель_не_трогают(
        monkeypatch, tmp_path):
    """9 октября в 23:52 круг, заставший выключение и включение, досчитал
    таймауты прежних процессов и назвал свежий процесс «не запущенным»."""
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, *_three_dead())

    def mend():
        core._do_stop()
        core._do_start()

    monkeypatch.setattr(core.tunnel, "mend_peer_routes", mend)

    _rounds(core, 1)

    assert not _said(core, "перезапускаю процесс")
    assert core._side_after == {} and core.tunnel.outs == []


def test_правка_конфигов_ставит_круг_сторожа_на_паузу(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.work.proc = _Proc()
    core.lock.acquire()                          # идёт _apply: busy пуст

    _rounds(core, 1)

    assert core.tunnel.restarts == [] and core.tunnel.mends == 0


# ---------------------------------------------- запасные конфиги основного


HOME_T = {"id": "home", "name": "Личный", "active": "nl-1"}
WORK_T = {"id": "work", "name": "Работа", "active": "corp-1"}


def _spare_confs(monkeypatch, core, answers, during=None, t=HOME_T):
    """Запасные конфиги туннеля t в порядке answers {имя: итог проверки}.
    (проверенные (имя, alone), сделанные активными (туннель, имя)); during — что
    случается, пока идёт проверка."""
    tried, made = [], []
    t = dict(t)
    state = {"active": t["active"]}
    real_load, real_find, real_save = tunnels.load, tunnels.find, tunnels.save
    real_confs = tunnels.list_confs

    def run_test(t, name, alone=False, settle=False):
        tried.append((name, alone))
        if during:
            during()
        return answers[name], ""

    def load():
        return real_load()

    def find(data, tid):
        return t if tid == t["id"] else real_find(data, tid)

    def confs(tid, proto="wg"):
        return (list(answers) if tid == t["id"]
                else real_confs(tid, proto))

    def save(data):
        if t["active"] != state["active"]:
            state["active"] = t["active"]
            made.append((t["id"], t["active"]))
        real_save(data)

    monkeypatch.setattr(core, "_spares", lambda tid, *a, **k: (t, list(answers)))
    monkeypatch.setattr(core, "_run_test", run_test)
    monkeypatch.setattr(core, "_conf_stamp", lambda tid, name, proto="wg": None)
    monkeypatch.setattr(tunnels, "load", load)
    monkeypatch.setattr(tunnels, "find", find)
    monkeypatch.setattr(tunnels, "list_confs", confs)
    monkeypatch.setattr(tunnels, "save", save)
    return tried, made


@pytest.mark.parametrize("failed_apply", [True, False])
@pytest.mark.parametrize("manual", [True, False])
def test_перебор_продолжается_после_неудачного_запасного(
        monkeypatch, failed_apply, manual):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)
    home = core.tunnel.home
    core.tunnel.sides = [home]
    core.tunnel.out = buildconfig.BLOCK_TAG
    core.tunnel.kill_switch = True
    if manual:
        core.tunnel.uplink = None
        home.proc = _Proc()
    tried, made = _spare_confs(
        monkeypatch, core, {"nl-2": "up", "nl-3": "up"})
    applied = []

    def reload():
        assert core.last_error == ""
        assert core.lock.locked()
        applied.append(made[-1][1])
        if len(applied) == 1:
            assert core.tunnel.out_now() == buildconfig.BLOCK_TAG
            return [(home, "не поднялся" if failed_apply else "")]
        home.proc = _Alive()
        core.tunnel.delay_ms = 25
        return [(home, "")]

    _reload(monkeypatch, core, reload)

    reply = core._do_start(failover=True) if manual else {"ok": core._fallback(home)}
    if manual:
        core._spare_check(core._spare_cmd)

    assert reply["ok"]
    assert tried == [("nl-2", True), ("nl-3", True)]
    assert made == [("home", "nl-2"), ("home", "nl-3")]
    assert applied == ["nl-2", "nl-3"]
    assert core.last_error == ""
    assert core.tunnel.out_now() == HOME_VIA
    assert not core.lock.locked()


@pytest.mark.parametrize("manual", [True, False])
def test_ошибка_только_после_исчерпания_группы(monkeypatch, manual):
    core = _core(monkeypatch)
    home = core.tunnel.home
    core.tunnel.sides = [home]
    if manual:
        core.tunnel.uplink = None

    def during():
        assert core.last_error == ""

    tried, made = _spare_confs(
        monkeypatch, core, {"nl-2": "error", "nl-3": "error"}, during=during)

    reply = core._do_start(failover=True) if manual else {"ok": core._fallback(home)}
    if manual:
        assert reply["ok"]
        core._spare_check(core._spare_cmd)
        assert core.tunnel.uplink is not None
        assert any("Ни один конфиг" in line for line in core.logged)
    else:
        assert not reply["ok"]
        assert "Ни один конфиг" in core.last_error

    assert tried == [("nl-2", True), ("nl-3", True)]
    assert made == []


def test_последняя_успешная_проба_не_дублируется_перед_применением(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)
    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "up"})
    core._conf_checks = {("home", "nl-2"): {"stamp": None, "result": "up"}}

    def reload():
        core.tunnel.delay_ms = 25
        return [(core.tunnel.home, "")]

    _reload(monkeypatch, core, reload)

    assert core._fallback(core.tunnel.home)
    assert tried == []
    assert made == [("home", "nl-2")]


def test_запасные_упорядочены_по_действительным_пробам(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_spares", service.Core._spares.__get__(core))
    data = tunnels.validate({"tunnels": [
        {"id": "home", "name": "Личный", "mode": "all", "active": "b"}]})
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto: ["a", "b", "c", "d", "e"])
    monkeypatch.setattr(core, "_conf_stamp", lambda *args: "current")
    core._conf_checks = {
        ("home", "a"): {"stamp": "current", "result": "up"},
        ("home", "c"): {"stamp": "current", "result": "error"},
        ("home", "e"): {"stamp": "old", "result": "up"},
    }

    assert core._spares("home")[1] == ["a", "d", "e", "c"]


def test_восстановившийся_основной_останавливает_перебор(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)
    core.tunnel.out = buildconfig.BLOCK_TAG
    core.tunnel.delay_ms = None
    core._back_at = 0

    def during():
        core.tunnel.delay_ms = 25
        core._back_at = 0

    tried, made = _spare_confs(
        monkeypatch, core, {"nl-2": "error", "nl-3": "up"}, during=during)

    assert core._fallback(core.tunnel.home)
    assert tried == [("nl-2", True)]
    assert made == []
    assert core.tunnel.out_now() == HOME_VIA
    assert core.last_error == ""


@pytest.mark.parametrize("answer", ["up", "error"])
@pytest.mark.parametrize("source", ["t1", "t2"])
def test_другой_основной_после_потери_выхода_только_после_пробы(
        monkeypatch, answer, source):
    core = _core(monkeypatch)
    data = _mains_data()
    for t in data["tunnels"]:
        t["enabled"] = t["id"] == source
        t["active"] = "chosen"
    switched = _failover_env(core, monkeypatch, data)
    core.tunnel.out = buildconfig.BLOCK_TAG
    tried = []
    monkeypatch.setattr(core, "_finish_test", lambda t, name, **kw:
                        tried.append((t["id"], name, kw)) or {"result": answer})
    monkeypatch.setattr(core, "_conf_stamp", lambda *args: "same")
    monkeypatch.setattr(core, "_in_use", lambda data=None:
                        {t["id"]: t["active"] for t in (data or tunnels.load())["tunnels"]})
    monkeypatch.setattr(core, "_reconnect", lambda **kw: switched.append(kw["only"]) or 100)
    target = "t2" if source == "t1" else "t1"

    result = core._failover_main(verify=True)

    assert tried == [(target, "chosen", {"alone": True})]
    assert switched == ([target] if answer == "up" else [])
    assert result == (100 if answer == "up" else None)


def test_смена_основной_карточки_останавливает_vpn_до_записи_флагов(monkeypatch):
    core = _core(monkeypatch)
    selected = []

    def only(tid):
        assert core.lock.locked()
        assert core.tunnel.uplink is None
        selected.append(tid)
        return {}, ""

    monkeypatch.setattr(core, "_only", only)

    reply = core._do_start(reconnect=True, only="t2")

    assert reply["ok"]
    assert selected == ["t2"]
    assert not core.lock.locked()


def test_исчерпание_запасных_проверяет_другую_основную_карточку(monkeypatch):
    core = _core(monkeypatch)
    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "error"})
    switched = []
    monkeypatch.setattr(core, "_failover_main",
                        lambda **kw: switched.append(kw) or 100)

    assert core._fallback(core.tunnel.home)
    assert tried == [("nl-2", True)]
    assert made == []
    assert switched == [{"verify": True}]


@pytest.mark.parametrize("change", ["command", "active", "file"])
def test_изменение_во_время_пробы_отменяет_перебор(monkeypatch, change):
    core = _core(monkeypatch)
    stamp = [1]

    def during():
        if change == "command":
            core._cmd += 1
            core._human += 1
        elif change == "active":
            target, _ = core._spares("home")
            target["active"] = "human"
        else:
            stamp[0] += 1

    tried, made = _spare_confs(
        monkeypatch, core, {"nl-2": "up", "nl-3": "up"}, during=during)
    monkeypatch.setattr(core, "_conf_stamp", lambda *args: stamp[0])

    assert not core._fallback(core.tunnel.home)
    assert tried == [("nl-2", True)]
    assert made == []
    assert core.last_error == ""


def test_ошибка_kill_switch_не_запускает_следующего_кандидата(monkeypatch):
    core = _core(monkeypatch)
    tried, made = _spare_confs(
        monkeypatch, core, {"nl-2": "up", "nl-3": "up"})
    _reload(monkeypatch, core, [])

    def reject(*args):
        raise OSError("WFP недоступен")

    monkeypatch.setattr(service.killguard, "apply", reject)

    assert not core._fallback(core.tunnel.home)
    assert tried == [("nl-2", True)]
    assert made == [("home", "nl-2")]
    assert "системную блокировку" in core.last_error


def test_основной_не_ожил_после_перезапуска_берётся_ответивший_запасной(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)
    core.tunnel.out = buildconfig.DIRECT_TAG
    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "error", "nl-3": "up"})
    home = core.tunnel.home

    def carried():
        # Процесс на запасном конфиге везёт.
        core.tunnel.delay_ms = 90
        return [(home, "")]

    seen = _reload(monkeypatch, core, carried)

    state = _rounds(core, 1)
    # До перезапуска сторожем запасные не трогаем: мог лежать процесс.
    assert core.tunnel.restarts == ["home"] and tried == []

    core._back_at = 0.0
    _rounds(core, 1, state)

    assert tried == [("nl-2", True), ("nl-3", True)]
    assert made == [("home", "nl-3")]
    assert len(seen) == 1 and seen[0]["locked"]
    assert core.tunnel.outs == [HOME_VIA]
    assert core.prober.snapshot()["out"] == HOME_VIA
    assert core.tunnel.restarts == ["home"]
    assert _said(core, "запасной nl-3.conf отвечает")
    assert "home" not in core._kicked


def test_kill_switch_основной_не_ожил_берётся_ответивший_запасной(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)
    core.tunnel.kill_switch = True
    core.tunnel.out = buildconfig.BLOCK_TAG
    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "error", "nl-3": "up"})
    home = core.tunnel.home

    def carried():
        core.tunnel.delay_ms = 90
        return [(home, "")]

    seen = _reload(monkeypatch, core, carried)

    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["home"] and tried == []

    core._back_at = 0.0
    _rounds(core, 1, state)

    assert tried == [("nl-2", True), ("nl-3", True)]
    assert made == [("home", "nl-3")]
    assert len(seen) == 1 and seen[0]["locked"]
    assert core.tunnel.outs == [HOME_VIA]
    assert core.prober.snapshot()["out"] == HOME_VIA
    assert _said(core, "запасной nl-3.conf отвечает")
    assert "home" not in core._kicked


def test_запасные_не_отвечают_выход_остаётся_в_block(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.kill_switch = True
    core.tunnel.out = buildconfig.BLOCK_TAG
    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "error", "nl-3": "error"})
    state = _rounds(core, 1)

    core._back_at = 0.0
    state = _rounds(core, 1, state)
    assert len(tried) == 2 and made == []
    assert core.tunnel.outs == []
    assert _said(core, "не отвечают — выход остаётся block")

    core._back_at = 0.0                          # круг запасных — не чаще DEAD_GAP
    _rounds(core, 1, state)
    assert len(tried) == 2


def test_туннель_по_списку_после_перезапуска_берёт_ответивший_запасной(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    asked = _corp_says(monkeypatch, core, "")
    tried, made = _spare_confs(monkeypatch, core, {"corp-2": "up"}, t=WORK_T)
    monkeypatch.setattr(core.prober, "check_plan", lambda: [
        {"id": "work", "name": "Работа", "mode": "list", "running": True,
         "dns": "10.0.0.1", "host": ""}])
    monkeypatch.setattr(core.prober, "_slow_dns",
                        lambda p, quick=False: "10.20.0.4")
    seen = _reload(monkeypatch, core, [(core.tunnel.work, "")])
    _append(log, *_corp_dead())

    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["work"] and tried == []

    _append(log, *_corp_dead())
    _rounds(core, 1, state)

    assert tried == [("corp-2", True)] and made == [("work", "corp-2")]
    assert len(seen) == 1 and seen[0]["locked"]
    assert core.tunnel.outs == [] and core.tunnel.restarts == ["work"]
    assert _said(core, "запасной corp-2.conf отвечает")
    assert "work" not in core._kicked and "work" not in core._fallback_at


def test_запасные_туннеля_по_списку_не_отвечают_выход_не_трогают(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    _corp_says(monkeypatch, core, "")
    tried, made = _spare_confs(monkeypatch, core, {"corp-2": "error"}, t=WORK_T)
    _append(log, *_corp_dead())

    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["work"] and tried == []

    _append(log, *_corp_dead())
    _rounds(core, 1, state)

    assert tried == [("corp-2", True)] and made == []
    assert core.tunnel.outs == [] and core.tunnel.restarts == ["work"]
    [line] = _said(core, "не отвечают")
    assert "выход остаётся" not in line


def test_не_поднявшийся_основной_тоже_уходит_на_запасной(monkeypatch):
    """Процесс на этом конфиге не стартует — проверять задержку не через что."""
    core = _core(monkeypatch)
    core.tunnel.side_fail = "процесс «Личный» упал на старте: bad config"
    core.tunnel.home.proc = _Proc()
    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "up"})
    _reload(monkeypatch, core, [(core.tunnel.home, "")])

    _rounds(core, 2)

    assert tried == [("nl-2", True)] and made == [("home", "nl-2")]


def test_команда_человека_посреди_проверки_запасной_не_берёт(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.out = buildconfig.DIRECT_TAG

    def human():
        core._human += 1

    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "up", "nl-3": "up"}, during=human)
    state = _rounds(core, 1)

    core._back_at = 0.0
    _rounds(core, 1, state)

    assert tried == [("nl-2", True)] and made == []


def test_запасные_по_кругу_после_активного(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_spares", service.Core._spares.__get__(core))
    data = tunnels.validate({"tunnels": [{"id": "home", "name": "Личный", "mode": "all",
                                          "active": "b"}]})
    monkeypatch.setattr(service.tunnels, "load", lambda: data)
    monkeypatch.setattr(service.tunnels, "list_confs",
                        lambda tid, proto="wg": ["a", "b", "c"])

    t, names = core._spares("home")
    assert t["id"] == "home" and names == ["c", "a"]

    data["tunnels"][0]["active"] = ""
    assert core._spares("home")[1] == ["a", "b", "c"]
    assert core._spares("нет")[1] == []


# ------------------------------------------------------- правка конфигов


def _reload(monkeypatch, core, result):
    """reload_sides туннеля: отдаёт result и запоминает, что видел в этот момент.
    result None — live_plan тоже None: на лету не выйдет."""
    seen = []

    def reload_sides(plan=None):
        seen.append({"busy": core.busy, "locked": core.lock.locked(), "plan": plan})
        return result() if callable(result) else result

    monkeypatch.setattr(core.tunnel, "live_plan",
                        lambda: None if result is None else "plan", raising=False)
    monkeypatch.setattr(core.tunnel, "reload_sides", reload_sides, raising=False)
    return seen


def test_правка_при_выключенном_vpn_ничего_не_поднимает(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    seen = _reload(monkeypatch, core, [])

    assert core._apply() == {"ok": True, "applied": "off"}

    assert seen == [] and core.tunnel.starts == 0


def test_правка_перезапускает_только_сменившийся_туннель(monkeypatch):
    core = _core(monkeypatch)
    home, work = core.tunnel.home, core.tunnel.work
    core._dead_hits = ((0.0, home.tid, "1.1.1.1"), (0.0, work.tid, "10.53.0.4"))
    core._side_after = {"home": 9e9, "work": 9e9}
    core._side_noted = {"home": 9e9, "work": 9e9}
    seen = _reload(monkeypatch, core, [(home, "")])

    reply = core._apply()

    assert reply == {"ok": True, "applied": "sides", "restarted": ["home"]}
    # Трей не сереет: busy пуст, а замок держим — сторож ждёт. Сборка — та же, что
    # решила «на лету», второй раз не собирается.
    assert seen == [{"busy": "", "locked": True, "plan": "plan"}]
    assert core.tunnel.starts == 0
    # Таймауты и пауза перезапуска были у прежнего конфига.
    assert [h[1] for h in core._dead_hits] == [work.tid]
    assert core._side_after == {"work": 9e9} and core._side_noted == {"work": 9e9}
    assert core.prober._remeasure.is_set()


def test_правка_без_смены_процессов_проверку_не_просит(monkeypatch):
    core = _core(monkeypatch)
    _reload(monkeypatch, core, [])

    assert core._apply() == {"ok": True, "applied": "sides", "restarted": []}

    assert not core.prober._remeasure.is_set()


def test_ошибка_перезапуска_туннеля_в_ответе_и_журнале(monkeypatch):
    core = _core(monkeypatch)
    _reload(monkeypatch, core, [(core.tunnel.work, "«Работа»: не удалось разрешить x")])

    reply = core._apply()

    assert reply["ok"] is False and reply["applied"] == "sides"
    assert reply["error"] == "«Работа»: не удалось разрешить x"
    assert _said(core, "!! «Работа»: не удалось разрешить x")


def test_отвергнутая_правка_на_лету_полный_перезапуск_в_том_же_ответе(monkeypatch):
    """sing-box не принял rule-set (reload_sides → None при готовом плане): ответ
    правки — уже после перезапуска, без фонового догона после «Сохранено»."""
    core = _core(monkeypatch)
    _reload(monkeypatch, core, lambda: None)
    monkeypatch.setattr(core.tunnel, "live_plan", lambda: "plan", raising=False)

    assert core._apply() == {"ok": True, "applied": "full"}

    assert core.tunnel.starts == 1


def test_полный_перезапуск_правки_при_нерабочем_основном_не_перебирает_запасные(monkeypatch):
    core = _core(monkeypatch)
    _reload(monkeypatch, core, None)
    core.tunnel.out = buildconfig.DIRECT_TAG
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: False)
    monkeypatch.setattr(core, "_try_spares",
                        lambda *args: pytest.fail("правка перебирает запасные"))

    assert core._apply() == {"ok": True, "applied": "full"}

    assert core.tunnel.starts == 1
    assert core.tunnel.out_now() == buildconfig.DIRECT_TAG


def test_сменился_основной_конфиг_полный_перезапуск(monkeypatch):
    core = _core(monkeypatch)
    _reload(monkeypatch, core, None)

    reply = core._apply()

    assert reply == {"ok": True, "applied": "full"}
    assert core.tunnel.starts == 1 and core.tunnel.uplink == OFFICE
    assert _said(core, "сменилось то, что держит основной процесс")


def test_удалён_последний_конфиг_на_живом_vpn_выключено_без_ошибки(monkeypatch):
    """Включать больше нечего: не «Переподключить?» и не NO_CONFS ошибкой в окне,
    а выключенный VPN — окно само говорит «Добавьте конфиг»."""
    core = _core(monkeypatch)
    seen = _reload(monkeypatch, core, None)
    monkeypatch.setattr(core, "_any_conf", lambda enabled_only=False: False)
    human = core._human

    reply = core._apply()

    assert reply == {"ok": True, "applied": "off", "empty": True}
    assert core.tunnel.uplink is None and core.tunnel.starts == 0 and seen == []
    assert core.last_error == ""
    # Круг сторожа, начатый до правки, не поднимает VPN обратно.
    assert core._human > human


def test_правка_на_лету_перезапускает_боковой(monkeypatch):
    core = _core(monkeypatch)
    _reload(monkeypatch, core, [(core.tunnel.home, "")])

    assert core._apply() == {"ok": True, "applied": "sides", "restarted": ["home"]}


def test_правка_посреди_круга_сторожа_перезапуск_не_делает(monkeypatch):
    """Процесс, который правка как раз перезапускает, сторож увидел бы лежащим."""
    core = _core(monkeypatch)
    core.tunnel.out = buildconfig.DIRECT_TAG
    core.tunnel.work.proc = _Proc()
    _reload(monkeypatch, core, [(core.tunnel.work, "")])

    def delay(_tag, timeout_ms=3000, deadline=None):
        core._apply()
        return None

    monkeypatch.setattr(core.tunnel, "delay", delay)

    _rounds(core, 1)

    assert core.tunnel.restarts == []
    assert not _said(core, "перезапускаю процесс") and core._side_after == {}


def test_правка_пока_идёт_включение_отказ(monkeypatch):
    monkeypatch.setattr(service, "APPLY_WAIT", 0.01)
    core = _core(monkeypatch)
    core.busy = "включаю"
    core.lock.acquire()

    assert core._apply() == {"ok": False, "error": "уже идёт: включаю"}


def test_правка_ждёт_идущую_и_применяется(monkeypatch):
    """Второй щелчок тумблера посреди живой правки первого: флаг уже записан,
    apply дожидается замка, а не отвечает «уже идёт»."""
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    core.lock.acquire()
    threading.Timer(0.1, core.lock.release).start()

    assert core._apply() == {"ok": True, "applied": "off"}


def _corp_dead():
    return (_timeout("172.15.0.228:3000", "wg-work"),
            _timeout("10.160.138.4:443", "wg-work"),
            _timeout("10.160.138.4:443", "wg-work"))


def _corp_says(monkeypatch, core, ip):
    asked = []
    monkeypatch.setattr(core.prober, "tunnel_answer", lambda tid: asked.append(tid) or ip)
    return asked


def test_таймауты_корпа_при_живом_корпе_не_перезапускают(monkeypatch, tmp_path):
    """6 октября в 12:03 таймауты корпа перезапустили sing-box, хотя корп работал."""
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    asked = _corp_says(monkeypatch, core, "10.20.0.4")
    _append(log, *_corp_dead())

    _rounds(core, 1)

    assert core.tunnel.restarts == []
    assert asked == ["work"]
    [line] = _said(core, "«Работа» отвечает")
    assert "wg-work" in line and "DNS 10.20.0.4" in line
    assert core._dead_hits == ()


def test_dns_ответил_без_адреса_не_перезапускает_и_пишет_один_раз(monkeypatch, tmp_path):
    """Правила от другой сети: таймауты пачка за пачкой, а сервер жив —
    раньше процесс перезапускался каждые DEAD_GAP."""
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    asked = _corp_says(monkeypatch, core, probe.DNS_NO_ADDR)

    for _ in range(2):
        _append(log, *_corp_dead())
        _rounds(core, 1)

    assert core.tunnel.restarts == []
    assert asked == ["work", "work"]
    [line] = _said(core, "«Работа» отвечает")
    assert f"DNS {probe.DNS_NO_ADDR}" in line and "не перезапускаю" in line


def test_dns_замолчал_после_ответа_перезапуск_и_снова_строка(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    answers = iter(["10.20.0.4", "", "10.20.0.4"])
    monkeypatch.setattr(core.prober, "tunnel_answer", lambda tid: next(answers))
    monkeypatch.setattr(service, "DEAD_GAP", 0.0)

    for _ in range(3):
        _append(log, *_corp_dead())
        _rounds(core, 1)

    assert core.tunnel.restarts == ["work"]
    assert len(_said(core, "«Работа» отвечает")) == 2


def test_таймауты_второго_по_списку_спрашивают_его_dns(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    lab = tunnel.Side("lab", "Лаб")
    lab.proc = _Alive()
    core.tunnel.sides.append(lab)
    log = _side_log(core, tmp_path, "lab")
    asked = _corp_says(monkeypatch, core, "10.30.0.4")
    _append(log, *(line.replace("wg-work", "wg-lab") for line in _corp_dead()))

    _rounds(core, 1)

    assert core.tunnel.restarts == []
    assert asked == ["lab"]
    assert _said(core, "«Лаб» отвечает")


def test_таймауты_корпа_при_молчащем_корпе_перезапускают_только_его(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    asked = _corp_says(monkeypatch, core, "")
    _append(log, *_corp_dead())

    _rounds(core, 1)

    assert core.tunnel.restarts == ["work"]
    assert core.tunnel.outs == [] and core.tunnel.starts == 0
    assert asked == ["work"]
    assert not _said(core, "отвечает")


def test_мёртвый_личный_корп_не_спрашивает(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    asked = _corp_says(monkeypatch, core, "10.20.0.4")
    _append(log, *_three_dead())

    _rounds(core, 1)

    assert core.tunnel.restarts == ["home"]
    assert asked == []


def test_живой_корп_не_сбивает_счёт_новой_сети(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    _corp_says(monkeypatch, core, "10.20.0.4")
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE - 1)

    _append(log, *_corp_dead())
    _rounds(core, 1, state)

    assert core.tunnel.starts == 1
    assert core.tunnel.uplink == HOME


def test_без_основного_упавший_по_списку_перезапускается_выход_не_трогаем(monkeypatch):
    """Нет туннеля «всё остальное»: selector out нет, выход уводить некуда."""
    core = _core(monkeypatch)
    core.tunnel.sides = [core.tunnel.work]
    core.tunnel.main_id = None
    core.tunnel.out = ""
    core.tunnel.delay_ms = 120
    core.tunnel.work.proc = _Proc()

    _rounds(core, 1)

    assert core.tunnel.restarts == ["work"]
    assert core.tunnel.outs == []
    assert core.prober._remeasure.is_set()


def test_пауза_перезапуска_у_каждого_туннеля_своя(monkeypatch):
    """Два туннеля «по списку»: пауза одного не держит другой."""
    core = _core(monkeypatch)
    second = tunnel.Side("work-2", "Склад")
    core.tunnel.sides.insert(1, second)
    core.tunnel.side_fail = "не поднялся"
    core.tunnel.work.proc = _Proc()
    second.proc = _Proc()
    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["work", "work-2"]

    core._side_after["work-2"] = 0.0            # пауза прошла только у второго
    _rounds(core, 1, state)

    assert core.tunnel.restarts == ["work", "work-2", "work-2"]
    [line] = _said(core, "жду")
    assert "«Работа»" in line


# ------------------------------------------------------------ журнал сторожа

def _said(core, text):
    return [line for line in core.logged if text in line]


def _three_dead():
    return (_timeout("1.1.1.1:443"), _timeout("8.8.8.8:443"), _timeout("9.9.9.9:443"))


def test_мёртвый_туннель_в_журнале_с_тегом_числом_и_адресами(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, _timeout("34.117.59.81:443"), _timeout("172.217.23.238:443"),
            _timeout("34.117.59.81:443"))

    _rounds(core, 1)

    [line] = _said(core, "перезапускаю процесс «Личный»")
    assert "wg-home" in line
    assert "таймаутов 3" in line
    assert "172.217.23.238, 34.117.59.81" in line


def test_мёртвый_в_паузе_пишется_один_раз(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, *_three_dead())
    state = _rounds(core, 1)

    for _ in range(3):
        _append(log, *_three_dead())
        state = _rounds(core, 1, state)

    assert len(_said(core, "жду")) == 1


def test_в_паузе_мёртвого_смена_сети_переподключает(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _append(log, *_three_dead())
    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["home"] and core.tunnel.starts == 0

    _net(core, HOME)
    for _ in range(service.UPLINK_SETTLE):
        _append(log, *_three_dead())
        state = _rounds(core, 1, state)

    assert core.tunnel.starts == 1


def test_таймауты_старой_сети_новому_туннелю_не_в_счёт(monkeypatch, tmp_path):
    """После переподключения туннель другой: два таймаута через мёртвый кабель
    и один на Wi-Fi — не три подряд."""
    core = _core(monkeypatch)
    core.tunnel.delay_ms = None
    log = _side_log(core, tmp_path)
    _append(log, _timeout("1.1.1.1:443"), _timeout("8.8.8.8:443"))
    state = _rounds(core, 1)
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE, state)
    assert core.tunnel.starts == 1

    _append(log, _timeout("9.9.9.9:443"))
    _rounds(core, 1, state)

    assert core.tunnel.restarts == []


def test_пауза_перезапуска_со_старой_сети_новую_не_держит(monkeypatch, tmp_path):
    """Личный перезапускали на кабеле; на Wi-Fi он упал — поднимать сразу, не ждать DEAD_GAP."""
    core = _core(monkeypatch)
    core.tunnel.home.proc = _Proc()
    state = _rounds(core, 1)
    assert core.tunnel.restarts == ["home"]
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE, state)
    assert core.tunnel.starts == 1

    core.tunnel.home.proc = _Proc()
    waits = len(_said(core, "перезапуска нет"))
    _rounds(core, 1, state)

    assert core.tunnel.restarts == ["home", "home"]
    assert len(_said(core, "перезапуска нет")) == waits


def test_без_шлюза_мёртвый_не_перезапускает(monkeypatch, tmp_path):
    """Wi-Fi отвалился или компьютер проснулся: таймауты от сети, а не от
    туннеля, и без сети перезапуск ничего не даст."""
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _net(core, (None, ""))
    _append(log, *_three_dead())
    core.tunnel.work.proc = _Proc()

    _rounds(core, 3)

    assert core.tunnel.restarts == [] and core.tunnel.outs == []
    assert not _said(core, "перезапускаю")
    assert not _said(core, "жду")


def test_таймауты_без_шлюза_не_копятся(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path)
    _net(core, (None, ""))
    _append(log, _timeout("1.1.1.1:443"), _timeout("8.8.8.8:443"))
    state = _rounds(core, 1)

    _net(core, OFFICE)
    _append(log, _timeout("9.9.9.9:443"))
    _rounds(core, 1, state)

    assert core.tunnel.restarts == []


def _closed(addr, secs="1m2s", cid="1403902503", local=""):
    where = f"{local}->{addr}" if local else addr
    return (f"+0300 2026-11-20 21:48:08 ERROR [{cid} {secs}] connection: "
            f"connection download closed: close tcp {where}: endpoint not connected\n")


def _open_conn(cid, tag, addr="45.95.201.33:443"):
    return (f"+0300 2026-11-20 21:47:40 INFO [{cid} 1ms] outbound/socks[{tag}]: "
            f"outbound connection to {addr}\n")


def test_обрыв_долгих_соединений_перезапускает_только_свой_туннель(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    _corp_says(monkeypatch, core, "")
    _append(log, _closed("104.18.11.66:443", "1m57s"), _closed("17.253.37.210:443", "37.12s"))

    _rounds(core, 1)

    assert core.tunnel.restarts == ["work"]
    [line] = _said(core, "перезапускаю процесс «Работа»")
    assert "оборвались долгие соединения" in line and "wg-work" in line
    assert "17.253.37.210" in line and "104.18.11.66" in line


def test_обрыв_при_живом_запасном_не_перезапускает(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    core.tunnel.delay_ms = 80
    log = _side_log(core, tmp_path, "work")
    _corp_says(monkeypatch, core, "")
    _append(log, _closed("104.18.11.66:443", "1m57s"), _closed("17.253.37.210:443", "37.12s"))

    _rounds(core, 1)

    assert core.tunnel.restarts == []
    [line] = _said(core, "но туннель отвечает")
    assert "«Работа»" in line


def test_короткое_закрытие_и_одиночный_обрыв_не_перезапускают(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _side_log(core, tmp_path, "work")
    _corp_says(monkeypatch, core, "")
    _append(log, _closed("104.18.11.66:443", "1.15s"), _closed("17.253.37.210:443", "1m57s"),
            _closed("8.211.8.172:443", "115ms"))

    _rounds(core, 1)

    assert core.tunnel.restarts == []


def test_обрыв_при_живом_туннеле_пишется_один_раз_и_не_переключает(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    core.tunnel.delay_ms = 120
    log = _side_log(core, tmp_path, "home")
    _append(log, _closed("104.18.11.66:443"), _closed("17.253.37.210:443"))
    state = _rounds(core, 1)

    _append(log, _closed("104.18.11.66:443"), _closed("17.253.37.210:443"))
    _rounds(core, 1, state)

    assert core.tunnel.restarts == [] and core.tunnel.outs == []
    [line] = _said(core, "но туннель отвечает")
    assert "«Личный»" in line


def test_обрыв_основного_по_журналу_основного_узнаёт_свой_туннель(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    core.tunnel.delay_ms = None
    log = _sing_log(core, tmp_path)
    _append(log, _open_conn("111", "socks2-home"), _open_conn("222", "socks-home"))
    _rounds(core, 1)

    _append(log, _closed("45.95.201.33:443", "27.25s", cid="111", local="172.19.0.1:61005"),
            _closed("170.33.12.244:443", "28.30s", cid="222", local="172.19.0.1:58403"))
    _rounds(core, 1)

    assert core.tunnel.restarts == ["home"]
    assert core.tunnel.outs == [buildconfig.DIRECT_TAG]
    [line] = _said(core, "оборвались долгие соединения")
    assert "wg-home" in line and "170.33.12.244" in line


def test_обрыв_соединения_неизвестного_туннеля_не_перезапускает(monkeypatch, tmp_path):
    core = _core(monkeypatch)
    log = _sing_log(core, tmp_path)
    _append(log, _closed("45.95.201.33:443", "27.25s", cid="111", local="172.19.0.1:61005"),
            _closed("170.33.12.244:443", "28.30s", cid="222", local="172.19.0.1:58403"))

    _rounds(core, 1)

    assert core.tunnel.restarts == [] and core.tunnel.outs == []


def test_молчащий_dns_уводит_выход_только_после_проверки(monkeypatch):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service.threading, "Thread", SyncThread)
    asked = []
    monkeypatch.setattr(core.prober, "check_now", lambda **kwargs: asked.append(kwargs))
    monkeypatch.setattr(core.prober, "tun_dns_dead", lambda: True)

    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    assert asked == [{"wait": 0}]
    assert _said(core, "молчит DNS")

    clock[0] += service.SILENT_FAST * 2
    assert not core._silent_main(core.tunnel.home, HOME_VIA)

    core.prober.set(check_seq=1, check_gen=core.prober.route_gen(),
                    check_at=clock[0], exit_ip="", exit_state="unknown")
    assert not core._silent_main(core.tunnel.home, HOME_VIA)
    clock[0] += service.SILENT_FAST
    assert core._silent_main(core.tunnel.home, HOME_VIA)


def test_живой_dns_не_трогает_основной(monkeypatch):
    core = _core(monkeypatch)
    _corp_says(monkeypatch, core, "")
    monkeypatch.setattr(core.prober, "tun_dns_dead", lambda: False)

    _rounds(core, 2)

    assert core.tunnel.outs == [] and core.tunnel.restarts == []


def test_отказ_doh_при_живом_выходе_пересобирает_на_tcp(monkeypatch, _dns_file):
    core = _core(monkeypatch)
    clock = [1000.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(probe, "TUN_DNS_EVERY", 100.0)
    monkeypatch.setattr(core.prober, "check_now", lambda **kwargs: None)
    reconnects, flushes = [], []
    monkeypatch.setattr(core, "_reconnect",
                        lambda *args, **kwargs: reconnects.append(1) or 0.0)
    monkeypatch.setattr(service.winnet, "flush_dns", lambda: flushes.append(1))
    core.prober._dns_ok = clock[0]
    core.prober._dns_fails = service.DNS_FAIL_HITS
    core.prober.set(check_seq=1, check_gen=core.prober.route_gen(),
                    check_at=clock[0], exit_ip="203.0.113.9",
                    exit_state="tunnel")

    assert not core._silent_main(core.tunnel.home, HOME_VIA)

    assert _dns_file.exists()
    assert service.buildconfig.public_dns_type() == "tcp"
    assert reconnects == [1] and flushes == [1]
    assert _said(core, "пересобираю DNS на TCP 53")


def test_смена_сети_возвращает_doh(monkeypatch, _dns_file):
    core = _core(monkeypatch)
    _dns_file.write_text("1\n", encoding="utf-8")
    _net(core, HOME)

    state = _rounds(core, service.UPLINK_SETTLE - 1)
    assert _dns_file.exists()
    _rounds(core, 1, state)

    assert not _dns_file.exists()
    assert _said(core, "DNS снова через DoH")


def test_ручное_включение_возвращает_doh(monkeypatch, _dns_file):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    _dns_file.write_text("1\n", encoding="utf-8")

    assert core._do_start("p") == {"ok": True}

    assert not _dns_file.exists()
    assert _said(core, "DNS снова через DoH")


def test_включенный_туннель_отметку_doh_не_трогает(monkeypatch, _dns_file):
    core = _core(monkeypatch)
    _dns_file.write_text("1\n", encoding="utf-8")

    assert core._do_start("p") == {"ok": True}

    assert _dns_file.exists()


def test_выключенный_туннель_выход_в_статусе_пуст(monkeypatch):
    core = _core(monkeypatch)
    _rounds(core, 1)
    assert core.prober.snapshot()["out"] == HOME_VIA

    core.tunnel.uplink = None
    _rounds(core, 1)

    assert core.prober.snapshot()["out"] == ""


def test_команда_log_сводит_журналы_по_времени(monkeypatch, tmp_path):
    """Строки туннелей помечены именами тех, что подняли при включении."""
    core = _core(monkeypatch)
    monkeypatch.setattr(service.paths, "LOGS", str(tmp_path))
    monkeypatch.setattr(service, "SERVICE_LOG", str(tmp_path / "service.log"))
    (tmp_path / "vpn-2026-10-06_090000.log").write_text(
        "+0300 2026-10-06 09:00:01 INFO a\n+0300 2026-10-06 09:00:05 INFO c\n",
        encoding="utf-8")
    (tmp_path / "tunnel-work-2026-10-06_090000.log").write_text(
        "+0300 2026-10-06 09:00:03 ERROR b\n  трассировка\n", encoding="utf-8")
    (tmp_path / "tunnel-home-2026-10-06_090000.log").write_text(
        "+0300 2026-10-06 09:00:09 WARN d\n", encoding="utf-8")

    lines = core._tail_log(4)

    assert lines == ["[Работа] +0300 2026-10-06 09:00:03 ERROR b",
                     "[Работа]   трассировка",
                     "+0300 2026-10-06 09:00:05 INFO c",
                     "[Личный] +0300 2026-10-06 09:00:09 WARN d"]


def test_повторы_пишутся_с_номером(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.fail = True
    _net(core, HOME)

    _rounds(core, service.UPLINK_SETTLE + service.RECONNECT_TRIES * 3)

    n = service.RECONNECT_TRIES
    assert _said(core, f"повтор 1 из {n}")
    assert _said(core, f"повтор {n} из {n}")


def test_время_подъёма_туннеля_в_журнале(monkeypatch):
    core = _core(monkeypatch)

    assert core._do_start("p") == {"ok": True}
    core.tunnel.fail = True
    core._do_start("p")

    assert _said(core, "туннель поднят за")
    assert _said(core, "не поднялся (за")


def test_после_подъёма_проверяет_конфиги_живых_туннелей(monkeypatch):
    """19.11: добавили 21 конфиг и сразу включили VPN — активный конфиг ждал
    конца общей очереди проверок и держал «проверяю…» минутами."""
    core = _core(monkeypatch)
    checked = []
    monkeypatch.setattr(core, "_test_active", checked.append)

    assert core._do_start("p") == {"ok": True}

    assert checked == ["work", "home"]


def test_включение_не_перебирает_резервы_под_замком(monkeypatch):
    core = _core(monkeypatch)
    checked = []
    monkeypatch.setattr(core, "_spares",
                        lambda tid, *a, **k: ({"id": tid, "name": "Личный",
                                               "active": "a", "proto": "wg"}, ["b"]))
    monkeypatch.setattr(core, "_spare_works",
                        lambda tid: checked.append(("works", tid)) or True)
    monkeypatch.setattr(core, "_try_spares",
                        lambda *args, **kwargs: checked.append(("spares",)) or {"ok": True})

    assert core._do_start("p") == {"ok": True}

    assert checked == []


def test_переподключение_сторожа_резервы_не_перебирает(monkeypatch):
    core = _core(monkeypatch)
    core._cmd = core._human = core._round_human = 0
    tried = []
    monkeypatch.setattr(core, "_spares",
                        lambda tid, *a, **k: ({"id": tid, "name": "Личный",
                                               "active": "a", "proto": "wg"}, ["b"]))
    monkeypatch.setattr(core, "_spare_works", lambda tid: False)
    monkeypatch.setattr(core, "_try_spares",
                        lambda *args, **kwargs: tried.append("перебор")
                        or {"ok": False, "error": "нет"})

    core._do_start(reconnect=True)

    assert tried == []


def test_ручное_включение_резервы_перебирает(monkeypatch):
    core = _core(monkeypatch)
    core._cmd = core._human = core._round_human = 0
    tried = []
    monkeypatch.setattr(core, "_spares",
                        lambda tid, *a, **k: ({"id": tid, "name": "Личный",
                                               "active": "a", "proto": "wg"}, ["b"]))
    monkeypatch.setattr(core, "_spare_works", lambda tid, **kwargs: False)
    monkeypatch.setattr(core, "_try_spares",
                        lambda *args, **kwargs: tried.append("перебор")
                        or {"ok": False, "error": "нет"})

    assert core._do_start(failover=True) == {"ok": True}
    core._spare_check(core._spare_cmd)

    assert tried == ["перебор"]


@pytest.mark.parametrize("out, started, previous, expected", [
    (HOME_VIA, 100.0, {}, 0),
    (HOME_VIA, 100.0, {"check_gen": -1}, 1),
    (HOME_VIA, 100.0, {"check_at": 200.0 - probe.NET_TTL - 1}, 1),
    (HOME_VIA, 190.0, {"check_at": 189.0}, 1),
    (HOME_VIA, 100.0, {"exit_state": "direct"}, 1),
    (HOME_VIA, 100.0, {"exit_is_peer": False}, 1),
    (buildconfig.DIRECT_TAG, 100.0, {}, 1),
])
def test_ранняя_проверка_резерва_переиспользует_только_свежий_выход(
        monkeypatch, out, started, previous, expected):
    core = _core(monkeypatch)
    core.tunnel.out = out
    core.tunnel.delay_ms = 25
    core.tunnel.home.started = started
    monkeypatch.setattr(service.time, "monotonic", lambda: 200.0)
    monkeypatch.setattr(core, "_spares", lambda tid: ({"id": tid}, ["backup"]))
    p = core.prober
    p.set(out=HOME_VIA)
    confirmed = {"exit_state": "tunnel", "exit_is_peer": True, "check_at": 200.0}
    p.set(**({"check_gen": p.route_gen()} | confirmed | previous))
    remeasure = p.remeasure
    calls = []

    def confirm():
        calls.append(p.route_gen())
        remeasure()
        p.set(check_gen=p.route_gen(), **confirmed)

    monkeypatch.setattr(p, "remeasure", confirm)

    core._spare_check(core._cmd)

    assert len(calls) == expected
    assert p.net_fresh() and core.tunnel.out == HOME_VIA


def test_команда_start_включает_перебор(monkeypatch):
    core = _core(monkeypatch)
    seen = []

    def fake(profile="", **kwargs):
        seen.append((profile, kwargs))
        return {"ok": True}

    monkeypatch.setattr(core, "_do_start", fake)

    assert core._handle("start", {}, False) == {"ok": True}
    assert core._handle("start-only", {"tunnel": "home"}, False) == {"ok": True}

    assert seen == [("", {"wake": True, "failover": True, "auto": True}),
                    ("", {"only": "home", "failover": True, "auto": True})]


def _start_only_env(monkeypatch, tmp_path, data=None):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    monkeypatch.setattr(paths, "RUN", str(tmp_path))
    monkeypatch.setattr(paths, "SINGBOX", __file__)
    monkeypatch.setattr(paths, "TUNNELS_JSON", str(tmp_path / "tunnels.json"))
    monkeypatch.setattr(paths, "CONF_TUNNELS", str(tmp_path / "tunnels"))
    wg = ("[Interface]\nPrivateKey = x\nAddress = 10.0.0.2/32\n\n"
          "[Peer]\nPublicKey = y\nEndpoint = 203.0.113.9:51820\n"
          "AllowedIPs = 0.0.0.0/0\n")
    bypass = tmp_path / "bypass.exe"
    bypass.touch()
    if data is None:
        data = {"kill_switch": True, "tunnels": [
            {"id": "work", "name": "Работа", "mode": "list", "enabled": False,
             "active": "corp", "include": ["corp.example"], "exclude": []},
            {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
             "active": "nl", "exclude_apps": [str(bypass)]}]}
    confs = {}
    for t in data["tunnels"]:
        t["active"] = "cfg"
        os.makedirs(tunnels.conf_dir(t["id"]), exist_ok=True)
        conf = tunnels.conf_path(t["id"], "cfg")
        with open(conf, "w", encoding="utf-8") as fh:
            fh.write(wg)
        confs[t["id"]] = conf
    tunnels.save(data)
    return core, confs, bypass


def test_start_only_list_preserves_kill_switch_policy(monkeypatch, wfp, tmp_path):
    core, confs, bypass = _start_only_env(monkeypatch, tmp_path)

    was, err = core._only("work")

    assert err == ""
    saved = tunnels.load()
    killguard.apply(saved, 42)
    assert wfp.layer
    assert any(action == killguard.BLOCK and not conditions
               for _, action, conditions in wfp.rules)
    permitted = {conditions[0].filename
                 for _, action, conditions in wfp.rules
                 if action == killguard.PERMIT and conditions
                 and getattr(conditions[0], "filename", "")}
    assert os.path.abspath(str(bypass)) not in permitted

    out = tmp_path / "config.json"
    built = buildconfig.build(saved, confs, str(out), log=lambda _line: None)
    config = json.loads(out.read_text(encoding="utf-8"))
    selector = next(o for o in config["outbounds"]
                    if o["tag"] == buildconfig.OUT_TAG)
    work_via = buildconfig.via_tag("work")
    home_via = buildconfig.via_tag("home")
    assert [tid for tid, _ in built] == ["work"]
    assert selector["default"] == buildconfig.BLOCK_TAG
    assert work_via in selector["outbounds"]
    assert config["route"]["final"] == buildconfig.OUT_TAG
    assert {"rule_set": [buildconfig.rules_tag("work")],
            "outbound": work_via} in config["route"]["rules"]
    work_set = json.loads(open(buildconfig.rule_set_json(
        buildconfig.rules_tag("work")), encoding="utf-8").read())
    assert "corp.example" in json.dumps(work_set)
    home_rules = [r for r in config["route"]["rules"]
                  if r.get("outbound") == home_via]
    assert home_rules == [{"rule_set": [buildconfig.rules_tag("home")],
                           "outbound": home_via}]
    home_set = json.loads(open(buildconfig.rule_set_json(
        buildconfig.rules_tag("home")), encoding="utf-8").read())
    assert home_set["rules"] == []
    assert {"ip_cidr": buildconfig.LOCAL_NETS,
            "outbound": buildconfig.DIRECT_TAG} in config["route"]["rules"]

    live = tunnel.Tunnel.__new__(tunnel.Tunnel)
    live.main_id = None
    live.sides = []
    assert live.away() == buildconfig.BLOCK_TAG

    with open(paths.TUNNELS_JSON, "w", encoding="utf-8") as fh:
        fh.write("{")
    assert live.away() == buildconfig.BLOCK_TAG

    with monkeypatch.context() as patch:
        def unreadable():
            raise OSError("tunnels.json недоступен")
        patch.setattr(tunnels, "load", unreadable)
        assert live.away() == buildconfig.BLOCK_TAG

    tunnels.save({**saved, "kill_switch": False})
    assert live.away() == buildconfig.DIRECT_TAG
    tunnels.save(saved)

    assert {t["id"]: t["enabled"] for t in saved["tunnels"]} == {
        "work": True, "home": False}
    assert saved["kill_switch_main"] == "home"

    core._restore_flags(was)

    restored = tunnels.load()
    assert {t["id"]: t["enabled"] for t in restored["tunnels"]} == {
        "work": False, "home": True}
    assert "kill_switch_main" not in restored


def test_start_only_list_scope_not_sticky(monkeypatch, wfp, tmp_path):
    core, _, _ = _start_only_env(monkeypatch, tmp_path)
    monkeypatch.setattr(core, "_flush_paths", lambda: None)
    monkeypatch.setattr(core, "_probe_now", lambda: None)

    was, err = core._only("work")
    assert err == "" and was
    core._stop_locked(release_guard=True)

    assert "kill_switch_main" not in tunnels.load()
    assert wfp.rules == []

    was, err = core._only("work")
    assert err == ""
    core._set_enabled("work", False)

    disabled = tunnels.load()
    assert "kill_switch_main" not in disabled
    assert not killguard.enabled(disabled)

    for scope, home_on, kill in (("missing", False, True),
                                 ("work", False, True),
                                 ("home", True, True),
                                 (7, False, True),
                                 ("home", False, False)):
        data = {"kill_switch": kill, "kill_switch_main": scope, "tunnels": [
            {"id": "work", "name": "Работа", "mode": "list", "enabled": True},
            {"id": "home", "name": "Личный", "mode": "all", "enabled": home_on}]}
        assert "kill_switch_main" not in tunnels.validate(data)

    never = {"kill_switch": True, "tunnels": [
        {"id": "work", "name": "Работа", "mode": "list", "enabled": True,
         "active": "cfg"},
        {"id": "home", "name": "Личный", "mode": "all", "enabled": False}]}
    tunnels.save(never)
    assert tunnels.guard_main(tunnels.load()) is None
    _, err = core._only("work")
    assert err == ""
    assert "kill_switch_main" not in tunnels.load()

    another = {"kill_switch": True, "kill_switch_main": "home", "tunnels": [
        {"id": "work", "name": "Работа", "mode": "list", "enabled": True,
         "active": "cfg"},
        {"id": "home", "name": "Личный", "mode": "all", "enabled": False},
        {"id": "other", "name": "Новый", "mode": "all", "enabled": True}]}
    picked = tunnels.validate(another)
    assert "kill_switch_main" not in picked
    assert tunnels.guard_main(picked) is None
    assert tunnels.main_on(picked)["id"] == "other"

    picked_confs = {}
    for t in picked["tunnels"]:
        os.makedirs(tunnels.conf_dir(t["id"]), exist_ok=True)
        conf = tunnels.conf_path(t["id"], "cfg")
        with open(conf, "w", encoding="utf-8") as fh:
            fh.write("[Interface]\nPrivateKey = x\nAddress = 10.0.0.2/32\n\n"
                     "[Peer]\nPublicKey = y\nEndpoint = 203.0.113.9:51820\n"
                     "AllowedIPs = 0.0.0.0/0\n")
        picked_confs[t["id"]] = conf
    out = tmp_path / "another.json"
    buildconfig.build(picked, picked_confs, str(out), log=lambda _line: None)
    config = json.loads(out.read_text(encoding="utf-8"))
    selector = next(o for o in config["outbounds"]
                    if o["tag"] == buildconfig.OUT_TAG)
    assert selector["default"] == buildconfig.via_tag("other")
    assert selector["default"] != buildconfig.BLOCK_TAG


@pytest.mark.parametrize("where", ["preflight", "start"])
def test_start_only_route_retry(monkeypatch, wfp, tmp_path, where):
    core, _, _ = _start_only_env(monkeypatch, tmp_path)
    monkeypatch.setattr(core, "_flush_paths", lambda: None)
    monkeypatch.setattr(core, "_probe_now", lambda: None)
    monkeypatch.setattr(service.winnet, "default_route", lambda: (None, ""))
    real_start = core.tunnel.start
    if where == "preflight":
        monkeypatch.setattr(service.winnet, "route_status",
                            lambda: (service.winnet.ROUTE_NONE, None, ""))
    else:
        monkeypatch.setattr(service.winnet, "route_status",
                            lambda: (service.winnet.ROUTE_OK, *OFFICE))

        def start(_profile):
            core.tunnel.start_route = service.winnet.ROUTE_NONE
            return tunnel.NO_ROUTE
        monkeypatch.setattr(core.tunnel, "start", start)
    before = {t["id"]: t["enabled"] for t in tunnels.load()["tunnels"]}
    assert "kill_switch_main" not in tunnels.load()
    killguard.apply(tunnels.load(), 42)
    guarded = list(wfp.rules)
    guarded_layer = wfp.layer

    reply = core._do_start(only="work", failover=True)

    assert reply["ok"] is False and reply.get("retrying") is True
    assert core._retry_left == service.RECONNECT_TRIES
    assert core._retry_only == "work"
    assert core.tunnel.starts == 0
    assert wfp.rules == guarded and wfp.layer == guarded_layer
    pending = tunnels.load()
    assert {t["id"]: t["enabled"] for t in pending["tunnels"]} == before
    assert "kill_switch_main" not in pending
    assert tunnels.find(pending, "work")["active"] == "cfg"

    if where == "start":
        monkeypatch.setattr(core.tunnel, "start", real_start)
    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_OK, *HOME))
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])
    core._watch_once(None, 0, 0.0)

    saved = tunnels.load()
    assert {t["id"]: t["enabled"] for t in saved["tunnels"]} == {
        "work": True, "home": False}
    assert core.tunnel.starts == 1
    assert core.tunnel.uplink == HOME
    assert tunnels.find(saved, "work")["active"] == "cfg"
    assert saved["kill_switch_main"] == "home"
    assert core._retry_only == ""
    killguard.apply(saved, 42)
    assert any(action == killguard.BLOCK and not conditions
               for _, action, conditions in wfp.rules)


def test_start_only_route_retry_cancelled(monkeypatch, wfp, tmp_path):
    core, _, _ = _start_only_env(monkeypatch, tmp_path)
    monkeypatch.setattr(core, "_flush_paths", lambda: None)
    monkeypatch.setattr(core, "_probe_now", lambda: None)
    monkeypatch.setattr(service.winnet, "default_route", lambda: (None, ""))
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_NONE, None, ""))
    before = {t["id"]: t["enabled"] for t in tunnels.load()["tunnels"]}
    active = tunnels.find(tunnels.load(), "work")["active"]

    reply = core._do_start(only="work", failover=True)
    assert reply["ok"] is False and reply.get("retrying") is True
    assert core._retry_left == service.RECONNECT_TRIES
    assert core._retry_only == "work"

    assert core._do_stop() == {"ok": True}
    assert core._retry_left == 0 and core._retry_only == ""
    stopped = tunnels.load()
    assert {t["id"]: t["enabled"] for t in stopped["tunnels"]} == before
    assert tunnels.find(stopped, "work")["active"] == active
    assert "kill_switch_main" not in stopped

    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_OK, *HOME))
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])
    _rounds(core, service.RECONNECT_TRIES * 3)

    assert core.tunnel.starts == 0
    assert core.tunnel.uplink is None
    assert core._retry_left == 0 and core._retry_only == ""
    saved = tunnels.load()
    assert {t["id"]: t["enabled"] for t in saved["tunnels"]} == before
    assert tunnels.find(saved, "work")["active"] == active
    assert "kill_switch_main" not in saved


@pytest.mark.parametrize("where", ["preflight", "start"])
def test_start_only_route_retry_restores_flags_on_exhaustion(
        monkeypatch, wfp, tmp_path, where):
    core, _, _ = _start_only_env(monkeypatch, tmp_path)
    monkeypatch.setattr(core, "_flush_paths", lambda: None)
    monkeypatch.setattr(core, "_probe_now", lambda: None)
    monkeypatch.setattr(service.winnet, "default_route", lambda: (None, ""))
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_NONE, None, ""))
    if where == "start":
        monkeypatch.setattr(service.winnet, "route_status",
                            lambda: (service.winnet.ROUTE_OK, *OFFICE))

        def start(_profile):
            core.tunnel.start_route = service.winnet.ROUTE_NONE
            return tunnel.NO_ROUTE
        monkeypatch.setattr(core.tunnel, "start", start)
    before = {t["id"]: t["enabled"] for t in tunnels.load()["tunnels"]}
    active = tunnels.find(tunnels.load(), "work")["active"]
    killguard.apply(tunnels.load(), 42)
    guarded, guarded_layer = list(wfp.rules), wfp.layer
    failovers = []
    monkeypatch.setattr(core, "_failover_main",
                        lambda *a, **k: failovers.append(True) or 0.0)

    reply = core._do_start(only="work", failover=True)
    assert reply["ok"] is False and reply.get("retrying") is True
    assert core._retry_left == service.RECONNECT_TRIES
    assert core._retry_only == "work"

    _rounds(core, service.RECONNECT_TRIES + 1)

    assert core._retry_left == 0 and core._retry_only == ""
    assert core.tunnel.starts == 0
    assert failovers == []
    exhausted = tunnels.load()
    assert {t["id"]: t["enabled"] for t in exhausted["tunnels"]} == before
    assert tunnels.find(exhausted, "work")["active"] == active
    assert "kill_switch_main" not in exhausted
    assert wfp.rules == guarded and wfp.layer == guarded_layer

    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_OK, *HOME))
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])
    _rounds(core, service.RECONNECT_TRIES * 3)

    assert core.tunnel.starts == 0
    assert core.tunnel.uplink is None
    assert core._retry_left == 0 and core._retry_only == ""
    assert failovers == []
    saved = tunnels.load()
    assert {t["id"]: t["enabled"] for t in saved["tunnels"]} == before
    assert tunnels.find(saved, "work")["active"] == active
    assert "kill_switch_main" not in saved
    assert wfp.rules == guarded and wfp.layer == guarded_layer


@pytest.mark.parametrize("bad", ["unknown", "missing-conf"])
def test_start_only_invalid_selection_never_queues_route_retry(
        monkeypatch, wfp, tmp_path, bad):
    core, confs, _ = _start_only_env(monkeypatch, tmp_path)
    monkeypatch.setattr(core, "_flush_paths", lambda: None)
    monkeypatch.setattr(core, "_probe_now", lambda: None)
    monkeypatch.setattr(service.winnet, "default_route", lambda: (None, ""))
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_NONE, None, ""))
    if bad == "unknown":
        tid = "nope"
    else:
        tid = "work"
        os.remove(confs["work"])
    with open(paths.TUNNELS_JSON, "rb") as fh:
        before = fh.read()
    killguard.apply(tunnels.load(), 42)
    guarded, guarded_layer = list(wfp.rules), wfp.layer

    reply = core._do_start(only=tid, failover=True)

    assert reply["ok"] is False and "retrying" not in reply
    assert core._retry_left == 0 and core._retry_only == ""
    with open(paths.TUNNELS_JSON, "rb") as fh:
        assert fh.read() == before
    assert wfp.rules == guarded and wfp.layer == guarded_layer

    _net(core, HOME)
    monkeypatch.setattr(service.winnet, "default_route", lambda: HOME)
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_OK, *HOME))
    monkeypatch.setattr(service.winnet, "iface_addrs",
                        lambda _idx: ["192.168.0.10"])
    _rounds(core, service.RECONNECT_TRIES * 3)

    assert core.tunnel.starts == 0
    assert core.tunnel.uplink is None
    assert core._retry_left == 0 and core._retry_only == ""
    with open(paths.TUNNELS_JSON, "rb") as fh:
        assert fh.read() == before
    assert wfp.rules == guarded and wfp.layer == guarded_layer


def test_start_only_wmi_failure_is_not_a_missing_route(monkeypatch, wfp, tmp_path):
    core, _, _ = _start_only_env(monkeypatch, tmp_path)
    monkeypatch.setattr(core, "_flush_paths", lambda: None)
    monkeypatch.setattr(core, "_probe_now", lambda: None)
    monkeypatch.setattr(service.winnet, "route_status",
                        lambda: (service.winnet.ROUTE_FAILED, None, ""))
    before = {t["id"]: t["enabled"] for t in tunnels.load()["tunnels"]}

    reply = core._do_start(only="work", failover=True)

    assert reply == {"ok": False, "error": tunnel.ROUTE_UNKNOWN}
    assert core._retry_left == 0 and core._retry_only == ""
    saved = tunnels.load()
    assert {t["id"]: t["enabled"] for t in saved["tunnels"]} == before
    assert "kill_switch_main" not in saved


def test_start_only_list_with_kill_switch_disabled(monkeypatch, wfp, tmp_path):
    data = {"kill_switch": False, "tunnels": [
        {"id": "work", "name": "Работа", "mode": "list", "enabled": False,
         "include": ["corp.example"], "exclude": []},
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "exclude_apps": []}]}
    core, confs, _ = _start_only_env(monkeypatch, tmp_path, data)

    raw = json.loads(open(paths.TUNNELS_JSON, encoding="utf-8").read())
    raw["kill_switch_main"] = "home"
    with open(paths.TUNNELS_JSON, "w", encoding="utf-8") as fh:
        json.dump(raw, fh)
    assert "kill_switch_main" not in tunnels.load()

    was, err = core._only("work")

    assert err == ""
    saved = tunnels.load()
    assert {t["id"]: t["enabled"] for t in saved["tunnels"]} == {
        "work": True, "home": False}
    assert "kill_switch_main" not in saved
    assert tunnels.guard_main(saved) is None
    assert not killguard.enabled(saved)

    killguard.apply(saved, 42)
    assert wfp.rules == []
    assert not wfp.layer

    out = tmp_path / "off.json"
    built = buildconfig.build(saved, confs, str(out), log=lambda _line: None)
    config = json.loads(out.read_text(encoding="utf-8"))
    selector = next(o for o in config["outbounds"]
                    if o["tag"] == buildconfig.OUT_TAG)
    work_via = buildconfig.via_tag("work")
    home_via = buildconfig.via_tag("home")
    assert [tid for tid, _ in built] == ["work"]
    assert selector["default"] == buildconfig.DIRECT_TAG
    assert selector["default"] != buildconfig.BLOCK_TAG
    assert config["route"]["final"] == buildconfig.OUT_TAG
    assert {"rule_set": [buildconfig.rules_tag("work")],
            "outbound": work_via} in config["route"]["rules"]
    work_set = json.loads(open(buildconfig.rule_set_json(
        buildconfig.rules_tag("work")), encoding="utf-8").read())
    assert "corp.example" in json.dumps(work_set)
    home_rules = [r for r in config["route"]["rules"]
                  if r.get("outbound") == home_via]
    assert home_rules == [{"rule_set": [buildconfig.rules_tag("home")],
                           "outbound": home_via}]
    home_set = json.loads(open(buildconfig.rule_set_json(
        buildconfig.rules_tag("home")), encoding="utf-8").read())
    assert home_set["rules"] == []
    assert {"ip_cidr": buildconfig.LOCAL_NETS,
            "outbound": buildconfig.DIRECT_TAG} in config["route"]["rules"]

    live = tunnel.Tunnel.__new__(tunnel.Tunnel)
    live.main_id = None
    live.sides = []
    assert live.away() == buildconfig.DIRECT_TAG

    core._restore_flags(was)
    restored = tunnels.load()
    assert {t["id"]: t["enabled"] for t in restored["tunnels"]} == {
        "work": False, "home": True}
    assert "kill_switch_main" not in restored


def test_start_only_stop_release_failure_keeps_scope(monkeypatch, wfp, tmp_path):
    core, _, _ = _start_only_env(monkeypatch, tmp_path)
    monkeypatch.setattr(core, "_flush_paths", lambda: None)
    monkeypatch.setattr(core, "_probe_now", lambda: None)

    was, err = core._only("work")
    assert err == ""

    def boom():
        raise OSError("WFP недоступен")

    monkeypatch.setattr(killguard, "release", boom)
    result = core._stop_locked(release_guard=True)

    assert result["ok"] is False
    after = tunnels.load()
    assert tunnels.guard_main(after)["id"] == "home"
    assert killguard.enabled(after)


def test_start_only_switch_keeps_established_guard(monkeypatch, wfp, tmp_path):
    data = {"kill_switch": True, "tunnels": [
        {"id": "work", "name": "Работа", "mode": "list", "enabled": False,
         "include": ["corp.example"], "exclude": []},
        {"id": "work2", "name": "Второй", "mode": "list", "enabled": False,
         "include": ["corp2.example"], "exclude": []},
        {"id": "home", "name": "Личный", "mode": "all", "enabled": True,
         "exclude_apps": []}]}
    core, _, _ = _start_only_env(monkeypatch, tmp_path, data)

    was, err = core._only("work")
    assert err == ""
    was2, err = core._only("work2")
    assert err == ""

    saved = tunnels.load()
    assert {t["id"]: t["enabled"] for t in saved["tunnels"]} == {
        "work": False, "work2": True, "home": False}

    killguard.apply(saved, 42)
    assert any(action == killguard.BLOCK and not conditions
               for _, action, conditions in wfp.rules)
    assert tunnels.guard_main(saved)["id"] == "home"
    assert saved["kill_switch_main"] == "home"

    core._restore_flags(was2)
    back = tunnels.load()
    assert {t["id"]: t["enabled"] for t in back["tunnels"]} == {
        "work": True, "work2": False, "home": False}
    assert back["kill_switch_main"] == "home"

    core._restore_flags(was)
    assert "kill_switch_main" not in tunnels.load()


def test_фоновые_пути_не_включают_перебор_сами():
    for fn in (service.Core._do_start, service.Core._start_locked,
               service.Core._apply_locked):
        assert inspect.signature(fn).parameters["failover"].default is False


def test_запасной_применяется_без_своего_перебора(monkeypatch):
    core = _core(monkeypatch)
    core._cmd = core._human = core._round_human = 0
    core.tunnel.uplink = object()
    t = {"id": "home", "name": "Личный", "active": "a", "proto": "wg"}
    seen = []
    monkeypatch.setattr(core, "_conf_stamp", lambda *args: None)
    data = {"tunnels": [t]}
    monkeypatch.setattr(tunnels, "load", lambda: data)
    monkeypatch.setattr(tunnels, "find", lambda d, tid: t)
    monkeypatch.setattr(tunnels, "list_confs",
                        lambda tid, proto="wg": ["a", "b"])
    monkeypatch.setattr(tunnels, "save", lambda d: None)
    monkeypatch.setattr(core, "_apply_locked",
                        lambda **kwargs: seen.append(kwargs.get("failover", "нет"))
                        or {"ok": False, "error": "нет"})

    assert not core._take_spare(t, "b", locked=True)["ok"]

    assert seen == [False]


def test_запасной_при_нерабочем_основном_применяется_правкой(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)
    home = core.tunnel.home
    core.tunnel.sides = [home]
    tried, made = _spare_confs(monkeypatch, core, {"nl-2": "up"})
    starts = []
    monkeypatch.setattr(core, "_start_locked",
                        lambda **kw: starts.append(kw) or {"ok": True})
    seen = _reload(monkeypatch, core, [(home, "")])
    core.tunnel.delay_ms = 25

    assert core._fallback(home)

    assert tried == [("nl-2", True)]
    assert made == [("home", "nl-2")]
    assert starts == []
    assert seen == [{"busy": "", "locked": True, "plan": "plan"}]
    assert core.last_error == ""
    assert core.tunnel.out_now() == HOME_VIA


@pytest.mark.parametrize("result, phase", [
    ({"ok": True}, "резерв применён"),
    ({"ok": False, "error": "нет"}, "перебор исчерпан"),
    ({"ok": False, "cancelled": True}, "перебор отменён"),
])
def test_перебор_даёт_одну_итоговую_метку(monkeypatch, result, phase):
    core = _core(monkeypatch)
    core._cmd = core._human = core._round_human = 0
    monkeypatch.setattr(core, "_try_spares", lambda *args: result)

    core._try_spares_marked("home", lambda t, name: {"ok": True},
                            lambda: False, 2)

    marks = [line for line in core.logged if "фаза «" in line]
    assert len(marks) == 2
    assert "перебор начат" in marks[0] and "кандидатов 2" in marks[0]
    finals = [line for line in marks if any(x in line for x in (
        "резерв применён", "перебор исчерпан", "перебор отменён"))]
    assert len(finals) == 1 and phase in finals[0]
    assert not any(name in line for line in marks
                   for name in ("b.conf", "nl-2", "nl-3", "Личный"))


def test_мигание_сети_в_журнале(monkeypatch):
    core = _core(monkeypatch)
    _net(core, HOME)
    state = _rounds(core, service.UPLINK_SETTLE - 1)
    _net(core, OFFICE)

    _rounds(core, 1, state)

    assert len(_said(core, "вижу новую сеть")) == 1
    [line] = _said(core, "сеть моргнула")
    assert f"шлюз {HOME[1]}" in line


def test_сон_между_кругами_в_журнале(monkeypatch):
    core = _core(monkeypatch)

    core._note_sleep(1000.0, 1000.0 + 25 * 60)

    [line] = _said(core, "компьютер спал")
    assert "25.0 мин" in line


def test_обычный_круг_сном_не_считается(monkeypatch):
    core = _core(monkeypatch)

    core._note_sleep(1000.0, 1000.0 + service.SLEEP_GAP)

    assert not _said(core, "спал")


class _Ticks(threading.Event):
    """stop_event сторожа: каждое ожидание сдвигает часы на очередную паузу,
    паузы кончились — стоп."""

    def __init__(self, monkeypatch, gaps):
        super().__init__()
        self.gaps, self.now = list(gaps), 1000.0
        monkeypatch.setattr(service.time, "time", lambda: self.now)

    def wait(self, _timeout):
        if not self.gaps:
            return True
        self.now += self.gaps.pop(0)
        return False


@pytest.mark.parametrize("after, starts", [(1, 0), (service.UPLINK_SETTLE, 1)])
def test_круги_до_сна_новую_сеть_не_подтверждают(monkeypatch, after, starts):
    """12 октября в 21:08: два круга до сна и один после переподключили
    в ещё не поднятую сеть. После сна новая сеть держится все круги заново."""
    core = _core(monkeypatch)
    _net(core, HOME)
    step = probe.FAST_EVERY
    core.prober.stop_event = _Ticks(
        monkeypatch, [step] * (service.UPLINK_SETTLE - 1) + [25 * 60] + [step] * (after - 1))

    core._watch()

    assert _said(core, "компьютер спал")
    assert core.tunnel.starts == starts, core.logged


@pytest.mark.parametrize("gaps, delay_ms, starts", [
    # 23 октября в 10:29: та же сеть после сна, личный молчит.
    ([25 * 60, probe.FAST_EVERY], None, 1),
    # Одна неудачная проверка — ещё не повод.
    ([25 * 60], None, 0),
    ([25 * 60, probe.FAST_EVERY], 120, 0),
    # Без сна молчание основного разбирает _mind_sides, не эта проверка.
    ([probe.FAST_EVERY] * 3, None, 0),
])
def test_после_сна_молчащий_основной_переподключается(monkeypatch, gaps, delay_ms, starts):
    core = _core(monkeypatch)
    core.tunnel.delay_ms = delay_ms
    core.prober.stop_event = _Ticks(monkeypatch, gaps)

    core._watch()

    assert core.tunnel.starts == starts, core.logged
    assert len(_said(core, "после сна")) == starts


def test_после_сна_сеть_без_трафика_проверку_не_тратит(monkeypatch):
    core = _core(monkeypatch)
    monkeypatch.setattr(service.winnet, "passes_traffic", lambda _idx: False)
    core.prober.stop_event = _Ticks(monkeypatch, [25 * 60] + [probe.FAST_EVERY] * 3)

    core._watch()

    assert core.tunnel.starts == 0
    assert core._wake_left == service.WAKE_CHECKS


def test_после_сна_выключенный_vpn_не_проверяется(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.uplink = None
    core.prober.stop_event = _Ticks(monkeypatch, [25 * 60, probe.FAST_EVERY])

    core._watch()

    assert core.tunnel.starts == 0
    assert core._wake_left == 0


@pytest.mark.parametrize("autostart, uplink, gaps, starts", [
    # 27 октября в 01:07: выключили перед гибернацией, галочка стоит.
    (True, None, [25 * 60], 1),
    (False, None, [25 * 60], 0),
    # Туннель и так поднят — его проверяет _wake_dead, не автоподключение.
    (True, OFFICE, [25 * 60], 0),
    # Без сна выключенный человеком VPN так и стоит выключенным.
    (True, None, [probe.FAST_EVERY] * 3, 0),
])
def test_автоподключение_после_сна(monkeypatch, autostart, uplink, gaps, starts):
    core = _core(monkeypatch)
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: autostart))
    core.tunnel.uplink = uplink
    core.tunnel.delay_ms = 120
    core.prober.stop_event = _Ticks(monkeypatch, gaps)

    core._watch()

    assert core.tunnel.starts == starts, core.logged
    assert len(_said(core, "автоподключение после сна")) == starts


def test_автоподключение_после_сна_без_сети_ждёт_шлюз(monkeypatch):
    """После сна сеть поднимается не сразу: в 01:11 первая попытка упала на
    «нет маршрута по умолчанию». Повторы ждут шлюз, как при загрузке."""
    core = _core(monkeypatch)
    monkeypatch.setattr(service.Core, "autostart_enabled", staticmethod(lambda: True))
    core.tunnel.uplink = None
    core.tunnel.fail = True
    _net(core, (None, ""))
    core.prober.stop_event = _Ticks(monkeypatch, [25 * 60])

    core._watch()
    assert core.tunnel.starts == 1
    assert core._retry_left == service.RECONNECT_TRIES

    core.tunnel.fail = False
    _net(core, HOME)
    _rounds(core, 1)

    assert core.tunnel.starts == 2
    assert core.tunnel.uplink == HOME


@pytest.mark.parametrize("delay_ms, starts", [(None, 1), (120, 0)])
def test_возврат_сети_без_паузы_проверяет_основной(monkeypatch, delay_ms, starts):
    """26 октября в 10:00: S0-сон службу не замораживал, паузы между кругами
    не было, Wi-Fi пропал и вернулся тем же — личный молчал до таймаутов."""
    core = _core(monkeypatch)
    core.tunnel.delay_ms = delay_ms
    _net(core, (None, ""))
    state = _rounds(core, 2)
    _net(core, OFFICE)

    _rounds(core, service.WAKE_CHECKS, state)

    assert _said(core, "сеть вернулась")
    assert core.tunnel.starts == starts, core.logged


def test_возврат_в_другую_сеть_идёт_сменой_сети(monkeypatch):
    core = _core(monkeypatch)
    _net(core, (None, ""))
    state = _rounds(core, 1)
    _net(core, HOME)

    _rounds(core, service.UPLINK_SETTLE, state)

    assert not _said(core, "сеть вернулась")
    assert _said(core, "сеть сменилась")
    assert core._wake_left == 0


def test_без_пропажи_сети_основной_не_проверяется(monkeypatch):
    core = _core(monkeypatch)

    _rounds(core, service.WAKE_CHECKS + 1)

    assert core.tunnel.starts == 0
    assert not _said(core, "сеть вернулась")


# ------------------------------------------------------- куда что ходит

_PFX = "+0300 2026-10-05 22:45:33 INFO "


def _dns(qid, name, kind, value):
    return f"{_PFX}[{qid} 8ms] dns: exchanged {kind} {name}. 10 IN {kind} {value}\n"


def _conn(addr, tag="awg-personal", packet=""):
    return (f"{_PFX}[2734387054 1ms] endpoint/wireguard[{tag}]: "
            f"outbound {packet}connection to {addr}\n")


def _prematch(ip, tag="awg-personal"):
    return (f"{_PFX}[639815585 1ms] router: pre-match: forward udp connection "
            f"from 172.19.0.1 to {ip} via outbound/wireguard[{tag}]\n")


def _saved(path):
    return json.loads(path.read_text(encoding="utf-8"))["tags"]


def test_адреса_по_тегу_с_доменом_из_dns(monkeypatch, tmp_path, _paths_file):
    core = _core(monkeypatch)
    log = _sing_log(core, tmp_path)
    _append(log,
            _dns(1, "watson.events.data.microsoft.com", "CNAME",
                 "blobcollectorcommon.trafficmanager.net."),
            _dns(1, "blobcollectorcommon.trafficmanager.net", "A", "20.42.65.92"),
            _dns(2, "git.corp.example", "A", "10.20.0.4"),
            _conn("20.42.65.92:443"), _conn("20.42.65.92:443"),
            _conn("10.20.0.4:443", "wg-corp"),
            _conn("140.82.121.6:443"),
            _conn("172.15.0.110:53", "wg-corp", packet="packet "),
            _prematch("91.189.91.157"))

    assert core._do_stop() == {"ok": True}

    assert _saved(_paths_file) == {
        "awg-personal": {"watson.events.data.microsoft.com": 2,
                         "140.82.121.6": 1, "91.189.91.157": 1},
        "wg-corp": {"git.corp.example": 1},
    }


def test_статистика_пишется_раз_в_период(monkeypatch, tmp_path, _paths_file):
    core = _core(monkeypatch)
    log = _sing_log(core, tmp_path)
    _append(log, _conn("1.1.1.1:443"))
    state = _rounds(core, 1)
    assert _saved(_paths_file) == {"awg-personal": {"1.1.1.1": 1}}

    _append(log, _conn("1.1.1.1:443"))
    state = _rounds(core, 1, state)
    assert _saved(_paths_file) == {"awg-personal": {"1.1.1.1": 1}}

    core._paths_at = 0.0
    _rounds(core, 1, state)
    assert _saved(_paths_file) == {"awg-personal": {"1.1.1.1": 2}}


def test_статистика_копится_между_запусками_и_режется(monkeypatch, tmp_path,
                                                     _paths_file):
    monkeypatch.setattr(service, "PATHS_KEEP", 2)
    first = _core(monkeypatch)
    _append(_sing_log(first, tmp_path), _conn("1.1.1.1:443"), _conn("2.2.2.2:443"))
    first._do_stop()

    second = _core(monkeypatch)
    _append(_sing_log(second, tmp_path), _conn("2.2.2.2:443"), _conn("3.3.3.3:443"))
    second._do_stop()

    assert _saved(_paths_file) == {"awg-personal": {"2.2.2.2": 2, "1.1.1.1": 1}}


def test_испорченная_статистика_не_мешает_выключить(monkeypatch, tmp_path, _paths_file):
    _paths_file.write_text('{"tags": {"awg-personal": {"1.1.1.1": "x"}}}',
                           encoding="utf-8")
    core = _core(monkeypatch)
    _append(_sing_log(core, tmp_path), _conn("2.2.2.2:443"))

    assert core._do_stop() == {"ok": True}

    assert core.tunnel.uplink is None
    assert _saved(_paths_file) == {"awg-personal": {"2.2.2.2": 1}}


def test_фаза_очереди_и_ответа_команды(monkeypatch):
    core = _core(monkeypatch)
    core._human, core._round_human, core._running = 0, 0, None
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    class SlowLock:
        def __init__(self, inner):
            self.inner = inner

        def acquire(self, timeout=None):
            got = self.inner.acquire(timeout=timeout)
            clock[0] += 10.0
            return got

        def release(self):
            self.inner.release()

        def locked(self):
            return self.inner.locked()

    core.lock = SlowLock(core.lock)

    def run():
        clock[0] += 2.0
        return {"ok": True}

    assert core._command(("start", "p", False, ""), run) == {"ok": True}

    [queue] = _said(core, "фаза «очередь команды»")
    assert "start" in queue and "ручная" in queue and "10.0 с" in queue
    [answer] = _said(core, "фаза «ответ команды»")
    assert "2.0 с" in answer and "ok" in answer


def test_итог_перебора_не_включает_очередь_команды(monkeypatch):
    core = _core(monkeypatch)
    core._cmd = core._human = core._round_human = 0
    core._running = None
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    class SlowLock:
        def __init__(self, inner):
            self.inner = inner

        def acquire(self, timeout=None):
            got = self.inner.acquire(timeout=timeout)
            clock[0] += 10.0
            return got

        def release(self):
            self.inner.release()

        def locked(self):
            return self.inner.locked()

    core.lock = SlowLock(core.lock)

    def try_spares(*args):
        clock[0] += 3.0
        return {"ok": True}

    monkeypatch.setattr(core, "_try_spares", try_spares)

    def run():
        return core._try_spares_marked("home", lambda t, name: {"ok": True},
                                       lambda: False, 2)

    assert core._command(("start", "p", False, ""), run) == {"ok": True}

    [queue] = _said(core, "фаза «очередь команды»")
    assert "10.0 с" in queue
    [final] = _said(core, "фаза «резерв применён»")
    assert "3.0 с" in final


def test_подтверждение_выхода_основного_в_журнале(monkeypatch):
    core = _core(monkeypatch)
    core.tunnel.home.started = 100.0
    clock = [100.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(core.tunnel.cancel, "wait", lambda seconds: False)
    monkeypatch.setattr(core.tunnel, "delay",
                        lambda tag, timeout_ms=3000, deadline=None: 25)
    monkeypatch.setattr(core, "_user_path_ok", lambda _st: True)

    assert core._spare_works("home")

    [line] = _said(core, "фаза «выход подтверждён»")
    assert "25 мс" in line
