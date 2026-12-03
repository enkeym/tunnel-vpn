"""Разбор .conf и сборка config.json для sing-box.

Сюда попадают чужие файлы: конфиг рабочей сети выдаёт админ, личный — сервер
или панель провайдера. Формат у всех немного свой, и ошибка разбора обычно
не падает, а тихо собирает туннель не туда.
"""

import base64
import json
import os
import re
import socket
import threading
import time

import pytest

from tunnelvpn import buildconfig, paths, subscriptions, tunnel, tunnels, vless


CORP = """
[Interface]
PrivateKey = cHJpdmF0ZS1jb3JwLWtleQ==
Address = 10.1.2.3/32
DNS = 10.0.0.53

[Peer]
PublicKey = cHVibGljLWNvcnAta2V5
Endpoint = 198.51.100.10:51820
AllowedIPs = 10.10.0.0/16, 192.168.77.0/24
"""

PERSONAL_AWG = """
[Interface]
PrivateKey = cHJpdmF0ZS1wZXJzb25hbA==
Address = 10.9.0.2/32
MTU = 1420
Jc = 4
S1 = 30
H1 = 1234567
H2 = 100-200

[Peer]
PublicKey = cHVibGljLXBlcnNvbmFs
Endpoint = 203.0.113.5:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
"""


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


# --------------------------------------------------------------- разбор

def test_секции_разбираются_с_приведением_регистра(tmp_path):
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", CORP))
    assert conf["interface"]["privatekey"] == "cHJpdmF0ZS1jb3JwLWtleQ=="
    assert conf["peer"]["endpoint"] == "198.51.100.10:51820"


def test_комментарии_не_попадают_в_значения(tmp_path):
    text = "[Interface]\nPrivateKey = key  # это ключ\n\n[Peer]\nPublicKey = pub\n"
    conf = buildconfig.parse_conf(_write(tmp_path, "x.conf", text))
    assert conf["interface"]["privatekey"] == "key"


def test_без_секции_peer_это_ошибка(tmp_path):
    text = "[Interface]\nPrivateKey = key\n"
    with pytest.raises(SystemExit):
        buildconfig.parse_conf(_write(tmp_path, "x.conf", text))


def test_текст_без_секции_ошибка_а_не_выход():
    """Текст разбирает и служба при добавлении конфига: ей падать нельзя."""
    with pytest.raises(ValueError, match="wg.conf: не хватает секции"):
        buildconfig.parse_text("[Interface]\nPrivateKey = key\n", "wg.conf")


def test_dns_туннеля_только_ipv4():
    conf = buildconfig.parse_text(
        CORP.replace("DNS = 10.0.0.53", "DNS = 10.0.0.53, fd00::53, corp.example"))
    assert buildconfig.conf_dns(conf) == ["10.0.0.53"]
    assert buildconfig.conf_dns(buildconfig.parse_text(PERSONAL_AWG)) == []


@pytest.mark.parametrize("allowed, full", [
    ("0.0.0.0/0", True),
    ("мусор, 10.10.0.0/16, 0.0.0.0/0", True),
    ("10.10.0.0/16, 192.168.77.0/24", False),
    ("::/0", False),
    ("", False),
])
def test_полный_конфиг_по_нулевому_маршруту_ipv4(allowed, full):
    text = PERSONAL_AWG.replace("AllowedIPs = 0.0.0.0/0", f"AllowedIPs = {allowed}")
    assert buildconfig.is_full(buildconfig.parse_text(text)) is full


def test_без_allowedips_подсетей_нет():
    text = CORP.replace("AllowedIPs = 10.10.0.0/16, 192.168.77.0/24\n", "")
    assert buildconfig.allowed_nets(buildconfig.parse_text(text)) == []


# ------------------------------------------------------------- маршруты

def test_подсети_туннеля_берутся_из_allowedips(tmp_path):
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", CORP))
    assert buildconfig.allowed_nets(conf) == ["10.10.0.0/16", "192.168.77.0/24"]


def test_ноль_маршрут_и_ipv6_без_v6_на_tun_отбрасываются(tmp_path):
    """AllowedIPs = 0.0.0.0/0 у туннеля «по списку» забрал бы весь трафик."""
    text = CORP.replace("10.10.0.0/16, 192.168.77.0/24",
                        "0.0.0.0/0, 10.10.0.0/16, ::/0, fd00::/64")
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", text))

    assert buildconfig.allowed_nets(conf) == ["10.10.0.0/16"]
    assert buildconfig.allowed_nets(conf, v6=True) == ["10.10.0.0/16", "fd00::/64"]


def test_записи_списка_делятся_на_подсети_и_домены():
    """*.x — только поддомены (.x), x — сам домен с поддоменами."""
    nets, domains = buildconfig.split_entries(
        ["corp.example", "*.intra.example", "198.51.100.7/32", "10.0.0.0/8",
         "2001:db8::/32"])

    assert nets == ["198.51.100.7/32", "10.0.0.0/8"]
    assert domains == ["corp.example", ".intra.example"]


def test_ipv6_из_списка_остаётся_при_v6_на_tun():
    assert buildconfig.split_entries(["2001:db8::/32"], v6=True) == (
        ["2001:db8::/32"], [])


def test_правило_без_исключений_одно_условие_или():
    rule = buildconfig.tunnel_rule(["10.0.0.0/8"], ["corp.example"])
    assert rule == {"ip_cidr": ["10.0.0.0/8"], "domain_suffix": ["corp.example"]}


def test_пускать_нечего_правила_нет():
    """Правило без условий sing-box считает совпадением со всем."""
    assert buildconfig.tunnel_rule([], []) is None
    assert buildconfig.rule_set(None) == {"version": 3, "rules": []}


@pytest.mark.parametrize("host, kept", [
    ("vpn.corp.example", [".other.example", "intra.example"]),
    ("corp.example", [".corp.example", ".other.example", "intra.example"]),
    ("198.51.100.10", ["corp.example", ".corp.example", ".other.example",
                       "intra.example"]),
])
def test_домен_сервера_не_уходит_в_dns_туннеля(host, kept):
    """Имя сервера пришлось бы резолвить через DNS, доступный только когда
    туннель уже поднят, — замкнутый круг."""
    domains = ["corp.example", ".corp.example", ".other.example", "intra.example"]
    assert buildconfig.off_endpoint(domains, host) == kept

# ------------------------------------------------------------- endpoint

def test_endpoint_собирается_из_конфига(tmp_path):
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", CORP))
    ep = buildconfig.endpoint(conf, "wg-corp", 1280)

    assert ep["type"] == "wireguard"
    assert ep["tag"] == "wg-corp"
    assert ep["mtu"] == 1280                       # в конфиге строки MTU нет
    assert ep["address"] == ["10.1.2.3/32"]
    assert ep["peers"][0]["address"] == "198.51.100.10"
    assert ep["peers"][0]["port"] == 51820


def test_mtu_из_конфига_важнее_умолчания(tmp_path):
    text = CORP.replace("DNS = 10.0.0.53", "DNS = 10.0.0.53\nMTU = 1420")
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", text))
    assert buildconfig.endpoint(conf, "wg-corp", 1280)["mtu"] == 1420


def test_awg_с_junk_режет_mtu_до_1280(tmp_path, capsys):
    """S1–S4 удлиняют пакеты: с 1420 из файла они не пролезают в мобильной сети."""
    path = _write(tmp_path, "p.conf", PERSONAL_AWG)
    conf = buildconfig.parse_conf(path)

    assert buildconfig.endpoint(conf, "awg-personal", 1280)["mtu"] == 1280
    assert "MTU 1420 -> 1280" in capsys.readouterr().out
    assert "MTU = 1420" in (tmp_path / "p.conf").read_text(encoding="utf-8")


def test_awg_с_нулевым_junk_mtu_не_трогает(tmp_path):
    """Jc = 0, S1 = 0 — пакеты как у обычного WireGuard, удлинения нет."""
    text = PERSONAL_AWG.replace("Jc = 4", "Jc = 0").replace("S1 = 30", "S1 = 0")
    conf = buildconfig.parse_conf(_write(tmp_path, "p.conf", text))
    assert buildconfig.endpoint(conf, "awg-personal", 1280)["mtu"] == 1420


def test_awg_с_малым_mtu_не_поднимается(tmp_path):
    text = PERSONAL_AWG.replace("MTU = 1420", "MTU = 1200")
    conf = buildconfig.parse_conf(_write(tmp_path, "p.conf", text))
    assert buildconfig.endpoint(conf, "awg-personal", 1280)["mtu"] == 1200


def test_awg_поля_числа_числами_диапазоны_строками(tmp_path):
    """H1..H4 бывают и числом, и диапазоном вида 100-200 — их не сломать."""
    conf = buildconfig.parse_conf(_write(tmp_path, "p.conf", PERSONAL_AWG))
    ep = buildconfig.endpoint(conf, "awg-personal", 1280)

    assert ep["jc"] == 4
    assert ep["s1"] == 30
    assert ep["h1"] == 1234567
    assert ep["h2"] == "100-200"


def test_keepalive_переносится(tmp_path):
    conf = buildconfig.parse_conf(_write(tmp_path, "p.conf", PERSONAL_AWG))
    ep = buildconfig.endpoint(conf, "awg-personal", 1280)
    assert ep["peers"][0]["persistent_keepalive_interval"] == 25


def test_обычный_wireguard_без_awg_полей(tmp_path):
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", CORP))
    ep = buildconfig.endpoint(conf, "wg-corp", 1280)
    assert not any(k in ep for k in ("jc", "s1", "h1"))


@pytest.mark.parametrize("missing", ["PrivateKey", "PublicKey", "Endpoint", "AllowedIPs"])
def test_без_обязательного_поля_сборка_прекращается(tmp_path, missing):
    text = "\n".join(l for l in CORP.splitlines()
                     if not l.strip().startswith(missing))
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", text))
    with pytest.raises(SystemExit):
        buildconfig.endpoint(conf, "wg-corp", 1280)


@pytest.mark.parametrize("port", ["не-порт", "70000", "0", ""])
def test_порт_обязан_быть_числом(tmp_path, port):
    text = CORP.replace("198.51.100.10:51820", f"198.51.100.10:{port}")
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", text))
    with pytest.raises(SystemExit, match=r"\[wg-corp\] Endpoint должен быть host:port"):
        buildconfig.endpoint(conf, "wg-corp", 1280)


def test_опечатка_в_числе_прекращает_сборку_с_именем_поля(tmp_path):
    text = PERSONAL_AWG.replace("H2 = 100-200", "H2 = 100-2OO")
    conf = buildconfig.parse_conf(_write(tmp_path, "p.conf", text))
    with pytest.raises(SystemExit, match=r"\[awg-personal\] H2 = '2OO'"):
        buildconfig.endpoint(conf, "awg-personal", 1280)


# ------------------------------------------- проверка добавляемого конфига

def _without(text, field):
    return "\n".join(l for l in text.splitlines() if not l.strip().startswith(field))


@pytest.mark.parametrize("text", [CORP, PERSONAL_AWG])
def test_годный_конфиг_проходит_проверку(text):
    assert buildconfig.check_conf_text(text) is None


@pytest.mark.parametrize("text, reason", [
    ("", "нет секции [Interface] или [Peer]"),
    ("[Interface]\n[Peer]\n", "не хватает секции [Interface] или [Peer]"),
    (_without(CORP, "PrivateKey"), "нет обязательного поля PrivateKey"),
    (_without(CORP, "PublicKey"), "нет обязательного поля PublicKey"),
    (_without(CORP, "Endpoint"), "нет обязательного поля Endpoint"),
    (_without(CORP, "AllowedIPs"), "нет обязательного поля AllowedIPs"),
    (CORP.replace(":51820", ""), "Endpoint должен быть host:port"),
    (CORP.replace("198.51.100.10:51820", ":51820"), "Endpoint должен быть host:port"),
    (CORP.replace(":51820", ":518x0"), "Endpoint должен быть host:port"),
    (CORP.replace(":51820", ":65536"), "Endpoint должен быть host:port"),
    (CORP.replace("DNS", "MTU = 1420a\nDNS"), "MTU = '1420a': ожидаю целое число"),
    (PERSONAL_AWG.replace("Jc = 4", "Jc = four"), "Jc = 'four'"),
    (PERSONAL_AWG.replace("H2 = 100-200", "H2 = 100-"), "H2 = ''"),
    (PERSONAL_AWG.replace("PersistentKeepalive = 25", "PersistentKeepalive = x"),
     "PersistentKeepalive = 'x'"),
])
def test_конфиг_без_сборки_отказывает_с_причиной(text, reason):
    """Принятый такой конфиг ронял сборку на включении — и с ним весь VPN."""
    assert reason in buildconfig.check_conf_text(text)


def test_проверка_не_резолвит_имя_пира(monkeypatch):
    """Проверка в службе: ждать DNS за адресом пира ей незачем."""
    monkeypatch.setattr(buildconfig, "resolve_peer",
                        lambda *a, **kw: pytest.fail("резолв при проверке"))

    assert buildconfig.check_conf_text(
        CORP.replace("198.51.100.10", "vpn.example.com")) is None


# ------------------------------------------------------ резолв адреса пира

@pytest.fixture
def peer(tmp_path, monkeypatch):
    """Конфиг с именем сервера, файл прошлых адресов во временной папке."""
    monkeypatch.setattr(paths, "PEER_IPS_FILE", str(tmp_path / "peer-ips.json"))
    monkeypatch.setattr(buildconfig, "SYSTEM_DNS_WAIT", 0.2)
    buildconfig._peer_cache.clear()
    asked = []

    def via(name, server, timeout=4.0, port=53):
        asked.append(server)
        return ""
    monkeypatch.setattr(buildconfig.winnet, "resolve4_via", via)
    text = CORP.replace("198.51.100.10:51820", "vpn.example.com:51820")
    conf = buildconfig.parse_conf(_write(tmp_path, "corp.conf", text))
    return conf, asked


def _system_dns(monkeypatch, answer):
    def getaddrinfo(name, *a, **kw):
        if isinstance(answer, Exception):
            raise answer
        return [(None, None, None, "", (answer, 0))]
    monkeypatch.setattr(buildconfig.socket, "getaddrinfo", getaddrinfo)


def _known(tmp_path):
    return json.loads((tmp_path / "peer-ips.json").read_text(encoding="utf-8"))


def test_системный_dns_главный_и_адрес_запоминается(peer, monkeypatch, tmp_path):
    """В корп-сети системный DNS отдаёт внутренний адрес, а публичный оттуда
    молчит — ответ публичного DNS его не перебивает."""
    conf, asked = peer
    _system_dns(monkeypatch, "10.20.0.1")
    monkeypatch.setattr(buildconfig.winnet, "resolve4_via",
                        lambda name, server, timeout=4.0: "203.0.113.9")

    ep = buildconfig.endpoint(conf, "wg-corp", 1280)

    assert ep["peers"][0]["address"] == "10.20.0.1"
    assert _known(tmp_path) == {"vpn.example.com": "10.20.0.1"}


def test_при_поднятом_vpn_имя_пира_у_dns_сети(peer, monkeypatch, tmp_path):
    """Системный DNS при поднятом VPN — основной туннель: оттуда имя сервера
    офиса — публичный адрес, на который офисная сеть не отвечает. Туннель
    работал, только если включён раньше основного."""
    conf, asked = peer
    _system_dns(monkeypatch, "203.0.113.9")
    monkeypatch.setattr(buildconfig.winnet, "resolve4_via",
                        lambda name, server, timeout=4.0, port=53:
                        asked.append((server, port)) or "10.20.0.1")

    ep = buildconfig.endpoint(conf, "wg-corp", 1280, net_dns=5353)

    assert ep["peers"][0]["address"] == "10.20.0.1"
    assert asked == [("127.0.0.1", 5353)]
    assert _known(tmp_path) == {"vpn.example.com": "10.20.0.1"}


def _counting_dns(monkeypatch, answer, asked=None):
    asked = [] if asked is None else asked

    def getaddrinfo(name, *a, **kw):
        asked.append(name)
        if isinstance(answer, Exception):
            raise answer
        return [(None, None, None, "", (answer, 0))]
    monkeypatch.setattr(buildconfig.socket, "getaddrinfo", getaddrinfo)
    return asked


def test_повторный_резолв_в_той_же_сети_без_dns(peer, monkeypatch):
    monkeypatch.setattr(buildconfig.winnet, "default_route",
                        lambda: ("eth0", "192.168.1.1"))
    asked = _counting_dns(monkeypatch, "10.20.0.1")

    first = buildconfig.resolve_peer("vpn.example.com", "main", lambda _l: None)
    second = buildconfig.resolve_peer("vpn.example.com", "main", lambda _l: None)

    assert (first, second) == ("10.20.0.1", "10.20.0.1")
    assert asked == ["vpn.example.com"]


def test_смена_сети_резолвит_адрес_заново(peer, monkeypatch):
    net = ["eth0", "192.168.1.1"]
    monkeypatch.setattr(buildconfig.winnet, "default_route",
                        lambda: tuple(net))
    asked = _counting_dns(monkeypatch, "10.20.0.1")

    first = buildconfig.resolve_peer("vpn.example.com", "main", lambda _l: None)
    net[:] = ["wlan0", "10.0.0.1"]
    _counting_dns(monkeypatch, "10.20.0.2", asked)
    second = buildconfig.resolve_peer("vpn.example.com", "main", lambda _l: None)

    assert (first, second) == ("10.20.0.1", "10.20.0.2")
    assert asked == ["vpn.example.com", "vpn.example.com"]


def test_протухший_адрес_резолвится_заново(peer, monkeypatch):
    monkeypatch.setattr(buildconfig.winnet, "default_route",
                        lambda: ("eth0", "192.168.1.1"))
    monkeypatch.setattr(buildconfig, "PEER_IP_TTL", 0.0)
    asked = _counting_dns(monkeypatch, "10.20.0.1")

    buildconfig.resolve_peer("vpn.example.com", "main", lambda _l: None)
    buildconfig.resolve_peer("vpn.example.com", "main", lambda _l: None)

    assert asked == ["vpn.example.com", "vpn.example.com"]


def test_dns_сети_молчит_берётся_прошлый_адрес(peer, monkeypatch, tmp_path):
    conf, _ = peer
    (tmp_path / "peer-ips.json").write_text(
        json.dumps({"vpn.example.com": "10.20.0.1"}), encoding="utf-8")
    _system_dns(monkeypatch, "203.0.113.9")
    lines = []

    ep = buildconfig.endpoint(conf, "wg-corp", 1280, lines.append, net_dns=5353)

    assert ep["peers"][0]["address"] == "10.20.0.1"
    assert "прошлый адрес 10.20.0.1" in lines[0]


def test_без_системного_dns_адрес_через_публичный(peer, monkeypatch, tmp_path):
    conf, asked = peer
    _system_dns(monkeypatch, socket.gaierror(11001, "getaddrinfo failed"))
    monkeypatch.setattr(buildconfig.winnet, "resolve4_via",
                        lambda name, server, timeout=4.0:
                        asked.append(server) or ("" if server == "8.8.8.8" else "203.0.113.9"))
    lines = []

    ep = buildconfig.endpoint(conf, "wg-corp", 1280, lines.append)

    assert ep["peers"][0]["address"] == "203.0.113.9"
    assert sorted(asked) == ["1.1.1.1", "8.8.8.8"]
    assert "203.0.113.9 через 1.1.1.1" in lines[0]
    assert _known(tmp_path) == {"vpn.example.com": "203.0.113.9"}


def test_loopback_из_dns_сети_не_становится_адресом_пира(peer, monkeypatch, tmp_path):
    conf, _ = peer
    _system_dns(monkeypatch, "203.0.113.9")
    monkeypatch.setattr(buildconfig.winnet, "resolve4_via",
                        lambda name, server, timeout=4.0, port=53: "127.0.0.1")

    ep = buildconfig.endpoint(conf, "wg-corp", 1280, net_dns=5353)

    assert ep["peers"][0]["address"] == "203.0.113.9"
    assert _known(tmp_path) == {"vpn.example.com": "203.0.113.9"}


def test_прошлый_loopback_адрес_не_поднимает_туннель(peer, monkeypatch, tmp_path):
    conf, _ = peer
    (tmp_path / "peer-ips.json").write_text(
        json.dumps({"vpn.example.com": "127.0.0.1"}), encoding="utf-8")
    _system_dns(monkeypatch, socket.gaierror(11001, "getaddrinfo failed"))

    with pytest.raises(SystemExit, match="не удалось резолвить vpn.example.com"):
        buildconfig.endpoint(conf, "wg-corp", 1280, lambda line: None)


def test_зависший_системный_dns_не_держит_дольше_потолка(peer, monkeypatch):
    """getaddrinfo висел 12 с, пока DNS роутера молчал, — столько стоило переподключение."""
    conf, asked = peer
    release = threading.Event()
    monkeypatch.setattr(buildconfig.socket, "getaddrinfo",
                        lambda *a, **kw: release.wait(5) and [])
    monkeypatch.setattr(buildconfig.winnet, "resolve4_via",
                        lambda name, server, timeout=4.0: "203.0.113.9")
    started = time.monotonic()

    try:
        ep = buildconfig.endpoint(conf, "wg-corp", 1280, lambda line: None)
    finally:
        release.set()

    assert time.monotonic() - started < 2
    assert ep["peers"][0]["address"] == "203.0.113.9"


def _silent_dns(monkeypatch, release):
    """Все DNS молчат: системный висит, публичные дожидаются своего таймаута."""
    monkeypatch.setattr(buildconfig.socket, "getaddrinfo",
                        lambda *a, **kw: release.wait(5) and [])
    monkeypatch.setattr(buildconfig.winnet, "resolve4_via",
                        lambda name, server, timeout=4.0:
                        release.wait(min(timeout, 0.5)) and "")


def test_все_dns_спрашиваются_разом(peer, monkeypatch, tmp_path):
    """По очереди молчащие системный, 8.8.8.8 и 1.1.1.1 стоили 12 с — три потолка."""
    conf, _ = peer
    (tmp_path / "peer-ips.json").write_text(
        json.dumps({"vpn.example.com": "10.20.0.1"}), encoding="utf-8")
    monkeypatch.setattr(buildconfig, "SYSTEM_DNS_WAIT", 0.5)
    release = threading.Event()
    _silent_dns(monkeypatch, release)
    started = time.monotonic()

    try:
        ep = buildconfig.endpoint(conf, "wg-corp", 1280, lambda line: None)
    finally:
        release.set()

    assert time.monotonic() - started < 1.0
    assert ep["peers"][0]["address"] == "10.20.0.1"


def test_без_всякого_dns_берётся_прошлый_адрес(peer, monkeypatch, tmp_path):
    conf, asked = peer
    (tmp_path / "peer-ips.json").write_text(
        json.dumps({"vpn.example.com": "10.20.0.1"}), encoding="utf-8")
    _system_dns(monkeypatch, socket.gaierror(11001, "getaddrinfo failed"))
    lines = []

    ep = buildconfig.endpoint(conf, "wg-corp", 1280, lines.append)

    assert ep["peers"][0]["address"] == "10.20.0.1"
    assert sorted(asked) == ["1.1.1.1", "8.8.8.8"]
    assert "прошлый адрес 10.20.0.1" in lines[0]


@pytest.mark.parametrize("saved", [None, "{битый", '{"vpn.example.com": "не-адрес"}'])
def test_без_dns_и_прошлого_адреса_сборка_прекращается(peer, monkeypatch, tmp_path, saved):
    conf, _ = peer
    if saved is not None:
        (tmp_path / "peer-ips.json").write_text(saved, encoding="utf-8")
    _system_dns(monkeypatch, socket.gaierror(11001, "getaddrinfo failed"))

    with pytest.raises(SystemExit, match="vpn.example.com"):
        buildconfig.endpoint(conf, "wg-corp", 1280)


# ---------------------------------------------------------------- DNS

def test_dns_туннеля_по_tcp_через_его_via():
    """По UDP ответы корп-DNS терялись, и запрос висел до таймаута sing-box."""
    servers, rules = buildconfig.dns_section(
        [("work", "10.0.0.53", ["corp.example"])], "out")

    assert servers[0] == {"type": "tcp", "tag": "dns-work",
                          "server": "10.0.0.53", "detour": "via-work"}
    assert servers[1] == {"type": "https", "tag": "dns", "server": "8.8.8.8",
                          "detour": "out"}
    assert rules[0] == {"rule_set": ["names-work"], "server": "dns-work"}


def test_имена_мимо_vpn_спрашивает_dns_сети_после_туннелей():
    """Сайт офиса публичный DNS отдаёт внешним адресом, а изнутри офиса тот
    отказывает; DNS сети (dhcp) отдаёт внутренний. Правило — после туннелей
    «по списку»: их домены забирают их DNS, как и маршрут."""
    servers, rules = buildconfig.dns_section(
        [("work", "10.0.0.53", ["corp.example"])], "out")

    assert servers[-1] == {"type": "dhcp", "tag": "uplink"}
    assert rules == [{"rule_set": ["names-work"], "server": "dns-work"},
                     {"rule_set": ["bypass-names"], "server": "uplink"}]


def test_dns_сети_не_считается_dns_туннеля(build):
    """tunnel_dns и NRPT берут серверы по префиксу dns-."""
    main, _ = build(THREE)

    assert buildconfig.tunnel_dns(main) == {"work": "10.0.0.53"}
    assert buildconfig.tunnel_domains(main) == ["corp.example", ".intra.example"]


def test_домены_мимо_vpn_основного_в_rule_set_dns_сети(build, tmp_path):
    """Только домены: rule-set с ip_cidr в правиле DNS sing-box не перечитывает."""
    items = [*THREE[:2], dict(THREE[2], exclude=["198.51.100.7/32", "git.example",
                                                  "*.dev.example"])]

    build(items)

    assert _load(tmp_path / "bypass-names.json") == {"version": 3, "rules": [
        {"domain_suffix": ["git.example", ".dev.example"]}]}


def test_без_доменов_rule_set_dns_пустой(build, tmp_path):
    """Пустой domain_suffix sing-box считает совпадением со всем: любое имя
    уходило в корп-DNS — проверено живьём на 1.14.2-lx.11. Пустой rule-set не
    совпадает ни с чем."""
    build([_tunnel("work", "list", ["10.20.0.0/16"]), THREE[2]])

    assert _load(tmp_path / "names-work.json") == {"version": 3, "rules": []}


def test_без_основного_туннеля_публичный_dns_напрямую():
    """detour на пустой direct sing-box отвергает."""
    servers, _ = buildconfig.dns_section([], None)
    assert servers[0] == {"type": "https", "tag": "dns", "server": "8.8.8.8"}


def test_проба_dns_идёт_без_кэша_через_публичный_dns(build):
    main, _ = build(THREE)

    rule = next(r for r in main["dns"]["rules"]
                if r.get("domain") == [buildconfig.DNS_PROBE_NAME])
    assert rule == {"domain": [buildconfig.DNS_PROBE_NAME],
                    "server": buildconfig.PUBLIC_DNS_TAG,
                    "disable_cache": True}


def test_в_proxy_режиме_правила_пробы_dns_нет(build, proxy_marker):
    main, _ = build(THREE, net_mode="proxy")

    assert not any(r.get("domain") == [buildconfig.DNS_PROBE_NAME]
                   for r in main["dns"]["rules"])


def test_отметка_отказа_doh_переводит_публичный_dns_на_tcp(monkeypatch, tmp_path):
    marker = tmp_path / "dns-fallback"
    monkeypatch.setattr(paths, "DNS_FALLBACK", str(marker))
    assert buildconfig.public_dns_type() == "https"

    marker.write_text("", encoding="utf-8")

    assert buildconfig.public_dns_type() == "tcp"
    servers, _ = buildconfig.dns_section([], "out", buildconfig.public_dns_type())
    assert servers[0] == {"type": "tcp", "tag": "dns", "server": "8.8.8.8",
                          "detour": "out"}


# ----------------------------------------------------- сборка целиком

LAB = (CORP.replace("DNS = 10.0.0.53\n", "")
       .replace("198.51.100.10", "198.51.100.20")
       .replace("10.10.0.0/16, 192.168.77.0/24", "172.20.0.0/16"))
CONFS = {"work": CORP, "lab": LAB, "home": PERSONAL_AWG}


def _tunnel(tid, mode, include=(), exclude=()):
    return {"id": tid, "name": tid.title(), "mode": mode,
            "include": list(include), "exclude": list(exclude)}


THREE = [
    _tunnel("work", "list", ["corp.example", "*.intra.example"],
            ["10.10.5.9", "git.corp.example"]),
    _tunnel("lab", "list", ["203.0.113.9"]),
    _tunnel("home", "all", exclude=["198.51.100.7"]),
]


@pytest.fixture
def build(tmp_path, monkeypatch):
    """Собирает туннели во временную state\\run\\: (основной, {id: боковой})."""
    monkeypatch.setattr(paths, "RUN", str(tmp_path))
    # Исключение tun берёт адреса пиров по имени отсюда, не с машины.
    monkeypatch.setattr(paths, "PEER_IPS_FILE", str(tmp_path / "peer-ips.json"))

    def run(items, level="info", texts=CONFS, net_mode="tun"):
        data = tunnels.validate({"log_level": level, "net_mode": net_mode,
                                 "tunnels": items})
        confs = {t["id"]: _write(tmp_path, f"{t['id']}.conf", texts[t["id"]])
                 for t in data["tunnels"]}
        built = buildconfig.build(data, confs, str(tmp_path / "config.json"),
                                  log=lambda line: None)
        main = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
        return main, {tid: json.loads(open(buildconfig.side_json(tid),
                                           encoding="utf-8").read())
                      for tid, _ in built}
    return run


def _by_tag(items, tag):
    return next(i for i in items if i.get("tag") == tag)


@pytest.fixture
def proxy_marker(tmp_path, monkeypatch):
    marker = tmp_path / "proxy.json"
    monkeypatch.setattr(paths, "PROXY_JSON", str(marker))
    return marker


def test_proxy_режим_без_tun_и_с_mixed_входом(build, proxy_marker):
    main, _ = build(THREE, net_mode="proxy")

    assert [ib["type"] for ib in main["inbounds"]] == ["mixed"]
    inbound = main["inbounds"][0]
    assert inbound["tag"] == buildconfig.PROXY_IN
    assert inbound["listen"] == "127.0.0.1"
    assert inbound["listen_port"] > 0
    assert "users" not in inbound
    assert buildconfig.peer_dns_port(main) is None
    assert not any(rule.get("inbound") == [buildconfig.PEER_DNS_IN]
                   for rule in main["dns"]["rules"] + main["route"]["rules"])
    assert buildconfig.tun_excludes(main) == []
    assert _by_tag(main["dns"]["servers"], buildconfig.PUBLIC_DNS_TAG)["type"] == "https"
    assert main["route"]["default_domain_resolver"] == buildconfig.PUBLIC_DNS_TAG


def test_порт_прокси_переживает_пересборку(build, proxy_marker):
    proxy_marker.write_text('{"port": 24567}', encoding="utf-8")

    main, _ = build(THREE, net_mode="proxy")

    assert main["inbounds"][0]["listen_port"] == 24567


def test_каждый_туннель_живёт_в_своём_конфиге(build):
    """Сторож перезапускает туннель один, не трогая tun и другие туннели."""
    main, sides = build(THREE)

    assert "endpoints" not in main
    assert list(sides) == ["work", "lab", "home"]
    assert buildconfig.main_id(main) == "home"
    for tid, cfg in sides.items():
        assert [e["tag"] for e in cfg["endpoints"]] == [f"wg-{tid}"]
        assert cfg["route"]["final"] == f"wg-{tid}"
        # Автоопределение привязало бы сокет к tun основного процесса.
        assert cfg["route"]["auto_detect_interface"] is False


def test_пиры_выведены_из_под_маршрутов_tun(build):
    """Пока Wi-Fi моргает и host-маршрута к пиру нет, пакеты к нему не
    должны попадать в tun: gvisor отвечал бы RST, и SSH к серверу рвался."""
    main, sides = build(THREE)

    tun_in = next(ib for ib in main["inbounds"] if ib["type"] == "tun")

    peers = sorted({f"{cfg['endpoints'][0]['peers'][0]['address']}/32"
                    for cfg in sides.values()})
    assert len(peers) == 3
    assert tun_in["route_exclude_address"] == peers == buildconfig.tun_excludes(main)


def test_исключение_на_лету_из_работающего_а_не_по_новым_пирам(build, tmp_path):
    """Новый адрес пира менял бы основной конфиг и ронял tun со всеми
    туннелями: до полного переподключения пира держит host-маршрут."""
    main, _ = build(THREE)
    moved = {**CONFS, "lab": CONFS["lab"].replace(
        _peer_ip(CONFS["lab"]), "192.0.2.77")}

    again, _, _ = _again(main, tmp_path, moved)

    assert buildconfig.tun_excludes(again) == buildconfig.tun_excludes(main)
    assert "192.0.2.77/32" not in buildconfig.tun_excludes(again)


def _peer_ip(text):
    """Адрес из строки Endpoint .conf."""
    line = next(l for l in text.splitlines() if l.replace(" ", "").startswith("Endpoint="))
    return line.split("=", 1)[1].strip().rsplit(":", 1)[0]


def test_endpoint_пускает_всё_что_отдал_основной(build):
    """С AllowedIPs из файла домены и адреса из «пускать» отбрасывались бы
    внутри endpoint."""
    _, sides = build(THREE)
    for cfg in sides.values():
        assert cfg["endpoints"][0]["peers"][0]["allowed_ips"] == ["0.0.0.0/0"]


def test_у_каждого_туннеля_свой_socks_с_паролем(build):
    main, sides = build(THREE)

    passwords = set()
    for tid, cfg in sides.items():
        socks = _by_tag(main["outbounds"], f"socks-{tid}")
        inbound = _by_tag(cfg["inbounds"], "socks-in")
        assert inbound["listen"] == socks["server"] == "127.0.0.1"
        assert socks["server_port"] == inbound["listen_port"]
        assert inbound["users"] == [{"username": socks["username"],
                                     "password": socks["password"]}]
        assert len(socks["password"]) >= 24
        passwords.add(socks["password"])
    assert len(passwords) == 3


def test_второй_слот_свой_socks_и_файл(build):
    """Перезапуск без разрыва поднимает новый процесс рядом со старым: у него
    свой порт и пароль, а туннель им socks2 для side_ids не становится."""
    main, sides = build(THREE)

    first, second = buildconfig.side_link(main, "work"), buildconfig.side_link(main, "work", 1)
    assert second["port"] != first["port"] and second["password"] != first["password"]
    cfg = buildconfig.slot_config(sides["work"], second)
    assert cfg["inbounds"][0]["listen_port"] == second["port"]
    assert cfg["inbounds"][0]["users"] == [{"username": second["username"],
                                          "password": second["password"]}]
    assert cfg["endpoints"] == sides["work"]["endpoints"]
    assert sides["work"]["inbounds"][0]["listen_port"] == first["port"]
    assert buildconfig.side_ids(main) == ["work", "lab", "home"]
    assert _by_tag(main["outbounds"], "via-work") == {
        "type": "selector", "tag": "via-work", "outbounds": ["socks-work", "socks2-work"],
        "default": "socks-work", "interrupt_exist_connections": True}
    assert buildconfig.side_json("work", 1).endswith("tunnel2-work.json")


def test_пароль_socks_новый_на_каждую_сборку(build):
    first, _ = build(THREE)
    second, _ = build(THREE)
    assert (_by_tag(first["outbounds"], "socks-work")["password"]
            != _by_tag(second["outbounds"], "socks-work")["password"])


def test_порядок_правил_списки_локальная_сеть_мимо_vpn(build, tmp_path):
    main, _ = build(THREE)

    assert main["route"]["rules"] == [
        # DNS-вход службы для имён пиров — в DNS сети, раньше всех правил.
        {"inbound": ["peer-dns-in"], "action": "hijack-dns"},
        # До sniff — pre-match: RST до соединения; DNS на v6 — мимо отказа.
        {"type": "logical", "mode": "and",
         "rules": [{"rule_set": ["no-v6"]}, {"port": [53], "invert": True}],
         "action": "reject", "no_drop": True},
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"rule_set": ["rules-work"], "outbound": "via-work"},
        {"rule_set": ["rules-lab"], "outbound": "via-lab"},
        # У основного — с пустым rule-set: его смена меняет файл, а не конфиг.
        {"rule_set": ["rules-home"], "outbound": "via-home"},
        {"ip_cidr": buildconfig.LOCAL_NETS, "outbound": "direct"},
        {"rule_set": ["bypass"], "outbound": "direct"},
    ]
    assert _load(tmp_path / "bypass.json") == {"version": 3, "rules": [
        {"ip_cidr": ["198.51.100.7/32"]}]}


def test_что_забирает_туннель_лежит_в_его_rule_set(build, tmp_path):
    """Файл rule-set sing-box перечитывает сам — основной конфиг от списков
    туннеля не зависит."""
    main, _ = build(THREE)

    assert main["route"]["rule_set"] == [
        {"type": "local", "tag": tag, "format": "source",
         "path": str(tmp_path / f"{tag}.json")}
        for tag in ("rules-work", "names-work", "rules-lab", "rules-home", "bypass",
                    "bypass-names", "no-v6")]
    assert _load(tmp_path / "rules-home.json") == {"version": 3, "rules": []}
    assert _load(tmp_path / "rules-work.json") == {"version": 3, "rules": [
        {"ip_cidr": ["10.10.0.0/16", "192.168.77.0/24"],
         "domain_suffix": ["corp.example", ".intra.example"]}]}
    assert _load(tmp_path / "rules-lab.json") == {"version": 3, "rules": [
        {"ip_cidr": ["172.20.0.0/16", "203.0.113.9/32"]}]}


def test_пускать_нечего_правило_есть_rule_set_пустой(build, tmp_path):
    """Пустой rule-set не совпадает ни с чем; правило в основном конфиге
    остаётся, чтобы список менялся без перезапуска основного процесса."""
    texts = dict(CONFS, lab=CORP.replace("AllowedIPs = 10.10.0.0/16, 192.168.77.0/24",
                                         "AllowedIPs = 0.0.0.0/0"))
    items = [THREE[0], _tunnel("lab", "list"), THREE[2]]

    main, _ = build(items, texts=texts)

    assert {"rule_set": ["rules-lab"], "outbound": "via-lab"} in main["route"]["rules"]
    assert _load(tmp_path / "rules-lab.json") == {"version": 3, "rules": []}


def test_остальное_через_основной_с_запасным_direct(build):
    main, _ = build(THREE)

    assert main["route"]["final"] == "out"
    out = _by_tag(main["outbounds"], "out")
    assert out["type"] == "selector"
    # Все туннели: основным становится любой переключением, без перезапуска.
    # direct — запасной выход, block — он же с kill-switch: оба в конфиге всегда,
    # галочка — выбор selector, а не перезапуск.
    assert out["outbounds"] == ["via-work", "via-lab", "via-home", "direct", "block"]
    assert _by_tag(main["outbounds"], "block")["type"] == "block"
    assert out["default"] == "via-home"
    assert main["inbounds"][0]["mtu"] == buildconfig.TUN_MTU == 1280
    assert buildconfig.api_of(main)[0].startswith("127.0.0.1:")
    assert buildconfig.api_of(main)[1]


def test_dns_только_у_туннелей_по_списку_с_dns_в_conf(build):
    main, _ = build(THREE)

    assert main["dns"]["servers"] == [
        {"type": "tcp", "tag": "dns-work", "server": "10.0.0.53",
         "detour": "via-work"},
        {"type": "https", "tag": "dns", "server": "8.8.8.8", "detour": "out"},
        {"type": "dhcp", "tag": "uplink"},
    ]
    assert main["dns"]["rules"] == [{"inbound": ["peer-dns-in"], "server": "uplink",
                                     "disable_cache": True},
                                    {"domain": ["example.com"], "server": "dns",
                                     "disable_cache": True},
                                    {"rule_set": ["names-work"], "server": "dns-work"},
                                    {"rule_set": ["bypass-names"], "server": "uplink"}]
    assert main["dns"]["final"] == "dns"
    assert main["route"]["default_domain_resolver"] == "dns"


def test_без_основного_туннеля_остальное_напрямую(build, tmp_path):
    """Selector out — и без основного, с выбором direct: основной появляется
    переключением, без перезапуска."""
    main, sides = build(THREE[:2])

    assert list(sides) == ["work", "lab"]
    assert main["route"]["final"] == "out"
    assert _by_tag(main["outbounds"], "out")["default"] == "direct"
    assert buildconfig.main_id(main) is None
    assert _by_tag(main["dns"]["servers"], "dns")["detour"] == "out"
    assert main["inbounds"][0]["mtu"] == 1280
    assert _load(tmp_path / "bypass.json") == {"version": 3, "rules": []}
    assert _load(tmp_path / "bypass-names.json") == {"version": 3, "rules": []}


def test_уровень_журнала_во_всех_конфигах(build):
    main, sides = build(THREE, level="debug")
    assert {main["log"]["level"]} | {s["log"]["level"] for s in sides.values()} == {"debug"}


def test_v6_только_когда_он_есть_у_основного(build, tmp_path):
    """Адрес v6 у tun — всегда; выход по v6 — только с v6 у основного,
    без него IPv6 отвергает rule-set no-v6."""
    texts = dict(CONFS, home=PERSONAL_AWG.replace(
        "Address = 10.9.0.2/32", "Address = 10.9.0.2/32, fd00::2/128"))

    main, sides = build(THREE, texts=texts)
    assert main["inbounds"][0]["address"] == ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
    assert sides["work"]["endpoints"][0]["peers"][0]["allowed_ips"] == [
        "0.0.0.0/0", "::/0"]
    assert _load(tmp_path / "no-v6.json") == {"version": 3, "rules": []}

    main, sides = build(THREE)
    assert main["inbounds"][0]["address"] == ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
    assert sides["work"]["endpoints"][0]["peers"][0]["allowed_ips"] == ["0.0.0.0/0"]
    assert _load(tmp_path / "no-v6.json") == {"version": 3, "rules": [{"ip_cidr": ["::/0"]}]}


def test_без_основного_ipv6_отвергается(build, tmp_path):
    main, _ = build(THREE[:2])

    assert "fdfe:dcba:9876::1/126" in main["inbounds"][0]["address"]
    assert _load(tmp_path / "no-v6.json") == {"version": 3, "rules": [{"ip_cidr": ["::/0"]}]}


def test_туннель_без_конфига_пропускается(build, tmp_path):
    """Пустой слот (рабочий после переезда без рабочего .conf) не держит остальные."""
    data = tunnels.validate({"tunnels": THREE})
    confs = {"home": _write(tmp_path, "home.conf", PERSONAL_AWG)}
    lines = []

    assert buildconfig.build(data, confs, str(tmp_path / "c.json"),
                             log=lines.append) == [("home", "Home")]
    assert any("«Work»: конфига нет" in line for line in lines)


def test_туннель_без_конфига_в_полной_сборке_заглушка(build, tmp_path):
    """После перезапуска службы туннель без .conf тоже собирается заглушкой:
    иначе его первый .conf — новый socks в основном и 14 с без сети. DNS
    заглушки — из прошлой сборки (dns), ключ удалённого конфига — с диска."""
    first, _ = build(THREE)
    data = tunnels.validate({"tunnels": THREE})
    confs = {tid: _write(tmp_path, f"{tid}.conf", CONFS[tid]) for tid in ("lab", "home")}
    out = str(tmp_path / "config.json")

    assert buildconfig.build(data, confs, out, log=lambda line: None,
                             dns=buildconfig.tunnel_dns(first)) == [
        ("lab", "Lab"), ("home", "Home")]
    stub = buildconfig.read_json(out)
    assert buildconfig.side_ids(stub) == ["work", "lab", "home"]
    assert not os.path.exists(buildconfig.side_json("work"))

    confs["work"] = _write(tmp_path, "work.conf", CORP)
    live, *_ = buildconfig.assemble(
        data, confs, lambda line: None, buildconfig.links_of(stub),
        tunnel._api_link(stub), resolve=False, dns=buildconfig.tunnel_dns(stub),
        peers=buildconfig.tun_excludes(stub))
    assert tunnel._fixed(live) == tunnel._fixed(stub)


def test_заглушка_после_туннеля_с_dns(build, tmp_path):
    """Туннель без .conf после туннеля с DNS: DNS соседа не подменяет dns
    прошлой сборки — 15.10.2026 включение падало на «'tuple' object has no
    attribute 'get'», когда t2 с DNS шёл в tunnels.json раньше пустого t1."""
    first, _ = build(THREE)
    data = tunnels.validate({"tunnels": THREE})
    confs = {tid: _write(tmp_path, f"{tid}.conf", CONFS[tid]) for tid in ("work", "home")}
    out = str(tmp_path / "config.json")

    assert buildconfig.build(data, confs, out, log=lambda line: None,
                             dns=buildconfig.tunnel_dns(first)) == [
        ("work", "Work"), ("home", "Home")]
    assert buildconfig.side_ids(buildconfig.read_json(out)) == ["work", "lab", "home"]


def test_первый_conf_с_dns_в_выключенный_туннель_на_лету(build, tmp_path):
    """15.10.2026: после старта службы t1 без .conf собран заглушкой без DNS, и
    первый .conf с DNS = в выключенный t1 спрашивал «Переподключить?». DNS
    выключенного попадает в основной при включении — тогда полный."""
    off = tunnels.validate({"tunnels": [dict(THREE[0], enabled=False), *THREE[1:]]})
    confs = {tid: _write(tmp_path, f"{tid}.conf", CONFS[tid]) for tid in ("lab", "home")}
    out = str(tmp_path / "config.json")
    buildconfig.build(off, confs, out, log=lambda line: None)
    stub = buildconfig.read_json(out)
    assert "work" not in buildconfig.tunnel_dns(stub)
    confs["work"] = _write(tmp_path, "work.conf", CORP)

    def live(data):
        config, *_ = buildconfig.assemble(
            data, confs, lambda line: None, buildconfig.links_of(stub),
            tunnel._api_link(stub), resolve=False, dns=buildconfig.tunnel_dns(stub),
            peers=buildconfig.tun_excludes(stub))
        return json.loads(json.dumps(config))

    assert tunnel._fixed(live(off)) == tunnel._fixed(stub)
    on = live(tunnels.validate({"tunnels": THREE}))
    assert tunnel._fixed(on) != tunnel._fixed(stub)
    assert buildconfig.tunnel_dns(on)["work"] == "10.0.0.53"


def test_выключенный_туннель_собирается_с_пустыми_rule_set(build, tmp_path):
    """Основной конфиг тот же, что у включённого: вкл/выкл меняет только
    rule-set и боковой. Процесс не запускается, пир не резолвится."""
    items = [dict(THREE[0], enabled=False), *THREE[1:]]

    on, _ = build(THREE)
    main, sides = build(items)

    assert list(sides) == ["lab", "home"]
    assert buildconfig.side_ids(main) == ["work", "lab", "home"]
    # Порты socks, clash_api и DNS-входа у каждой полной сборки новые.
    assert ({**main, "outbounds": None, "experimental": None, "inbounds": None}
            == {**on, "outbounds": None, "experimental": None, "inbounds": None})
    assert main["inbounds"][0] == on["inbounds"][0]
    assert _load(tmp_path / "rules-work.json") == {"version": 3, "rules": []}
    assert _load(tmp_path / "names-work.json") == {"version": 3, "rules": []}


def test_выключенный_основной_остальное_напрямую(build, tmp_path):
    """Выключенный основной остаётся основным в tunnels.json, но собран без
    процесса: out смотрит в direct, «не пускать» пустой. Адрес v6 у tun — как у
    включённого, а IPv6 отвергается: выхода по v6 нет."""
    texts = dict(CONFS, home=PERSONAL_AWG.replace(
        "Address = 10.9.0.2/32", "Address = 10.9.0.2/32, fd00::2/128"))
    items = [*THREE[:2], dict(THREE[2], enabled=False)]

    main, sides = build(items, texts=texts)

    assert list(sides) == ["work", "lab"]
    assert buildconfig.side_ids(main) == ["work", "lab", "home"]
    assert _by_tag(main["outbounds"], "out")["default"] == "direct"
    assert buildconfig.main_id(main) is None
    assert main["inbounds"][0]["address"] == ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
    assert _load(tmp_path / "no-v6.json") == {"version": 3, "rules": [{"ip_cidr": ["::/0"]}]}
    assert _load(tmp_path / "bypass.json") == {"version": 3, "rules": []}


def test_вкл_выкл_основного_меняет_только_rule_set_и_выход(build, tmp_path):
    """Без v6-адреса у основного — на лету: основной конфиг тот же, кроме out."""
    main, _ = build(THREE)
    items = [*THREE[:2], dict(THREE[2], enabled=False)]

    again, _, sets = _again(main, tmp_path, CONFS, items)

    assert tunnel._fixed(again) == tunnel._fixed(main)
    assert buildconfig.main_id(again) is None
    assert sets["bypass"] == {"version": 3, "rules": []}
    assert sets["bypass-names"] == {"version": 3, "rules": []}


APP = "C:\\Program Files\\App (x86)\\a.exe"


def _with_apps(items, tid, apps, key="exclude_apps"):
    return [dict(t, **{key: apps}) if t["id"] == tid else t for t in items]


def test_программы_основного_отдельным_правилом_в_bypass(build, tmp_path):
    """Отдельным: внутри одного правила sing-box сложил бы адрес и процесс
    через «и». Путь — регулярка без регистра, спецсимволы экранированы."""
    main, _ = build(_with_apps(THREE, "home", [APP]))

    rules = _load(tmp_path / "bypass.json")["rules"]
    assert rules[-1] == {"process_path_regex":
                         ["(?i)^C:\\\\Program Files\\\\App \\(x86\\)\\\\a\\.exe$",
                          "(?i)(^|.*\\\\)a\\.exe$"]}
    assert all("process_path_regex" not in r for r in rules[:-1])
    assert main["route"]["find_process"] is True


def test_программа_переживает_обновление_в_другой_папке(build, tmp_path):
    build(_with_apps(
        THREE, "home", ["C:/Users/u/AppData/Local/Discord/app-1.0.9001/Discord.exe"]))

    patterns = _load(tmp_path / "bypass.json")["rules"][-1]["process_path_regex"]
    updated = "C:\\Users\\u\\AppData\\Local\\Discord\\app-1.0.9002\\Discord.exe"
    assert any(re.fullmatch(p, updated, re.IGNORECASE) for p in patterns)
    assert not any(re.fullmatch(p, "C:\\Other\\notdiscord.exe", re.IGNORECASE)
                   for p in patterns)


def test_без_программ_процесс_не_ищется(build, tmp_path):
    """Поиск процесса стоит каждому новому соединению."""
    main, _ = build(THREE)

    assert main["route"]["find_process"] is False
    assert all("process_path_regex" not in r
               for r in _load(tmp_path / "bypass.json")["rules"])


def test_программы_туннеля_по_списку_не_действуют(build, tmp_path):
    main, _ = build(_with_apps(THREE, "lab", [APP]))

    assert main["route"]["find_process"] is False
    assert all("process_path_regex" not in r
               for r in _load(tmp_path / "bypass.json")["rules"])


def test_программы_туннеля_по_списку_пускаются_через_него(build, tmp_path):
    """«Только выбранные»: сайты из include и программы из include_apps — в
    одном rule-set, sing-box объединяет правила через «или»."""
    main, _ = build(_with_apps(THREE, "lab", [APP], "include_apps"))

    rules = _load(tmp_path / "rules-lab.json")["rules"]
    assert rules[-1] == {"process_path_regex":
                         ["(?i)^C:\\\\Program Files\\\\App \\(x86\\)\\\\a\\.exe$",
                          "(?i)(^|.*\\\\)a\\.exe$"]}
    assert rules[0] == {"ip_cidr": ["172.20.0.0/16", "203.0.113.9/32"]}
    assert main["route"]["find_process"] is True


def test_пустые_программы_туннеля_по_списку_правила_не_дают(build, tmp_path):
    build(_with_apps(THREE, "lab", [], "include_apps"))

    rules = _load(tmp_path / "rules-lab.json")["rules"]
    assert rules == [{"ip_cidr": ["172.20.0.0/16", "203.0.113.9/32"]}]


def test_включённые_программы_только_у_включённого_туннеля(build, tmp_path):
    """Выключенный туннель ничего не забирает — и процесс искать незачем."""
    items = _with_apps([*THREE[:2], THREE[2]], "lab", [APP], "include_apps")
    items[1] = dict(items[1], enabled=False)

    main, _ = build(items)

    assert main["route"]["find_process"] is False
    assert _load(tmp_path / "rules-lab.json") == {"version": 3, "rules": []}


def test_первая_программа_полный_перезапуск_следующая_на_лету(build, tmp_path):
    """find_process — в основном конфиге: его смена уводит live_plan в полный
    перезапуск; дальше список меняется только в rule-set."""
    main, _ = build(THREE)

    first, _, _ = _again(main, tmp_path, CONFS, _with_apps(THREE, "home", [APP]))
    second, _, sets = _again(first, tmp_path, CONFS,
                             _with_apps(THREE, "home", [APP, "D:\\b.exe"]))

    assert tunnel._fixed(first) != tunnel._fixed(main)
    assert tunnel._fixed(second) == tunnel._fixed(first)
    assert sets["bypass"]["rules"][-1]["process_path_regex"][-1] == "(?i)(^|.*\\\\)b\\.exe$"


def test_испорченный_конфиг_выключенного_сборку_не_держит(build):
    """Туннель остаётся заглушкой без бокового: исправленный .conf — на лету."""
    items = [dict(THREE[0], enabled=False), *THREE[1:]]

    main, sides = build(items, texts=dict(CONFS, work="[Interface]\n"))

    assert buildconfig.side_ids(main) == ["work", "lab", "home"]
    assert list(sides) == ["lab", "home"]


def test_все_включённые_без_конфига_причина_про_выключенные(tmp_path):
    data = tunnels.validate({"tunnels": [dict(THREE[0], enabled=False), THREE[2]]})
    with pytest.raises(SystemExit, match="включите туннель"):
        buildconfig.build(data, {"work": _write(tmp_path, "w.conf", CORP)},
                          str(tmp_path / "c.json"), log=lambda line: None)


def test_выбор_конфига_выключенного_сборку_не_держит(monkeypatch):
    """Несколько конфигов без выбора — отказ сборки, но не у выключенного:
    его туннель собирается без конфига. Выбранный — есть и у выключенного."""
    def active(t):
        if t["id"] == "work":
            raise ValueError("выберите один")
        return f"{t['id']}.conf"
    data = tunnels.validate({"tunnels": [dict(THREE[0], enabled=False),
                                         dict(THREE[1], enabled=False), THREE[2]]})
    monkeypatch.setattr(tunnels, "load", lambda: data)
    monkeypatch.setattr(tunnels, "active_conf", active)

    assert buildconfig.sources() == (data, {"work": None, "lab": "lab.conf",
                                            "home": "home.conf"})


def test_ни_одного_конфига_это_ошибка(tmp_path):
    data = tunnels.validate({"tunnels": THREE})
    with pytest.raises(SystemExit, match="ни у одного туннеля нет конфига"):
        buildconfig.build(data, {}, str(tmp_path / "c.json"))


def test_помощники_читают_собранный_конфиг(build):
    """Служба, пробер и окно находят туннели по этим функциям, а не по строкам."""
    main, _ = build(THREE)

    assert buildconfig.side_ids(main) == ["work", "lab", "home"]
    assert buildconfig.side_link(main, "lab")["port"] == _by_tag(
        main["outbounds"], "socks-lab")["server_port"]
    assert buildconfig.side_link(main, "нет") is None


def _again(main, tmp_path, texts, items=THREE):
    """Сборка, как в Tunnel.reload_sides: связи и clash_api работающего запуска,
    имена пиров не резолвим."""
    data = tunnels.validate({"tunnels": items})
    confs = {tid: _write(tmp_path, f"{tid}-2.conf", text) for tid, text in texts.items()}
    config, sides, sets, _, _ = buildconfig.assemble(
        data, confs, lambda line: None, buildconfig.links_of(main),
        tunnel._api_link(main), resolve=False, dns=buildconfig.tunnel_dns(main),
        peers=buildconfig.tun_excludes(main))
    return json.loads(json.dumps(config)), sides, sets


def test_dns_вход_для_пиров_на_лету_тот_же(build, tmp_path):
    """Порт DNS-входа — из работающего конфига: новый менял бы основной, и
    любая правка роняла бы tun."""
    main, _ = build(THREE)
    again, _, _ = _again(main, tmp_path, CONFS)

    port = buildconfig.peer_dns_port(main)
    assert port and buildconfig.peer_dns_port(again) == port
    assert _by_tag(main["inbounds"], "peer-dns-in") == {
        "type": "direct", "tag": "peer-dns-in", "network": "udp",
        "listen": "127.0.0.1", "listen_port": port}


def test_удалённый_conf_на_ходу_оставляет_заглушку(build, tmp_path):
    """Правка конфига туннеля «по списку» через удаление и возврат .conf не
    роняет tun с основным: 14 октября так рвался личный. Socks и DNS туннеля
    остаются, rule-set пустые, бокового и процесса нет."""
    main, _ = build(THREE)
    data = tunnels.validate({"tunnels": THREE})
    confs = {tid: _write(tmp_path, f"{tid}-2.conf", CONFS[tid]) for tid in ("lab", "home")}

    config, sides, sets, built, _ = buildconfig.assemble(
        data, confs, lambda line: None, buildconfig.links_of(main),
        tunnel._api_link(main), resolve=False, dns=buildconfig.tunnel_dns(main),
        peers=buildconfig.tun_excludes(main))

    assert json.loads(json.dumps(config)) == main
    assert list(sides) == ["lab", "home"]
    assert built == [("lab", "Lab"), ("home", "Home")]
    assert sets["rules-work"] == sets["names-work"] == {"version": 3, "rules": []}
    # Вернули .conf — тот же основной: связи заглушки прежние.
    again, _, _ = _again(json.loads(json.dumps(config)), tmp_path, CONFS)
    assert again == main


def test_смена_dns_вернувшегося_conf_меняет_основной(build, tmp_path):
    main, _ = build(THREE)
    texts = dict(CONFS, work=CORP.replace("DNS = 10.0.0.53", "DNS = 10.0.0.54"))

    again, _, _ = _again(main, tmp_path, texts)

    assert again != main


def test_без_работающего_запуска_заглушки_нет(build, tmp_path):
    """Полная сборка (без links) туннель без .conf пропускает целиком."""
    data = tunnels.validate({"tunnels": THREE})
    confs = {"home": _write(tmp_path, "home.conf", PERSONAL_AWG)}

    config, *_ = buildconfig.assemble(data, confs, lambda line: None)

    assert buildconfig.side_ids(config) == ["home"]


def test_drop_side_убирает_конфиги_туннеля_всех_слотов(build, tmp_path):
    build(THREE)
    _write(tmp_path, os.path.basename(buildconfig.side_json("work", 1)), "{}")

    buildconfig.drop_side("work")

    left = sorted(os.listdir(tmp_path))
    assert not [f for f in left if f.endswith("-work.json") and not f.startswith(("rules", "names"))]
    assert "tunnel-lab.json" in left


def test_другой_конфиг_основного_туннеля_основной_процесс_не_меняет(build, tmp_path):
    """Иначе смена конфига всегда уходила бы в полный перезапуск с падением интернета."""
    main, _ = build(THREE)
    texts = dict(CONFS, home=PERSONAL_AWG.replace("203.0.113.5", "nl-2.example")
                 .replace("cHVibGljLXBlcnNvbmFs", "cHVibGljLW5sLTI="))

    again, sides, _ = _again(main, tmp_path, texts)

    assert again == main
    # Пира резолвит Tunnel._swap_side — только у сменившегося туннеля.
    assert sides["home"]["endpoints"][0]["peers"][0]["address"] == "nl-2.example"


def test_другие_подсети_туннеля_по_списку_меняют_только_rule_set(build, tmp_path):
    main, _ = build(THREE)
    texts = dict(CONFS, work=CORP.replace("192.168.77.0/24", "192.168.78.0/24"))

    again, _, sets = _again(main, tmp_path, texts)

    assert again == main
    assert sets["rules-work"] != _load(tmp_path / "rules-work.json")
    assert sets["rules-lab"] == _load(tmp_path / "rules-lab.json")
    assert buildconfig.tunnel_dns(main) == {"work": "10.0.0.53"}
    assert buildconfig.tunnel_domains(main) == ["corp.example", ".intra.example"]
    assert buildconfig.tunnel_nets(main, "work") == ["10.10.0.0/16", "192.168.77.0/24"]
    assert buildconfig.tunnel_nets(main, "lab") == ["172.20.0.0/16", "203.0.113.9/32"]


def test_другой_mtu_туннеля_основной_процесс_не_меняет(build, tmp_path):
    """MTU tun постоянный: правка MTU в .conf — перезапуск одного бокового,
    а не падение tun."""
    main, _ = build(THREE)
    texts = dict(CONFS, work=CORP.replace("DNS = 10.0.0.53", "DNS = 10.0.0.53\nMTU = 1200"))

    again, sides, _ = _again(main, tmp_path, texts)

    assert again == main
    assert sides["work"]["endpoints"][0]["mtu"] == 1200
    assert again["inbounds"][0]["mtu"] == 1280


@pytest.mark.parametrize("change, out", [
    ({"home": {"mode": "list"}}, "direct"),
    ({"home": {"mode": "list"}, "lab": {"mode": "all"}}, "via-lab"),
    ({"home": {"enabled": False}}, "direct"),
])
def test_смена_основного_меняет_только_rule_set_и_выход(build, tmp_path, change, out):
    """«Всё остальное напрямую», выключение и смена основного — на лету
    (Tunnel.live_plan): основной конфиг тот же, кроме выбора out. MTU tun —
    TUN_MTU, какой бы MTU ни был у основного."""
    texts = dict(CONFS, home=PERSONAL_AWG.replace("MTU = 1420", "MTU = 1420\nDNS = 1.1.1.1"))
    main, _ = build(THREE, texts=texts)
    items = [dict(t, include=[], exclude=[], **change[t["id"]]) if t["id"] in change
             else t for t in THREE]

    again, _, sets = _again(main, tmp_path, texts, items)

    assert tunnel._fixed(again) == tunnel._fixed(main)
    assert buildconfig.main_id(again) == (None if out == "direct" else "lab")
    assert again["inbounds"][0]["mtu"] == 1280
    assert buildconfig.tunnel_dns(main) == {"work": "10.0.0.53", "home": "1.1.1.1"}
    assert sets["bypass"] != _load(tmp_path / "bypass.json")


def test_конфиг_основного_без_v6_вместо_v6_на_лету(build, tmp_path):
    """Смена конфига основного на конфиг без v6 (запасной, выбор в окне)
    основной конфиг не меняет — tun не падает. Выход без v6 — IPv6 отвергает
    rule-set no-v6."""
    texts = dict(CONFS, home=PERSONAL_AWG.replace(
        "Address = 10.9.0.2/32", "Address = 10.9.0.2/32, fd00::2/128"))
    main, _ = build(THREE, texts=texts)

    again, _, sets = _again(main, tmp_path, CONFS, THREE)

    assert tunnel._fixed(again) == tunnel._fixed(main)
    assert _load(tmp_path / "no-v6.json") == {"version": 3, "rules": []}
    assert sets["no-v6"] == {"version": 3, "rules": [{"ip_cidr": ["::/0"]}]}


def test_выключение_основного_с_v6_на_лету(build, tmp_path):
    """Адрес v6 у tun остаётся: иначе основной конфиг другой и tun падает.
    Выход без v6 — IPv6 отвергает rule-set no-v6."""
    texts = dict(CONFS, home=PERSONAL_AWG.replace(
        "Address = 10.9.0.2/32", "Address = 10.9.0.2/32, fd00::2/128"))
    main, _ = build(THREE, texts=texts)
    items = [dict(t, enabled=False) if t["id"] == "home" else t for t in THREE]

    again, _, sets = _again(main, tmp_path, texts, items)

    assert tunnel._fixed(again) == tunnel._fixed(main)
    assert "fdfe:dcba:9876::1/126" in again["inbounds"][0]["address"]
    assert _load(tmp_path / "no-v6.json") == {"version": 3, "rules": []}
    assert sets["no-v6"] == {"version": 3, "rules": [{"ip_cidr": ["::/0"]}]}


@pytest.mark.parametrize("tag, ep", [
    ("socks-work", "wg-work"), ("socks2-work", "wg-work"), ("via-work", "wg-work"),
    ("socks-", "socks-"), ("direct", "direct"),
])
def test_socks_выход_в_статистике_под_тегом_туннеля(tag, ep):
    assert buildconfig.ep_of_socks(tag) == ep


# ----------------------------------------------- main: откуда туннели

@pytest.fixture
def state(tmp_path, monkeypatch):
    """conf\\ и state\\ во временной папке, sing-box не запущен: рабочий
    «по списку» и личный основной, по конфигу у каждого. Возвращает
    state\\run\\ — туда пишет сборка."""
    state = tmp_path / "state"
    run = state / "run"
    monkeypatch.setattr(paths, "STATE", str(state))
    monkeypatch.setattr(paths, "RUN", str(run))
    monkeypatch.setattr(paths, "CONF", str(tmp_path / "conf"))
    monkeypatch.setattr(paths, "CONFIG_JSON", str(run / "config.json"))
    monkeypatch.setattr(paths, "TUNNELS_JSON", str(tmp_path / "conf" / "tunnels.json"))
    monkeypatch.setattr(paths, "CONF_TUNNELS", str(tmp_path / "conf" / "tunnels"))
    monkeypatch.setattr(buildconfig, "running_pid", lambda: "")
    monkeypatch.setattr(buildconfig.sys, "argv", ["buildconfig"])
    for tid, text in (("work", CORP), ("home", PERSONAL_AWG)):
        _conf(tmp_path, tid, f"{tid}-1", text)
    tunnels.save({"tunnels": [
        _tunnel("work", "list", ["corp.example"], ["10.10.5.9"]),
        _tunnel("home", "all")]})
    return run


def _conf(tmp_path, tid, name, text):
    d = tmp_path / "conf" / "tunnels" / tid
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.conf").write_text(text, encoding="utf-8")


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_собирает_туннели_из_tunnels_json(state):
    # Конфиг второго слота прошлого запуска: в нём ключ и старый пароль.
    state.mkdir(parents=True)
    (state / "tunnel2-home.json").write_text("{}", encoding="utf-8")

    built = buildconfig.main(log=lambda line: None)

    assert built == [("work", "Work"), ("home", "Home")]
    main = _load(state / "config.json")
    assert buildconfig.side_ids(main) == ["work", "home"]
    assert (state / "tunnel-work.json").exists()
    assert (state / "tunnel-home.json").exists()
    assert not (state / "tunnel2-home.json").exists()
    [rule] = buildconfig.rule_set_rules(main, "rules-work")
    assert rule == {"ip_cidr": ["10.10.0.0/16", "192.168.77.0/24"],
                    "domain_suffix": ["corp.example"]}
    assert _by_tag(main["outbounds"], "out")["default"] == "via-home"
    assert buildconfig.main_id(main) == "home"


def test_ручная_сборка_при_работающем_sing_box_отказ(state, monkeypatch):
    monkeypatch.setattr(buildconfig, "running_pid", lambda: "4242")

    with pytest.raises(SystemExit, match="sing-box уже работает"):
        buildconfig.main(log=lambda line: None)


def test_включение_собирает_при_идущей_проверке_конфига(state, monkeypatch):
    """Проверка конфига (trial) — тот же sing-box: с ней включение не собиралось."""
    monkeypatch.setattr(buildconfig, "running_pid", lambda: "4242")

    assert buildconfig.main(log=lambda line: None, check_running=False) == [
        ("work", "Work"), ("home", "Home")]


def test_старые_папки_типов_сборка_не_читает(state, tmp_path):
    """После переезда conf\\corp и conf\\personal не источник: без tunnels.json
    туннелей нет, а не «рабочий и личный как раньше»."""
    (tmp_path / "conf" / "tunnels.json").unlink()
    for kind, text in (("corp", CORP), ("personal", PERSONAL_AWG)):
        d = tmp_path / "conf" / kind
        d.mkdir(parents=True)
        (d / f"{kind}.conf").write_text(text, encoding="utf-8")

    with pytest.raises(SystemExit, match="ни у одного туннеля нет конфига"):
        buildconfig.main(log=lambda line: None)


def test_несколько_конфигов_без_выбора_это_внятная_ошибка(state, tmp_path):
    _conf(tmp_path, "home", "home-2", PERSONAL_AWG)
    with pytest.raises(SystemExit, match="выберите один"):
        buildconfig.main(log=lambda line: None)


def test_выбранный_конфиг_берётся_из_active(state, tmp_path):
    _conf(tmp_path, "home", "home-2", PERSONAL_AWG.replace("203.0.113.5", "203.0.113.6"))
    data = tunnels.load()
    tunnels.find(data, "home")["active"] = "home-2"
    tunnels.save(data)

    buildconfig.main(log=lambda line: None)

    side = _load(state / "tunnel-home.json")
    assert side["endpoints"][0]["peers"][0]["address"] == "203.0.113.6"


def test_с_одним_туннелем_по_списку_собирает_только_его(state, tmp_path):
    _conf(tmp_path, "lab", "lab-1", LAB)
    tunnels.save({"tunnels": [_tunnel("lab", "list")]})

    assert buildconfig.main(log=lambda line: None) == [("lab", "Lab")]

    main = _load(state / "config.json")
    assert buildconfig.side_ids(main) == ["lab"]
    assert buildconfig.main_id(main) is None


def test_испорченный_tunnels_json_это_внятная_ошибка(state, tmp_path):
    (tmp_path / "conf" / "tunnels.json").write_text("{", encoding="utf-8")
    with pytest.raises(SystemExit, match="tunnels.json не читается"):
        buildconfig.main(log=lambda line: None)


def test_лишние_боковые_конфиги_удаляются(state):
    """В них приватные ключи туннелей, которых больше нет. rule-set ушедших
    туннелей — туда же."""
    state.mkdir(parents=True)
    for name in ("tunnel-old.json", "rules-old.json", "names-old.json"):
        (state / name).write_text("{}", encoding="utf-8")

    buildconfig.main(log=lambda line: None)

    assert sorted(p.name for p in state.iterdir()) == [
        "bypass-names.json", "bypass.json", "config.json", "names-work.json", "no-v6.json",
        "rules-home.json",
        "rules-work.json", "tunnel-home.json", "tunnel-work.json"]


def test_боковой_и_rule_set_выключенного_остаются(state):
    """Их ждёт включение на лету; процесса у него нет."""
    data = tunnels.load()
    tunnels.find(data, "work")["enabled"] = False
    tunnels.save(data)

    assert buildconfig.main(log=lambda line: None) == [("home", "Home")]

    assert (state / "tunnel-work.json").exists()
    assert _load(state / "rules-work.json") == {"version": 3, "rules": []}


def test_сборка_в_сторону_rule_set_рядом_а_не_в_run(state, tmp_path, monkeypatch):
    """--out — пересборка при работающем sing-box: rule-set в state\\run\\ он
    перечитал бы на лету."""
    out = tmp_path / "test.json"
    monkeypatch.setattr(buildconfig.sys, "argv", ["buildconfig", "--out", str(out)])

    buildconfig.main(log=lambda line: None)

    assert list(state.iterdir()) == []
    main = _load(out)
    assert {rs["path"] for rs in main["route"]["rule_set"]} == {
        str(tmp_path / "test.rules-work.json"), str(tmp_path / "test.names-work.json"),
        str(tmp_path / "test.rules-home.json"), str(tmp_path / "test.bypass.json"),
        str(tmp_path / "test.bypass-names.json"), str(tmp_path / "test.no-v6.json")}
    assert buildconfig.tunnel_domains(main) == ["corp.example"]


def test_собранные_конфиги_из_открытого_state_удаляются(state):
    """До state\\run\\ собранные конфиги лежали в state\\, который читает
    любой пользователь. Соседей вроде status.json уборка не трогает."""
    old = state.parent
    old.mkdir()
    for name in ("config.json", "corp.json", "personal.json", "tunnel-work.json",
                 "status.json", "paths.json"):
        (old / name).write_text("{}", encoding="utf-8")

    buildconfig.main(log=lambda line: None)

    assert sorted(p.name for p in old.iterdir()) == ["paths.json", "run", "status.json"]
    assert (state / "tunnel-work.json").exists()


@pytest.mark.parametrize("cfg", [
    {},
    {"outbounds": [{"type": "direct", "tag": "direct"}]},
    {"outbounds": [{"type": "selector", "tag": "out", "default": "direct"}]},
])
def test_без_основного_туннеля_main_id_пуст(cfg):
    assert buildconfig.main_id(cfg) is None


def test_личный_по_умолчанию_для_старой_установки_не_зависит_от_порядка():
    assert buildconfig.legacy_default_personal(["awg-b", "nl-1", "awg-a"]) == "awg-a"
    assert buildconfig.legacy_default_personal(["nl-1"]) == ""
# -------------------------------------------------------------- мелочи

def test_split_list_режет_по_запятой_и_чистит_пробелы():
    assert buildconfig.split_list(" a , b ,, c ") == ["a", "b", "c"]


@pytest.mark.parametrize("value,ok", [
    ("10.0.0.0/8", True),
    ("192.168.1.1/32", True),
    ("::/0", True),
    ("не-адрес", False),
    ("", False),
])
def test_распознавание_cidr(value, ok):
    assert buildconfig._is_cidr(value) is ok



VLESS_LINK = ("vless://11111111-1111-4111-8111-111111111111@example.com:443"
              "?encryption=none&security=tls&type=ws&path=%2Fws"
              "&host=example.com&fp=chrome#Test%20Server")


@pytest.fixture
def vless_build(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "RUN", str(tmp_path))
    monkeypatch.setattr(paths, "CONF", str(tmp_path / "conf"))
    monkeypatch.setattr(paths, "SUBSCRIPTIONS_JSON",
                        str(tmp_path / "conf" / "subscriptions.json"))
    monkeypatch.setattr(paths, "PEER_IPS_FILE", str(tmp_path / "peer-ips.json"))
    monkeypatch.setattr(buildconfig, "peer_host",
                        lambda host, *_args, **_kw: host)

    def run(link=VLESS_LINK, items=None):
        profile = subscriptions.add_profile(link)
        tunnel = {"id": "home", "name": "Home", "mode": "all",
                  "proto": "vless", "active": profile["id"], "enabled": True,
                  "include": [], "exclude": [], "exclude_apps": []}
        data = tunnels.validate({"log_level": "info",
                                 "tunnels": items or [tunnel]})
        confs = {t["id"]: profile if t.get("proto") == "vless" else None
                 for t in data["tunnels"]}
        main, sides, sets, built, report = buildconfig.assemble(
            data, confs, log=lambda line: None)
        return main, sides, sets, built, report
    return run


def test_min_конфиг_для_проверки_ядра_совпадает_со_сборкой():
    path = os.path.join(os.path.dirname(__file__), "fixtures",
                        "singbox-vless-min.json")
    with open(path, encoding="utf-8") as fh:
        fixture = json.load(fh)

    profile = vless.parse_link(VLESS_LINK)
    link = {"port": 1080, "username": "check", "password": "check"}

    assert fixture == buildconfig.side_config_vless(profile, link)


def test_vless_боковой_это_mixed_и_vless_outbound(vless_build):
    _, sides, _, _, _ = vless_build()
    side = sides["home"]

    assert side["inbounds"][0]["type"] == "mixed"
    assert side["inbounds"][0]["tag"] == "socks-in"
    [out] = side["outbounds"]
    assert out["type"] == "vless"
    assert out["tag"] == buildconfig.VLESS_TAG
    assert out["server"] == "example.com"
    assert out["transport"] == {"type": "ws", "path": "/ws",
                                "headers": {"Host": "example.com"}}
    assert out["tls"]["utls"]["fingerprint"] == "chrome"
    assert side["route"]["final"] == buildconfig.VLESS_TAG


def test_reality_и_hysteria2_собираются_в_боковые_конфиги(vless_build):
    key = base64.urlsafe_b64encode(bytes([1] * 32)).decode("ascii").rstrip("=")
    reality = (f"vless://11111111-1111-4111-8111-111111111111@example.com:443"
               f"?encryption=none&security=reality&type=tcp&sni=example.com"
               f"&fp=chrome&pbk={key}&sid=a1b2")
    hysteria = ("hysteria2://secret@example.com:443?security=tls&sni=example.com"
                "&alpn=h3&fp=chrome&obfs=salamander&obfs-password=mask")

    _, sides, _, _, _ = vless_build(link=reality)
    [out] = sides["home"]["outbounds"]
    assert out["tls"]["reality"]["public_key"] == key
    assert "transport" not in out

    _, sides, _, _, _ = vless_build(link=hysteria)
    [out] = sides["home"]["outbounds"]
    assert out["type"] == "hysteria2"
    assert out["password"] == "secret"
    assert out["obfs"] == {"type": "salamander", "password": "mask"}


def test_vless_домен_сервера_резолвит_свой_bootstrap_dns(vless_build):
    _, sides, _, _, _ = vless_build()
    side = sides["home"]

    assert side["outbounds"][0]["domain_resolver"] == {
        "server": buildconfig.VLESS_DNS_TAG, "strategy": "prefer_ipv4"}
    assert side["dns"]["servers"] == [{"type": "udp",
                                       "tag": buildconfig.VLESS_DNS_TAG,
                                       "server": "8.8.8.8"}]


def test_vless_резолвленный_сервер_без_bootstrap_dns(vless_build, monkeypatch):
    monkeypatch.setattr(buildconfig, "peer_host",
                        lambda *_args, **_kw: "203.0.113.9")

    _, sides, _, _, _ = vless_build()
    side = sides["home"]

    assert side["outbounds"][0]["server"] == "203.0.113.9"
    assert "domain_resolver" not in side["outbounds"][0]
    assert "dns" not in side


def test_адрес_сервера_бокового_конфига_wg_и_vless():
    wg = {"endpoints": [{"peers": [{"address": "nl.example"}]}]}
    vl = {"outbounds": [{"type": "vless", "tag": "vless-out",
                         "server": "203.0.113.9"}]}

    assert buildconfig.side_host(wg) == "nl.example"
    assert buildconfig.side_host(vl) == "203.0.113.9"
    assert buildconfig.side_host({}) == ""

    assert buildconfig.set_side_host(wg, "203.0.113.9") is True
    assert wg["endpoints"][0]["peers"][0]["address"] == "203.0.113.9"
    assert buildconfig.set_side_host(vl, "203.0.113.10") is True
    assert vl["outbounds"][0]["server"] == "203.0.113.10"
    assert buildconfig.set_side_host({"outbounds": []}, "1.1.1.1") is False


def test_vless_основной_ходит_в_него_через_socks(vless_build):
    main, sides, _, _, _ = vless_build()

    socks = _by_tag(main["outbounds"], "socks-home")
    assert socks["type"] == "socks"
    assert socks["server"] == "127.0.0.1"
    assert socks["server_port"] == sides["home"]["inbounds"][0]["listen_port"]
    assert _by_tag(main["outbounds"], "via-home")["type"] == "selector"
    assert _by_tag(main["outbounds"], "out")["default"] == "via-home"
    assert main["route"]["final"] == "out"
    assert all(o.get("type") != "vless" for o in main["outbounds"])


def test_vless_основной_отдаёт_v6_пустым_no_v6(vless_build):
    main, _, sets, _, _ = vless_build()

    assert "fdfe:dcba:9876::1/126" in main["inbounds"][0]["address"]
    assert sets["no-v6"] == {"version": 3, "rules": []}


def test_vless_сервер_исключён_из_маршрутов_tun(vless_build):
    link = VLESS_LINK.replace("@example.com", "@203.0.113.5")
    main, _, _, _, _ = vless_build(link=link)

    assert "203.0.113.5/32" in main["inbounds"][0]["route_exclude_address"]


def test_исключение_сервера_vless_ipv4_и_ipv6(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "PEER_IPS_FILE", str(tmp_path / "peer-ips.json"))
    built = [({"id": "v4", "proto": "vless"},
              {"vless": {"server": "203.0.113.5"}}, None),
             ({"id": "v6", "proto": "vless"},
              {"vless": {"server": "2001:db8::1"}}, None)]

    assert buildconfig.peer_excludes(built) == ["2001:db8::1/128",
                                                "203.0.113.5/32"]


def test_vless_по_списку_берёт_include(vless_build):
    profile = subscriptions.add_profile(VLESS_LINK)
    tunnel = {"id": "home", "name": "Home", "mode": "list", "proto": "vless",
              "active": profile["id"], "enabled": True,
              "include": ["corp.example", "198.51.100.9"], "exclude": [],
              "exclude_apps": []}

    _, _, sets, _, report = vless_build(items=[tunnel])

    assert sets["rules-home"]["rules"] == [
        {"ip_cidr": ["198.51.100.9/32"], "domain_suffix": ["corp.example"]}]
    assert any("vless ws+tls" in line and "example.com:443" in line
               for line in report)


def test_vless_сборка_пишет_боковой_конфиг_без_conf(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "RUN", str(tmp_path))
    monkeypatch.setattr(paths, "CONF", str(tmp_path / "conf"))
    monkeypatch.setattr(paths, "SUBSCRIPTIONS_JSON",
                        str(tmp_path / "conf" / "subscriptions.json"))
    monkeypatch.setattr(paths, "PEER_IPS_FILE", str(tmp_path / "peer-ips.json"))
    monkeypatch.setattr(buildconfig, "peer_host",
                        lambda host, *_args, **_kw: host)
    profile = subscriptions.add_profile(VLESS_LINK)
    data = tunnels.validate({"tunnels": [{
        "id": "home", "name": "Home", "mode": "all", "proto": "vless",
        "active": profile["id"]}]})

    built = buildconfig.build(data, {"home": profile},
                              str(tmp_path / "config.json"),
                              log=lambda line: None)

    assert built == [("home", "Home")]
    side = _load(tmp_path / "tunnel-home.json")
    assert side["outbounds"][0]["type"] == "vless"
    assert side["route"]["final"] == buildconfig.VLESS_TAG


def test_фаза_dns_пира_называет_источник_без_адреса(monkeypatch):
    said = []
    monkeypatch.setattr(buildconfig, "_known_peer_ips", lambda: {})
    monkeypatch.setattr(buildconfig, "_remember_peer_ip", lambda *_: None)
    monkeypatch.setattr(buildconfig, "_ask_dns",
                        lambda name, wait: ("203.0.113.5", {}))

    assert buildconfig.resolve_peer("vpn.example", "main", said.append) == "203.0.113.5"

    [system] = [line for line in said if "фаза «DNS пира»" in line]
    assert "системный DNS" in system
    assert "203.0.113.5" not in system

    said.clear()
    monkeypatch.setattr(buildconfig, "_ask_dns",
                        lambda name, wait: (OSError("молчит"),
                                            {"8.8.8.8": "198.51.100.7"}))

    assert buildconfig.resolve_peer("vpn.example", "main", said.append) == "198.51.100.7"

    [public] = [line for line in said if "фаза «DNS пира»" in line]
    assert "публичный DNS" in public
    assert "198.51.100.7" not in public
