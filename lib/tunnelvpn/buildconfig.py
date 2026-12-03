#!/usr/bin/env python3
"""
Собирает конфиги sing-box-lx из обычных WireGuard/AmneziaWG .conf файлов.

Туннели и их правила — conf/tunnels.json (tunnels.py), у каждого активный
.conf в conf/tunnels/<id>/. Режим list — в туннель идут подсети из его
AllowedIPs и записи «пускать»; all — весь остальной трафик.

Процессов 1 + N: state/run/config.json — tun, маршрутизация и DNS;
state/run/tunnel-<id>.json — по процессу на туннель, каждый за своим socks
на loopback. Сбой туннеля чинится перезапуском одного его процесса: tun не
падает, а трафик упавшего основного до его возвращения идёт напрямую.

Подсети туннеля берутся ИЗ AllowedIPs его конфига, поэтому при ротации
достаточно положить новый файл — правки скрипта не нужны.

Зовётся службой при каждом включении, отдельно запускать не нужно.
"""

import ipaddress
import json
import ntpath
import socket
import os
import re
import secrets
import sys
import threading
import time

# Раскладку знает paths.py — здесь только имена.
from . import forwardproxy, paths, proxy, tunnels, winnet
from .tunnels import NAME_MAX, check_name, safe_name  # их зовут и через buildconfig

BASE = paths.BASE
CONF = paths.CONF

# Поля [Interface], которые sing-box ждёт как AWG-параметры (в нижнем регистре).
AWG_INT = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4")
AWG_HDR = ("h1", "h2", "h3", "h4")
AWG_CPS = ("i1", "i2", "i3", "i4", "i5")
# AWG 3.x: ключ шифрования заголовков, паддинг и тайминги-диапазоны "min-max".
# В .conf — CamelCase без разделителей, в sing-box — snake_case.
AWG3_STR = {"headerprotectionkey": "header_protection_key"}
AWG3_RANGE = {
    "contentpaddingaddition": "content_padding_addition",
    "rekeyaftertime": "rekey_after_time",
    "rekeytimeout": "rekey_timeout",
    "rejectaftertime": "reject_after_time",
    "keepalivetimeout": "keepalive_timeout",
    "maxhandshakeattempts": "max_handshake_attempts",
}
AWG3_BOOL = {"randomtrailers": "random_trailers",
             "disablecookies": "disable_cookies"}

# Потолок MTU для AWG с junk-параметрами: S1–S4 удлиняют пакеты, и с MTU
# из файла (часто 1420) они не пролезают в мобильных сетях и вложенных
# туннелях. Файл пользователя не меняем — режем только при сборке.
AWG_JUNK = ("jc", "s1", "s2", "s3", "s4")
AWG_MTU_MAX = 1280

# MTU tun — постоянный, не от туннелей: иначе правка MTU в .conf, включение
# туннеля и смена основного меняли бы основной конфиг и роняли tun
# (Tunnel.live_plan). 1280 — минимум IPv6, пролезает и во вложенные туннели.
TUN_MTU = 1280


# Раньше тип туннеля решало имя файла в плоском conf\. Эти шаблоны остались
# только для переезда старых установок: сначала в conf\corp и conf\personal,
# оттуда tunnels.migrate переносит их в туннели.
_LEGACY_CORP_PAT = (r"^corp\.conf$", r"^wg[-_0-9].*\.conf$", r"^wg\.conf$")
_LEGACY_PERSONAL_PAT = (r"^personal\.conf$", r"^(awg|amnezia).*\.conf$")


def migrate_flat():
    """Переносит конфиги из плоского conf\\ (до 0.3) по папкам типов.

    Тип берём по старым правилам имени — ровно так, как их понимала прежняя
    сборка, — поэтому после обновления включается то же, что и до него.
    Профиль, если он не указывал на перенесённый личный, — тот, что сборка
    брала сама. Возвращает [(имя, тип)] перенесённых.
    """
    moved = []
    try:
        files = sorted(os.listdir(CONF))
    except OSError:
        return moved
    for f in files:
        src = os.path.join(CONF, f)
        if not f.lower().endswith(".conf") or not os.path.isfile(src):
            continue
        kind = ("corp" if any(re.match(p, f, re.IGNORECASE)
                              for p in _LEGACY_CORP_PAT) else "personal")
        name = safe_name(f)
        folder = os.path.join(CONF, kind)
        os.makedirs(folder, exist_ok=True)
        os.replace(src, os.path.join(folder, f"{name}.conf"))
        moved.append((name, kind))
    personal = [n for n, kind in moved if kind == "personal"]
    if personal and _legacy_profile() not in personal:
        with open(paths.PROFILE_FILE, "w", encoding="utf-8") as fh:
            fh.write(legacy_default_personal(personal))
    return moved


def _legacy_profile():
    try:
        with open(paths.PROFILE_FILE, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def legacy_default_personal(names):
    """Какой личный сборка брала без профиля до 0.3: personal.conf, потом awg*."""
    for pat in _LEGACY_PERSONAL_PAT:
        found = [n for n in sorted(names)
                 if re.match(pat, f"{n}.conf", re.IGNORECASE)]
        if found:
            return found[0]
    return ""


def check_conf_text(text):
    """Соберётся ли из текста туннель. None — да, иначе причина отказа.

    Ловит случайно выбранный не тот файл (site.env, пустой) до того, как он
    ляжет в conf\\ вместо ключей, и конфиг, на котором встанет сборка: без
    ключа или Endpoint, с опечаткой в числе. Правила — те же, что у endpoint:
    иначе такой конфиг ложится и не даёт включить весь VPN.
    """
    sections = {line.strip().lower() for line in (text or "").splitlines()}
    if "[interface]" not in sections or "[peer]" not in sections:
        return "это не конфиг WireGuard: нет секции [Interface] или [Peer]"
    try:
        _endpoint(parse_text(text), "check", 1280)
    except ValueError as exc:
        return str(exc)
    return None


def parse_text(text, where="конфиг"):
    """Разбирает текст wg-quick/awg-quick в {'interface': {...}, 'peer': {...}}.

    Без секции — ValueError: служба разбирает так и добавляемый конфиг, а
    ей падать нельзя. where — что назвать в причине.
    """
    out = {"interface": {}, "peer": {}}
    section = None
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            section = line.strip("[]").strip().lower()
            continue
        if "=" not in line or section not in ("interface", "peer"):
            continue
        key, val = line.split("=", 1)
        out[section][key.strip().lower()] = val.strip()
    if not out["interface"] or not out["peer"]:
        raise ValueError(f"{where}: не хватает секции [Interface] или [Peer]")
    return out


def parse_conf(path):
    """Разбирает .conf с диска; без секции — выход сборки с причиной."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    try:
        return parse_text(text, path)
    except ValueError as exc:
        sys.exit(str(exc))


def conf_dns(conf):
    """IPv4-адреса из [Interface] DNS; имена и IPv6 sing-box туннеля не нужны."""
    return [d for d in split_list(conf["interface"].get("dns", ""))
            if re.match(r"^[\d.]+$", d)]


def is_full(conf):
    """Есть ли в AllowedIPs 0.0.0.0/0: такой сервер принимает любой трафик."""
    for cidr in split_list(conf["peer"].get("allowedips", "")):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen == 0:
            return True
    return False


# Поля маскировки AmneziaWG: хоть одно в [Interface] — конфиг AWG, без них — WG.
AWG_KEYS = (*AWG_INT, *AWG_HDR, *AWG_CPS, *AWG3_STR, *AWG3_RANGE, *AWG3_BOOL)


def is_awg(conf):
    """Конфиг AmneziaWG: в [Interface] есть поле маскировки (бейдж AWG в окне)."""
    return any(k in conf["interface"] for k in AWG_KEYS)


def _is_cidr(value):
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def split_list(value):
    return [x.strip() for x in value.split(",") if x.strip()]


def has_v6(conf):
    """Сервер выдал v6-адрес в [Interface] Address. ::/0 в AllowedIPs не
    в счёт: конфиги пишут его по привычке."""
    return any(ipaddress.ip_network(a, strict=False).version == 6
               for a in split_list(conf["interface"].get("address", ""))
               if _is_cidr(a))


# Сколько ждём DNS за адресом пира. Без потолка getaddrinfo висел
# 12 с, когда DNS роутера не отвечал, — и столько же стояло переподключение.
SYSTEM_DNS_WAIT = 4.0
# Запасные DNS: спрашиваем разом с системным, но их ответ берём, только
# если системный не ответил. Только запасные: в корп-сети
# системный отдаёт внутренний адрес пира, а публичный оттуда молчит.
PUBLIC_DNS = ("8.8.8.8", "1.1.1.1")


def _ask_dns(name, wait):
    """Спрашивает системный и запасные DNS разом, ждёт не дольше wait.

    Возвращает (системный, {сервер: IPv4}); системный — адрес, исключение
    или None, если промолчал. Ответ системного главный, поэтому запасных
    ждём, только пока он не ответил сам. Спрашивать по очереди стоило до
    трёх потолков подряд. getaddrinfo не прервать, поэтому каждый запрос
    идёт в фоновом потоке: зависший доживёт своё сам.
    """
    answers = {}
    ready = threading.Condition()

    def system():
        try:
            return socket.getaddrinfo(name, None, socket.AF_INET)[0][4][0]
        except (OSError, IndexError) as exc:
            return OSError(str(exc))

    def run(source, ask):
        answer = ask()
        with ready:
            answers[source] = answer
            ready.notify_all()

    asks = {None: system}
    for server in PUBLIC_DNS:
        asks[server] = lambda server=server: winnet.resolve4_via(
            name, server, timeout=wait)
    for source, ask in asks.items():
        threading.Thread(target=run, args=(source, ask), daemon=True).start()

    def settled():
        sys_answer = answers.get(None)
        if isinstance(sys_answer, str):
            return True
        publics = [answers.get(s) for s in PUBLIC_DNS]
        return sys_answer is not None and (any(publics)
                                           or len(answers) == len(asks))

    with ready:
        ready.wait_for(settled, wait)
        found = dict(answers)
    return found.pop(None, None), {s: ip for s, ip in found.items() if ip}


def _usable_peer_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified or addr.is_multicast)


PEER_IP_TTL = 300.0
# Удачные адреса этой сети: имя → (индекс интерфейса, шлюз, VPN, адрес, когда).
_peer_cache = {}


def _peer_net(net_dns):
    iface, gw = winnet.default_route()
    return iface, gw, bool(net_dns)


def _cached_peer(name, key):
    rec = _peer_cache.get(name)
    if rec is None or rec[:3] != key:
        return ""
    if time.monotonic() - rec[4] > PEER_IP_TTL:
        return ""
    return rec[3]


def _known_peer_ips():
    """Последние удачные адреса пиров: {имя: IPv4}."""
    try:
        with open(paths.PEER_IPS_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for name, ip in data.items():
        if isinstance(ip, str) and _usable_peer_ip(ip):
            out[name] = ip
    return out


def _remember_peer_ip(name, ip, key=None):
    """Запоминает удачный адрес. Не вышло записать — не беда, сборка важнее."""
    if not _usable_peer_ip(ip):
        return
    _peer_cache[name] = (*(key or _peer_net(False)), ip, time.monotonic())
    known = _known_peer_ips()
    if known.get(name) == ip:
        return
    known[name] = ip
    tmp = paths.PEER_IPS_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(known, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, paths.PEER_IPS_FILE)
    except OSError:
        pass


def resolve_peer(name, tag, log=print, net_dns=None):
    """Адрес пира: системный DNS, затем публичный, затем прошлый удачный.

    Без запасных путей переподключение зависело от DNS роутера: тот молчал,
    и туннель не поднимался, хотя адрес сервера не менялся месяцами.

    net_dns — порт DNS-входа работающего основного процесса (peer_dns_port):
    пока VPN поднят, системный DNS смотрит в основной туннель, и имя сервера
    в офисе резолвилось публичным адресом, на который сеть не отвечает, —
    туннель работал, только если включён раньше основного. Пакеты к пиру
    идут мимо туннеля, через аплинк, поэтому и имя спрашиваем у DNS сети.
    """
    began = time.monotonic()

    def phase(source):
        log(f"· фаза «DNS пира»: {time.monotonic() - began:.1f} с · {source}")

    key = _peer_net(net_dns)
    cached = _cached_peer(name, key)
    if cached:
        log(f"  [{tag}] {name} → {cached} (тот же адрес в этой сети)")
        phase("кэш адреса пира")
        return cached

    known = _known_peer_ips().get(name)
    if net_dns:
        ip = winnet.resolve4_via(name, "127.0.0.1", SYSTEM_DNS_WAIT, port=net_dns)
        if ip and not _usable_peer_ip(ip):
            log(f"  [{tag}] {name}: DNS сети вернул {ip} — не адрес сервера, пропускаю")
            ip = ""
        if ip:
            # Удачный ответ — тоже в журнал: какой адрес и от кого получил
            # пир, — первое, что нужно, когда сервер «не отвечает».
            log(f"  [{tag}] {name} → {ip} (DNS сети, VPN поднят)")
            phase("DNS сети")
            _remember_peer_ip(name, ip, key)
            return ip
        if known:
            log(f"  [{tag}] {name}: DNS сети не ответил, беру прошлый адрес {known}")
            phase("прошлый адрес")
            return known
        log(f"  [{tag}] {name}: DNS сети не ответил, прошлого адреса нет — "
            f"спрашиваю системный")
    ip, publics = _ask_dns(name, SYSTEM_DNS_WAIT)
    if isinstance(ip, str) and not _usable_peer_ip(ip):
        log(f"  [{tag}] {name}: системный DNS вернул {ip} — не адрес сервера, пропускаю")
        ip = None
    if not isinstance(ip, str):
        exc = ip or TimeoutError(f"системный DNS молчит {SYSTEM_DNS_WAIT:g} с")
        for server in PUBLIC_DNS:
            ip = publics.get(server)
            if ip and _usable_peer_ip(ip):
                log(f"  [{tag}] {name}: системный DNS не ответил ({exc}), "
                    f"{ip} через {server}")
                break
        else:
            ip = known
            if not ip:
                sys.exit(f"[{tag}] не удалось резолвить {name}: {exc}; "
                         f"публичный DNS не ответил, прошлого адреса нет")
            log(f"  [{tag}] {name}: ни один DNS не ответил ({exc}), "
                f"беру прошлый адрес {ip}")
            phase("прошлый адрес")
            return ip
        phase("публичный DNS")
    else:
        log(f"  [{tag}] {name} → {ip} (системный DNS)")
        phase("системный DNS")
    _remember_peer_ip(name, ip, key)
    return ip


def peer_host(host, tag, log=print, net_dns=None):
    """Адрес пира для конфига: IP как есть, имя — резолвим (net_dns — в
    resolve_peer)."""
    if not re.match(r"^[\d.]+$", host) and ":" not in host:
        name = host
        host = resolve_peer(name, tag, log, net_dns)

        # НЕ подменять частный адрес публичным. Корп-сервер доступен по
        # внутреннему адресу (имя из конфига -> адрес внутри сети), и именно на
        # него отвечает; публичный 178.209.105.2 из этой сети молчит.
        # Такая подмена ломала корп-туннель: пакеты уходили, ответов не было.
        # Принудительно взять публичный адрес: SB_ENDPOINT_PUBLIC=1
        if (ipaddress.ip_address(host).is_private
                and os.environ.get("SB_ENDPOINT_PUBLIC") == "1"):
            # Спрашиваем публичный DNS в обход системного: системный в корп-сети
            # как раз и отдаёт внутренний адрес, ради обхода которого сюда и
            # зашли. dig на Windows нет, поэтому Resolve-DnsName с -Server.
            pub = winnet.resolve4_via(name, "8.8.8.8") or \
                  winnet.resolve4_via(name, "1.1.1.1")
            if pub:
                log(f"  [{tag}] {name}: {host} -> публичный {pub}")
                host = pub
    return host


def endpoint(conf, tag, default_mtu, log=print, resolve=True, net_dns=None):
    """Строит sing-box endpoint из разобранного .conf. resolve=False — имя
    пира остаётся именем: основному конфигу адрес пира не нужен. net_dns — в
    resolve_peer. Ошибка в конфиге — выход сборки с причиной."""
    try:
        ep = _endpoint(conf, tag, default_mtu)
    except ValueError as exc:
        sys.exit(f"[{tag}] {exc}")

    # Имя резолвим ЗДЕСЬ, пока системный DNS ещё обычный. Иначе sing-box при
    # старте попробует резолвить его через свой же туннель, который в этот
    # момент не поднят, и упадёт с "context deadline exceeded".
    if resolve:
        peer = ep["peers"][0]
        peer["address"] = peer_host(peer["address"], tag, log, net_dns)

    if any(ep.get(k) for k in AWG_JUNK) and ep["mtu"] > AWG_MTU_MAX:
        log(f"  [{tag}] MTU {ep['mtu']} -> {AWG_MTU_MAX}: AWG с junk-параметрами")
        ep["mtu"] = AWG_MTU_MAX
    return ep


def _endpoint(conf, tag, default_mtu):
    """endpoint без резолва и потолка MTU. Конфиг, из которого его не
    собрать, — ValueError с причиной: так его проверяет и check_conf_text."""
    iface, peer = conf["interface"], conf["peer"]

    for required, where in (("PrivateKey", iface), ("PublicKey", peer),
                            ("Endpoint", peer), ("AllowedIPs", peer)):
        if required.lower() not in where:
            raise ValueError(f"в конфиге нет обязательного поля {required}")

    host, _, port = peer["endpoint"].rpartition(":")
    if not (host and port.isascii() and port.isdigit() and 0 < int(port) < 65536):
        raise ValueError(f"Endpoint должен быть host:port, получено {peer['endpoint']!r}")

    ep = {
        "type": "wireguard",
        "tag": tag,
        "mtu": _int(iface.get("mtu", default_mtu), "MTU"),
        "address": split_list(iface.get("address", "")),
        "private_key": iface["privatekey"],
        "peers": [{
            "address": host,
            "port": int(port),
            "public_key": peer["publickey"],
            "allowed_ips": split_list(peer["allowedips"]),
        }],
    }
    if "presharedkey" in peer:
        ep["peers"][0]["pre_shared_key"] = peer["presharedkey"]
    if "persistentkeepalive" in peer:
        ep["peers"][0]["persistent_keepalive_interval"] = num_or_range(
            peer["persistentkeepalive"], "PersistentKeepalive")

    # AWG-обфускация: числа как числа, magic-заголовки-диапазоны как строки.
    for k in AWG_INT:
        if k in iface:
            ep[k] = _int(iface[k], k.capitalize())
    for k in AWG_HDR:
        if k in iface:
            ep[k] = num_or_range(iface[k], k.upper())
    for k in AWG_CPS:
        if k in iface:
            ep[k] = iface[k]
    for k, key in AWG3_STR.items():
        if k in iface:
            ep[key] = iface[k]
    for k, key in AWG3_RANGE.items():
        if k in iface:
            ep[key] = num_or_range(iface[k], key)
    for k, key in AWG3_BOOL.items():
        if k in iface:
            ep[key] = iface[k].lower() in ("1", "true", "yes", "on")
    return ep


def _int(value, field):
    """Число из .conf. Опечатка — ValueError с именем поля, а не трейсбек:
    причина уходит в окно."""
    try:
        return int(str(value).strip())
    except ValueError:
        raise ValueError(f"{field} = {value!r}: ожидаю целое число") from None


def as_int(value, tag, field):
    """_int для сборки: опечатка — выход с причиной, последняя строка вывода
    уходит в окно."""
    try:
        return _int(value, field)
    except ValueError as exc:
        sys.exit(f"[{tag}] {exc}")


def num_or_range(value, field):
    """Число или диапазон "min-max": "25" -> 25, "25-35" -> "25-35".

    Диапазоны пришли с AmneziaWG 2.0 (H1–H4) и 3.x (тайминги, keepalive).
    sing-box-lx принимает их строкой, а число — числом.
    """
    v = str(value).strip()
    lo, sep, hi = v.partition("-")
    if not sep:
        return _int(v, field)
    _int(lo, field)
    _int(hi, field)
    return f"{lo.strip()}-{hi.strip()}"


def allowed_nets(conf, v6=False):
    """Подсети из AllowedIPs, без маршрута по умолчанию; IPv6 — только с v6 на tun."""
    nets = []
    for cidr in split_list(conf["peer"].get("allowedips", "")):
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0 or (net.version == 6 and not v6):
            continue
        nets.append(str(net))
    return nets


def split_entries(entries, v6=False):
    """Записи списка туннеля (routelist) → (ip_cidr, domain_suffix) sing-box.

    «x.su» — сам домен и поддомены, «*.x.su» → «.x.su» — только поддомены.
    IPv6 без v6 на tun отбрасываем, как и AllowedIPs: соединение по нему всё
    равно умерло бы в туннеле.
    """
    nets, domains = [], []
    for entry in entries:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            domains.append(entry[1:] if entry.startswith("*.") else entry)
            continue
        if net.version == 4 or v6:
            nets.append(str(net))
    return nets, domains


def _match(nets, domains):
    """Условие правила sing-box. Пустых полей не пишем: правило без условий
    совпадает со всем."""
    match = {}
    if nets:
        match["ip_cidr"] = nets
    if domains:
        match["domain_suffix"] = domains
    return match


def tunnel_rule(nets, domains):
    """Что туннель «по списку» забирает — правило его rule-set; None — пускать
    нечего.

    ip_cidr и domain_suffix в одном правиле sing-box объединяет через «или».
    Списки «Мимо VPN» и «Программы мимо VPN» основного — отдельное правило,
    поэтому у туннеля «по списку» исключений нет.
    """
    return _match(nets, domains) or None


def rule_set(*rules):
    """Содержимое локального rule-set: правила без пустых (None, {}). Правила
    rule-set sing-box объединяет через «или». Пустой не совпадает ни с чем —
    правило со ссылкой на него ничего не забирает."""
    return {"version": RULE_SET_VERSION, "rules": [r for r in rules if r]}


# Спецсимволы регулярок Go (RE2). Экранируем сами, а не re.escape: тот
# следует правилам Python, и совместимость с RE2 там не обещана.
_RE2_SPECIAL = re.compile(r"([\\.+*?()|\[\]{}^$])")


def app_rule(apps):
    """Программы «мимо основного» — правило rule-set, иначе None.

    Отдельным правилом, а не полем рядом с ip_cidr: внутри одного правила
    sing-box складывает адрес и процесс через «и». Регулярка без регистра, а не
    process_path: пути Windows регистр не различают, а путь запущенного
    процесса не обязан совпасть с введённым буква в букву.
    """
    if not apps:
        return None
    patterns = []
    for p in apps:
        patterns.extend([
            "(?i)^" + _RE2_SPECIAL.sub(r"\\\1", p) + "$",
            r"(?i)(^|.*\\)" + _RE2_SPECIAL.sub(r"\\\1", ntpath.basename(p)) + "$",
        ])
    unique = []
    seen = set()
    for pattern in patterns:
        if pattern.lower() not in seen:
            seen.add(pattern.lower())
            unique.append(pattern)
    return {"process_path_regex": unique}


def off_endpoint(domains, host):
    """Домены для DNS туннеля без того, под которым живёт его сервер.

    Иначе имя сервера пришлось бы резолвить через DNS туннеля, который
    доступен только когда туннель уже поднят, — замкнутый круг.
    """
    host = host.lower()

    def covers(d):
        if d.startswith("."):
            return host.endswith(d)
        return host == d or host.endswith(f".{d}")
    return [d for d in domains if not covers(d)]


def corp_diagnostics(ep):
    """SB_CORP_* — диагностика туннелей «по списку», без правки файлов."""
    # SB_CORP_SYSTEM=1 — поднимать туннель системным интерфейсом.
    # Оставлено запасным выходом от macOS-версии. Там для эндпоинта с одним
    # пиром sing-box открывал connected UDP-сокет, отправка с явным адресом
    # получателя давала EISCONN, ломалась переустановка ключей раз в ~2 минуты
    # и туннель тихо умирал. На Windows этот путь другой, и дефект не
    # воспроизводится — но если туннель начнёт отваливаться по тому же
    # расписанию, проверять стоит отсюда.
    if os.environ.get("SB_CORP_SYSTEM") == "1":
        ep["system"] = True

    # SB_CORP_AWG=1 — пустить туннель через AWG-код форка с нейтральными
    # параметрами. При Jc=0, S1=S2=0 и H1..H4 = 1,2,3,4 пакеты AmneziaWG
    # побайтово совпадают с ванильным WireGuard (это штатные номера типов
    # сообщений), поэтому обычный сервер принимает их как есть.
    # Смысл: личный туннель на этом же коде работает без ошибок, а обычный
    # WireGuard-путь форка отбивался EISCONN при рукопожатии (см. выше).
    if os.environ.get("SB_CORP_AWG") == "1":
        ep.update({"jc": 0, "jmin": 0, "jmax": 0, "s1": 0, "s2": 0,
                   "h1": 1, "h2": 2, "h3": 3, "h4": 4})

    # SB_CORP_2PEERS=1 — добавить фиктивного второго пира.
    # sing-box открывает connected UDP-сокет ТОЛЬКО когда пир один; при двух и
    # более он использует ListenPacket, где отправка с явным адресом легальна
    # и EISCONN не возникает. Пир-пустышка ведёт в TEST-NET-1 (RFC 5737),
    # трафика туда нет, на маршрутизацию он не влияет.
    if os.environ.get("SB_CORP_2PEERS") == "1":
        ep["peers"].append({
            "address": "192.0.2.1",
            "port": 51820,
            "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "allowed_ips": ["192.0.2.2/32"],
        })
    # SB_CORP_MTU=1380 — MTU туннелей «по списку».
    if os.environ.get("SB_CORP_MTU"):
        ep["mtu"] = as_int(os.environ["SB_CORP_MTU"], ep["tag"], "SB_CORP_MTU")


def dns_section(by_tunnel, public_detour, public_type="https"):
    """Серверы и правила DNS: домены туннеля — в его DNS, «не пускать»
    основного — в DNS сети, остальное — 8.8.8.8.

    by_tunnel — [(id, адрес DNS, домены)] туннелей «по списку» с DNS в .conf.
    Домены — в rule-set names-<id>: их, как и правила маршрута, sing-box
    перечитывает с диска сам.
    DNS туннеля спрашиваем по TCP. По UDP sing-box держит к нему один сокет
    через туннель; ответы на нём терялись (больше половины запросов шли
    3–10 с), и новый сокет sing-box открывал только по таймауту — клиент
    Windows к этому времени уже отвечал «хост не найден». У TCP потеря
    пакета — повтор через доли секунды, а не таймаут всего запроса.
    """
    servers, rules = [], []
    for tid, server, _domains in by_tunnel:
        servers.append({"type": "tcp", "tag": dns_tag(tid),
                        "server": server, "detour": via_tag(tid)})
        rules.append({"rule_set": [names_tag(tid)], "server": dns_tag(tid)})
    # Публичный DNS идёт тем же выходом, что и трафик: упал основной туннель —
    # переключатель OUT_TAG уводит в direct и его. Иначе без основного не
    # резолвилось бы ни одно имя, и запасной выход был бы бесполезен.
    # В сам direct detour не ведём: такой sing-box отвергает.
    public = {"type": public_type, "tag": PUBLIC_DNS_TAG, "server": "8.8.8.8"}
    if public_detour:
        public["detour"] = public_detour
    servers.append(public)
    # Имена «не пускать» основного спрашиваем у DNS сети, напрямую: трафик к
    # ним идёт мимо туннеля, и адрес нужен тот, что видит эта сеть. Сайт
    # офиса публичный DNS отдаёт внешним адресом, а изнутри офиса тот
    # отказывает в соединении; DNS офиса отдаёт внутренний. Сервер dhcp сам
    # берёт DNS аплинка и следует за сменой сети — основной конфиг от сети не
    # зависит. Сеть без DHCP (статический адрес) ему DNS не отдаст.
    servers.append({"type": "dhcp", "tag": UPLINK_DNS_TAG})
    rules.append({"rule_set": [BYPASS_NAMES_TAG], "server": UPLINK_DNS_TAG})
    return servers, rules


# Частные диапазоны: всё, что не отдано туннелям «по списку», ходит напрямую.
LOCAL_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
              "169.254.0.0/16", "224.0.0.0/4"]

# Каждый туннель живёт в своём процессе sing-box (боковой: state/run/tunnel-<id>.json):
# сторож перезапускает упавший один, не трогая tun, маршруты и другие туннели.
# Основной процесс ходит в каждый через selector via-<id> над двумя socks на
# loopback — слотами: перезапуск поднимает новый процесс на свободном слоте,
# переключает via-<id> и только потом гасит старый (Tunnel.restart_side), и
# соединения не ждут, пока процесса нет совсем.
#
# Теги туннеля строятся из его id. id — только [a-z0-9-] (tunnels.check_id),
# поэтому тег туннеля не совпадёт с постоянными: у тех нет префикса с дефисом.
def ep_tag(tid):
    return f"wg-{tid}"


SLOTS = 2


def socks_tag(tid, slot=0):
    """socks-<id> и socks2-<id>: префикс второго слота не начинается с
    «socks-», и side_ids не примет его за туннель."""
    return f"socks{slot + 1 if slot else ''}-{tid}"


def via_tag(tid):
    return f"via-{tid}"


def dns_tag(tid):
    return f"dns-{tid}"


# Что забирает туннель «по списку», лежит не в основном конфиге, а в двух
# локальных rule-set: rules-<id> — для маршрута, names-<id> — домены для его
# DNS. Файл rule-set sing-box перечитывает сам, когда тот меняется, — tun при
# этом не падает. Для DNS — отдельный и только с доменами: rule-set с ip_cidr
# в правиле DNS sing-box 1.14 при перечитывании отвергает и молча оставляет
# старые правила (проверено на 1.14.2-lx.11).
def rules_tag(tid):
    return f"rules-{tid}"


def names_tag(tid):
    return f"names-{tid}"


# «Не пускать» основного — напрямую, мимо out.
BYPASS_TAG = "bypass"
# Его домены — для DNS сети (UPLINK_DNS_TAG). Отдельный и только с доменами,
# как names-<id>: rule-set с ip_cidr в правиле DNS sing-box не перечитывает.
BYPASS_NAMES_TAG = "bypass-names"
# IPv6 при выходе без v6 — отказ до соединения.
NO_V6_TAG = "no-v6"

RULE_SET_VERSION = 3


# Выход для всего, что не забрали туннели «по списку» и не локальная сеть:
# основной туннель, а пока он мёртв — напрямую (с kill-switch — в block).
# Переключает служба через clash_api, без перезапуска.
OUT_TAG = "out"
DIRECT_TAG = "direct"
# Kill-switch (kill_switch в tunnels.json): пока основной мёртв, out — сюда, а не в
# direct. Block в selector sing-box 1.14.2-lx.11 принимает без предупреждений.
# В конфиге он всегда: галочка — выбор selector, не перезапуск.
BLOCK_TAG = "block"
# Выходы «мимо основного»: сторож из них пробует вернуть out на основной.
AWAY_TAGS = (DIRECT_TAG, BLOCK_TAG)
PUBLIC_DNS_TAG = "dns"
DNS_PROBE_NAME = "example.com"
# DNS сети аплинка. Без префикса dns-: tunnel_dns и NRPT приняли бы его за
# DNS туннеля.
UPLINK_DNS_TAG = "uplink"
# DNS-вход основного процесса на loopback: его запросы — только в DNS сети
# (UPLINK_DNS_TAG). Им служба резолвит имена пиров при поднятом VPN
# (resolve_peer, net_dns): системный DNS тогда смотрит в основной туннель.
PEER_DNS_IN = "peer-dns-in"
PROXY_IN = "proxy-in"
VLESS_TAG = "vless-out"
VLESS_DNS_TAG = "dns-bootstrap"


def _free_port(kind=socket.SOCK_STREAM):
    """Свободный порт на loopback. Его могут занять между проверкой и
    стартом sing-box — тогда старт упадёт с понятной ошибкой в журнале."""
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def new_link():
    """Порт, логин и пароль socks между процессами — новые на каждую сборку.

    Порт на loopback открыт любому локальному процессу; без пароля чужая
    программа ходила бы в рабочую сеть нашим туннелем.
    """
    return {"port": _free_port(),
            "username": secrets.token_hex(8),
            "password": secrets.token_urlsafe(24)}


def public_dns_type():
    """https, пока служба не отметила отказ DoH, иначе tcp."""
    return "tcp" if os.path.exists(paths.DNS_FALLBACK) else "https"


def proxy_port():
    """Порт mixed-входа: прежний из state\\run\\proxy.json, иначе свободный."""
    port = read_json(paths.PROXY_JSON).get("port")
    if isinstance(port, int) and 0 < port < 65536:
        return port
    return _free_port()


def new_api():
    """Адрес и секрет clash_api основного процесса и порт его PEER_DNS_IN."""
    return {"port": _free_port(), "secret": secrets.token_urlsafe(24),
            "dns": _free_port(socket.SOCK_DGRAM)}


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path)
    # На Windows chmod почти ничего не значит — приватные ключи закрывает не
    # он, а ACL каталога данных, который выставляет установщик. Строку
    # оставляем ради запусков из исходников под WSL и ради явности.
    os.chmod(path, 0o600)


def read_json(path):
    """Собранный конфиг как словарь; нет или битый — пустой."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def side_json(tid, slot=0):
    """Путь к конфигу бокового процесса туннеля. С префиксом: id «config»
    иначе затёр бы config.json рядом. Второй слот — tunnel2-<id>.json: его
    пишет запуск из первого (slot_config), сборка — только первый."""
    return os.path.join(paths.RUN, f"tunnel{slot + 1 if slot else ''}-{tid}.json")


def _mixed_inbound(link):
    return {
        "type": "mixed", "tag": "socks-in",
        "listen": "127.0.0.1", "listen_port": link["port"],
        "users": [{"username": link["username"],
                   "password": link["password"]}],
    }


def side_config(ep, link, level="info"):
    """Конфиг бокового процесса: вход на loopback и один endpoint.

    Вход mixed: основной процесс ходит в него по socks, а пробер — CONNECT
    на DNS туннеля (probe._dns_via_proxy). Через tun этот запрос перехватывал
    DNS основного процесса и отвечал из кэша: 13 октября после замены на
    нерабочий конфиг туннель «отвечал» адресом от прежнего."""
    return {
        "log": {"level": level, "timestamp": True},
        "inbounds": [_mixed_inbound(link)],
        "endpoints": [ep],
        "route": {
            "final": ep["tag"],
            # Без автоопределения: оно привязало бы сокет к интерфейсу по
            # умолчанию, а это tun основного процесса — пакеты к пиру ушли
            # бы обратно в tun. К пиру их ведёт host-маршрут через аплинк.
            "auto_detect_interface": False,
        },
    }


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def side_config_vless(profile, link, level="info", server=""):
    out = proxy.to_outbound(profile, VLESS_TAG)
    if server:
        out["server"] = server
    config = {
        "log": {"level": level, "timestamp": True},
        "inbounds": [_mixed_inbound(link)],
        "outbounds": [out],
        "route": {
            "final": VLESS_TAG,
            "auto_detect_interface": False,
        },
    }
    if not _is_ip(out["server"]):
        out["domain_resolver"] = {"server": VLESS_DNS_TAG,
                                  "strategy": "prefer_ipv4"}
        config["dns"] = {"servers": [{"type": "udp", "tag": VLESS_DNS_TAG,
                                      "server": PUBLIC_DNS[0]}]}
    if profile["proto"] in forwardproxy.PROTOS:
        config.setdefault("dns", {"servers": [{"type": "local", "tag": VLESS_DNS_TAG}]})
        config["route"]["default_domain_resolver"] = VLESS_DNS_TAG
    return config


def proxy_check_config(profiles, links):
    config = {"log": {"level": "error", "timestamp": True},
              "inbounds": [], "outbounds": [],
              "dns": {"servers": [{"type": "local", "tag": VLESS_DNS_TAG}]},
              "route": {"rules": [], "auto_detect_interface": False,
                        "default_domain_resolver": VLESS_DNS_TAG}}
    for index, (profile, link) in enumerate(zip(profiles, links)):
        tag = f"proxy-check-{index}"
        inbound = {**_mixed_inbound(link), "tag": tag}
        out = proxy.to_outbound(profile, tag)
        out["domain_resolver"] = VLESS_DNS_TAG
        config["inbounds"].append(inbound)
        config["outbounds"].append(out)
        config["route"]["rules"].append({"inbound": [tag], "action": "route", "outbound": tag})
    return config


def side_host(cfg):
    for ep in cfg.get("endpoints") or []:
        for peer in ep.get("peers") or []:
            host = (peer.get("address") or "").strip()
            if host:
                return host
    for ob in cfg.get("outbounds") or []:
        if ob.get("type") in proxy.OUTBOUND_TYPES:
            return (ob.get("server") or "").strip()
    return ""


def set_side_host(cfg, host):
    for ep in cfg.get("endpoints") or []:
        for peer in ep.get("peers") or []:
            if (peer.get("address") or "").strip():
                peer["address"] = host
                return True
    for ob in cfg.get("outbounds") or []:
        if ob.get("type") in proxy.OUTBOUND_TYPES:
            ob["server"] = host
            return True
    return False


def slot_config(cfg, link):
    """Боковой конфиг cfg со входом на связь link другого слота."""
    inbound = {**cfg["inbounds"][0], "listen_port": link["port"],
               "users": [{"username": link["username"],
                          "password": link["password"]}]}
    return {**cfg, "inbounds": [inbound]}


def trial_config(ep, link):
    """Конфиг проверки одного конфига вне VPN (Tunnel.trial): как у бокового,
    но вход http — проверке хватает urllib и CONNECT, socks в стандартной
    библиотеке нет. AllowedIPs — весь адрес, как в сборке: DNS туннеля и адрес
    проверки бывают вне подсетей конфига."""
    peer = {**ep["peers"][0], "allowed_ips": ["0.0.0.0/0"]}
    cfg = side_config({**ep, "peers": [peer]}, link)
    cfg["inbounds"][0].update(type="http", tag="http-in")
    return cfg


def rule_set_json(tag):
    """Путь к файлу rule-set. Префикс тега не даёт совпасть с config.json и
    боковыми tunnel-<id>.json рядом."""
    return os.path.join(paths.RUN, f"{tag}.json")


def rule_set_rules(main_cfg, tag):
    """Правила rule-set из файла, на который ссылается основной конфиг; нет
    ссылки или файла — []."""
    for rs in main_cfg.get("route", {}).get("rule_set", []):
        if rs.get("tag") == tag and rs.get("path"):
            return read_json(rs["path"]).get("rules", [])
    return []


def side_link(main_cfg, tid, slot=0):
    """Порт и логин socks слота slot бокового процесса из основного конфига,
    иначе None."""
    for ob in main_cfg.get("outbounds", []):
        if ob.get("tag") == socks_tag(tid, slot):
            return {"port": ob.get("server_port"),
                    "username": ob.get("username"),
                    "password": ob.get("password")}
    return None


def links_of(main_cfg):
    """{id: [связь каждого слота]} туннелей основного конфига — links для
    assemble: с ними основной выходит тем же."""
    return {tid: [side_link(main_cfg, tid, s) for s in range(SLOTS)]
            for tid in side_ids(main_cfg)}


def side_ids(main_cfg):
    """id туннелей, чьи боковые процессы ждёт основной конфиг, по порядку."""
    prefix = socks_tag("")
    return [ob["tag"][len(prefix):] for ob in main_cfg.get("outbounds", [])
            if ob.get("type") == "socks"
            and ob.get("tag", "").startswith(prefix)]


def main_id(main_cfg):
    """id основного туннеля — того, что за selector out, — иначе None."""
    prefix = via_tag("")
    for ob in main_cfg.get("outbounds", []):
        if ob.get("tag") == OUT_TAG:
            tag = ob.get("default") or ""
            return tag[len(prefix):] if tag.startswith(prefix) else None
    return None


def ep_of_socks(tag):
    """Тег endpoint туннеля по тегу его socks-выхода любого слота или его
    via-<id>; чужой тег — как есть."""
    for prefix in (*(socks_tag("", s) for s in range(SLOTS)), via_tag("")):
        if tag.startswith(prefix) and len(tag) > len(prefix):
            return ep_tag(tag[len(prefix):])
    return tag


def tunnel_dns(main_cfg):
    """{id: адрес DNS туннеля} из основного конфига, по порядку туннелей."""
    prefix = dns_tag("")
    return {s["tag"][len(prefix):]: s.get("server", "")
            for s in main_cfg.get("dns", {}).get("servers", [])
            if s.get("tag", "").startswith(prefix)}


def tunnel_domains(main_cfg, tid=None):
    """Домены, которые основной конфиг отдаёт DNS туннелей, — для NRPT;
    с tid — только DNS этого туннеля (сводка «Сейчас подключено» в окне)."""
    prefix = dns_tag("")
    names = []
    for rule in main_cfg.get("dns", {}).get("rules", []):
        server = rule.get("server", "")
        if server.startswith(prefix) and (tid is None or server == dns_tag(tid)):
            for tag in rule.get("rule_set", []):
                for inner in rule_set_rules(main_cfg, tag):
                    names += inner.get("domain_suffix", [])
    return names


def tunnel_nets(main_cfg, tid):
    """Подсети, которые основной конфиг пускает в туннель (без исключений)."""
    for rule in rule_set_rules(main_cfg, rules_tag(tid)):
        match = rule["rules"][0] if rule.get("type") == "logical" else rule
        return match.get("ip_cidr", [])
    return []


def peer_dns_port(main_cfg):
    """Порт PEER_DNS_IN основного конфига, иначе None."""
    for ib in main_cfg.get("inbounds", []):
        if ib.get("tag") == PEER_DNS_IN and ib.get("listen_port"):
            return ib["listen_port"]
    return None


def api_of(main_cfg):
    """(адрес, секрет) clash_api из основного конфига, иначе None."""
    api = main_cfg.get("experimental", {}).get("clash_api") or {}
    if not api.get("external_controller"):
        return None
    return api["external_controller"], api.get("secret", "")


def running_pid():
    """PID работающего sing-box из нашей папки, иначе ''."""
    try:
        pids = winnet.pids_of(paths.SINGBOX)
        return str(pids[0]) if pids else ""
    except Exception:
        return ""


def sources():
    """(туннели, {id: путь к активному .conf}) для сборки из tunnels.json.
    Испорченный файл или неоднозначный активный конфиг — sys.exit с причиной.
    У выключенного неоднозначный выбор конфига сборку не держит — None."""
    try:
        data = tunnels.load()
    except ValueError as exc:
        sys.exit(str(exc))
    confs = {}
    for t in data["tunnels"]:
        try:
            confs[t["id"]] = tunnels.active_conf(t)
        except ValueError as exc:
            if t["enabled"]:
                sys.exit(str(exc))
            confs[t["id"]] = None
    return data, confs


def _unique(items):
    return list(dict.fromkeys(items))


# Сколько записей списка показывает сводка сборки: длинный «пускать» иначе
# забивал бы журнал окна одной строкой на каждом включении.
SUMMARY_ITEMS = 20


def _few(items):
    shown = ", ".join(items[:SUMMARY_ITEMS])
    more = len(items) - SUMMARY_ITEMS
    return shown + (f" … и ещё {more}" if more > 0 else "")


def _summary(t, ep, nets, domains, dns, conf_name=""):
    """Строки сводки сборки по туннелю — в журнал службы: какой .conf, адрес
    интерфейса, пир, что пускаем и чей DNS."""
    peer = ep["peers"][0]
    awg = "да" if any(k in ep for k in AWG_INT) else "нет"
    head = (f"  [{t['id']}] «{t['name']}»: "
            f"{'весь остальной трафик' if t['mode'] == 'all' else 'по списку'}, "
            f"{'' if t['enabled'] else 'выключен, '}{conf_name or 'конфиг'}, "
            f"адрес {', '.join(ep['address']) or '—'}, пир {peer['address']}:{peer['port']}, "
            f"mtu {ep['mtu']}, awg={awg}")
    return _summary_lines(t, head, nets, domains, dns)


def _summary_vless(t, profile, nets, domains, conf_name=""):
    v = proxy.fields(profile)
    label = ("vless ws+tls" if profile["proto"] == "vless" and
             v.get("security", "tls") == "tls" else
             "vless reality+grpc" if profile["proto"] == "vless" and
             v.get("type") == "grpc" else
             "vless reality+tcp" if profile["proto"] == "vless" else profile["proto"])
    head = (f"  [{t['id']}] «{t['name']}»: "
            f"{'весь остальной трафик' if t['mode'] == 'all' else 'по списку'}, "
            f"{'' if t['enabled'] else 'выключен, '}{conf_name or 'профиль'}, "
            f"сервер {v['server']}:{v['server_port']} ({label})")
    return _summary_lines(t, head, nets, domains, None)


def _summary_lines(t, head, nets, domains, dns):
    lines = [head]
    if nets or domains:
        lines.append(f"      пускаю: {_few(nets + domains)}")
    if t["mode"] == "all" and t["exclude"]:
        lines.append(f"      мимо  : {_few(t['exclude'])}")
    if t["mode"] == "all" and t["exclude_apps"]:
        lines.append(f"      программы мимо: {_few(t['exclude_apps'])}")
    if t["mode"] == "list" and t["include_apps"]:
        lines.append(f"      программы через VPN: {_few(t['include_apps'])}")
    if dns:
        lines.append(f"      DNS   : {dns[1]} для {_few(dns[2]) or '(доменов нет)'}")
    return lines


def build(data, confs, out_path, side_path=None, log=print, set_path=None,
          dns=None):
    """Основной конфиг и по боковому на туннель. Возвращает [(id, имя)]
    включённых — чьи процессы запускать — по порядку файла.

    data — tunnels.validate(); confs — {id: путь к активному .conf}. Туннель
    без конфига — заглушка без процесса (assemble), её DNS — из dns ({id: адрес}
    прошлой сборки): вернувшийся .conf тогда — на лету. Выключенный
    собирается с пустым rule-set, без процесса.
    """
    keep_sides = side_path is None
    side_path = side_path or side_json
    config, sides, sets, built, report = assemble(data, confs, log, stubs=True,
                                                  dns=dns)
    if set_path:
        # Сборка в сторону (--out): rule-set в state\run\ работающий
        # sing-box перечитал бы на лету.
        for rs in config["route"].get("rule_set", []):
            rs["path"] = set_path(rs["tag"])
    # rule-set — раньше основного: `sing-box check` и старт без файла
    # отказывают.
    for tag, rs in sets.items():
        write_json((set_path or rule_set_json)(tag), rs)
    write_json(out_path, config)
    for tid, side in sides.items():
        write_json(side_path(tid), side)
    if keep_sides:
        # У заглушки в боковом прошлого запуска — ключ удалённого конфига.
        for tid in side_ids(config):
            if tid not in sides:
                drop_side(tid)

    # Сводка — в журнал службы: по ней видно, с каким конфигом, адресом и DNS
    # поднят каждый туннель. Через print она уходила в никуда.
    log(f"собрано: {out_path}")
    for line in report:
        log(line)
    return built


def assemble(data, confs, log=print, links=None, api=None, resolve=True,
             dns=None, stubs=False, peers=None):
    """(основной конфиг, {id: боковой конфиг}, {тег: rule-set}, [(id, имя)],
    строки сводки) без записи на диск.

    links — {id: [связи socks слотов]} (links_of) и api — clash_api работающего запуска: с ними
    основной конфиг выходит тем же, если туннели не менялись. resolve=False —
    имена пиров в боковых не резолвятся. dns — {id: адрес DNS} работающего
    (tunnel_dns): туннель без конфига, который в работающем запуске есть
    (id в links), остаётся в основном заглушкой — socks, DNS и правило с
    пустыми rule-set, без бокового. Иначе удаление .conf и его возврат меняли
    бы основной конфиг и роняли tun со всеми туннелями (Tunnel.live_plan).
    stubs=True — заглушка и без id в links: полная сборка (build), иначе после
    перезапуска службы первый .conf такого туннеля — новый socks и полный перезапуск.
    На лету (stubs=False) DNS выключенного, которого нет в dns, в основной не
    кладётся: первый .conf с DNS = в выключенную заглушку — на лету, DNS
    добавит его включение (тогда полный).
    peers — исключение tun работающего (tun_excludes), иначе — по пирам сборки
    (peer_excludes): новый адрес пира не должен ронять tun со всеми туннелями.
    """
    # dns прошлой сборки — под своим именем: в цикле dns — DNS текущего туннеля.
    links, level, live_dns = links or {}, data["log_level"], dns or {}
    proxy_mode = data.get("net_mode", "tun") == "proxy"
    # (туннель, разобранный .conf, endpoint). Выключенный тоже: в основном
    # конфиге у него socks, DNS и правило с пустым rule-set — включение и
    # выключение меняют файл rule-set и боковой процесс, а не основной конфиг.
    # Заглушка — (туннель, None, None) на своём месте: порядок туннелей задаёт
    # порядок socks, правил и DNS в основном конфиге.
    built = []
    for t in data["tunnels"]:
        path = confs.get(t["id"])
        if not path:
            if stubs or t["id"] in links:
                log(f"  [{t['id']}] «{t['name']}»: конфига нет — процесс не "
                    f"запускаю, правила пустые")
                built.append((t, None, None))
            else:
                log(f"  [{t['id']}] «{t['name']}»: конфига нет, туннель пропускаю")
            continue
        if t.get("proto") == "vless":
            conf, ep = path, None
            if not t["enabled"]:
                log(f"  [{t['id']}] «{t['name']}»: выключен — процесс не "
                    f"запускаю, правила пустые")
        elif t["enabled"]:
            conf = parse_conf(path)
            # Значение по умолчанию — только когда в конфиге нет строки MTU.
            #
            # 1280, а не 1420: клиент WireGuard на macOS в этом случае берёт
            # именно 1280, и конфиги от провайдеров рассчитаны на это. С 1420 у
            # сервера nl-1 рукопожатие проходило, а данные не пролезали — туннель
            # выглядел поднятым, но интернета не было. Конфиги со своим MTU это
            # не затрагивает: там значение берётся из файла.
            ep = endpoint(conf, ep_tag(t["id"]), 1280, log, resolve)
        else:
            # Пира выключенного не резолвим: имя резолвит включение
            # (Tunnel._place_side). Его испорченный конфиг сборку не держит.
            try:
                conf = parse_conf(path)
                ep = endpoint(conf, ep_tag(t["id"]), 1280, log, resolve=False)
            except SystemExit as exc:
                stub = stubs or t["id"] in links
                log(f"  [{t['id']}] «{t['name']}»: выключен, конфиг не собрать "
                    f"({exc}) — " + ("процесс не запускаю, правила пустые"
                                     if stub else "туннель пропускаю"))
                if stub:
                    built.append((t, None, None))
                continue
            log(f"  [{t['id']}] «{t['name']}»: выключен — процесс не запускаю, "
                f"правила пустые")
        built.append((t, conf, ep))
    if not any(t["enabled"] and conf for t, conf, _ in built):
        if any(conf for _, conf, _ in built) or any(not t["enabled"] for t in data["tunnels"]):
            sys.exit("включённого туннеля с конфигом нет — включите туннель или добавьте .conf")
        sys.exit("ни у одного туннеля нет конфига — добавьте .conf")
    # Работающий основной. Выключенный собран, как выключенный «по списку»:
    # без процесса, остальное — напрямую, как без основного.
    main = next((b for b in built
                 if b[0]["mode"] == "all" and b[0]["enabled"] and b[1]), None)

    # IPv6 выхода — ТОЛЬКО если сервер включённого основного выдал v6-адрес.
    #
    # Почему это важно. IPv6 без v6 на самом туннеле заходит в туннель и
    # умирает там с
    #     "missing IPv6 local address",
    # причём не молча — соединение уже открыто, и браузер рвёт страницу
    # (это и был ERR_CONNECTION_CLOSED).
    v6 = main is not None and (main[0].get("proto") == "vless"
                               or has_v6(main[1]))
    # Адрес v6 у tun — всегда: от v6 основного он не зависит, и смена
    # конфига, вкл/выкл и смена основного не меняют основной конфиг и не
    # роняют tun (Tunnel.live_plan). Выход без v6 — IPv6 отвергает rule-set
    # NO_V6_TAG до соединения (pre-match), и приложение сразу уходит на IPv4.
    tun_address = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]

    # Переключатели для диагностики, без правки файлов:
    #   SB_STACK=system|gvisor|mixed   сетевой стек tun
    #   SB_TUN_MTU=1380                MTU самого tun вместо TUN_MTU
    #   SB_CORP_*                      туннелям «по списку», см. corp_diagnostics
    stack = os.environ.get("SB_STACK", "gvisor")
    peers = peer_excludes(built) if peers is None else peers

    rules, dns_tunnels, report, sets = [], [], [], {}
    for t, conf, ep in built:
        if conf is None:
            sets[rules_tag(t["id"])] = rule_set(None)
            rules.append({"rule_set": [rules_tag(t["id"])],
                          "outbound": via_tag(t["id"])})
            if live_dns.get(t["id"]):
                dns_tunnels.append((t["id"], live_dns[t["id"]], []))
                sets[names_tag(t["id"])] = rule_set(None)
            report.append(f"  [{t['id']}] {t['name']}: конфига нет, процесс не запущен")
            continue
        # Какой трафик пустить в туннель, решает основной процесс. С AllowedIPs
        # из файла endpoint отбрасывал бы домены и адреса из «пускать»,
        # которых в AllowedIPs нет.
        if ep:
            ep["peers"][0]["allowed_ips"] = (["0.0.0.0/0"]
                                             + (["::/0"] if v6 else []))
        listed = t["mode"] == "list"
        nets, domains, rule, apps, dns = [], [], None, None, None
        if listed:
            if ep:
                corp_diagnostics(ep)
            inc_nets, domains = split_entries(t["include"], v6)
            nets = _unique((allowed_nets(conf, v6) if ep else []) + inc_nets)
            rule = tunnel_rule(nets, domains)
            if not t["enabled"]:
                rule = None
            else:
                apps = app_rule(t["include_apps"])
                if not rule and not apps:
                    log(f"  [{t['id']}] «{t['name']}»: пускать нечего — ни "
                        f"подсетей в AllowedIPs, ни записей в списке")
        # Правило и DNS в основном конфиге — у каждого туннеля, у выключенного
        # и у «всего остального» с пустыми rule-set: что забирает туннель,
        # меняет файл, а не основной конфиг. Иначе смена основного и «Всё
        # остальное напрямую» требовали бы полного перезапуска (Tunnel.live_plan).
        sets[rules_tag(t["id"])] = rule_set(rule, apps)
        rules.append({"rule_set": [rules_tag(t["id"])],
                      "outbound": via_tag(t["id"])})
        # DNS туннеля: из [Interface] DNS его .conf, иначе не поднимаем.
        servers = conf_dns(conf) if ep else []
        if not (stubs or t["enabled"] or t["id"] in live_dns):
            # Выключенному DNS не нужен, а новый сервер меняет основной конфиг:
            # первый .conf в выключенный туннель ронял бы tun со всеми туннелями.
            servers = []
        if servers:
            host = conf["peer"]["endpoint"].rpartition(":")[0]
            dns = (t["id"], servers[0], off_endpoint(domains, host))
            dns_tunnels.append(dns)
            sets[names_tag(t["id"])] = rule_set(
                {"domain_suffix": dns[2]} if dns[2] and t["enabled"] else None)
        if ep:
            report += _summary(t, ep, nets, domains, dns if listed else None,
                               os.path.basename(confs[t["id"]]))
        else:
            report += _summary_vless(t, conf, nets, domains, conf["name"])

    # Локальная сеть — напрямую, не в туннель. Без этого запросы к соседним
    # устройствам (NAS, принтер, роутер) уходили в личный туннель и висли там
    # по 15 секунд. Правило стоит ПОСЛЕ туннелей «по списку»: порядок решает,
    # и свои подсети из этих же диапазонов они уже забрали выше.
    rules.append({"ip_cidr": LOCAL_NETS, "outbound": DIRECT_TAG})
    # «Не пускать» основного — тоже rule-set: смена основного и правка списка
    # не трогают основной конфиг.
    # Программы «мимо» — там же, вторым правилом: их трафик к туннелям
    # «по списку» и локальной сети забирают правила выше, как у сайтов.
    ex_nets, ex_domains = split_entries(main[0]["exclude"], v6) if main else ([], [])
    bypass = (_match(ex_nets, ex_domains),
              app_rule(main[0]["exclude_apps"])) if main else ()
    sets[BYPASS_TAG] = rule_set(*bypass)
    rules.append({"rule_set": [BYPASS_TAG], "outbound": DIRECT_TAG})
    sets[BYPASS_NAMES_TAG] = rule_set(
        {"domain_suffix": ex_domains} if ex_domains else None)
    sets[NO_V6_TAG] = rule_set(None if v6 else {"ip_cidr": ["::/0"]})

    # Связи всех слотов: прежние — если у работающего запуска они все есть.
    links = {t["id"]: _slot_links(links.get(t["id"])) for t, _, _ in built}
    api = api or new_api()
    # Порт DNS-входа — прежний, если он был: иначе основной конфиг менялся бы
    # на каждой сборке на лету.
    peer_dns = api.get("dns") or _free_port(socket.SOCK_DGRAM)
    outbounds = [{"type": "direct", "tag": DIRECT_TAG},
                 {"type": "block", "tag": BLOCK_TAG}]
    for tid, pair in links.items():
        outbounds += [{"type": "socks", "tag": socks_tag(tid, slot), "version": "5",
                       "server": "127.0.0.1", "server_port": link["port"],
                       "username": link["username"], "password": link["password"]}
                      for slot, link in enumerate(pair)]
        # Слот выбирает Tunnel.restart_side. Соединения старого процесса рвём
        # при переключении: он сейчас будет остановлен.
        outbounds.append({"type": "selector", "tag": via_tag(tid),
                          "outbounds": [socks_tag(tid, s) for s in range(SLOTS)],
                          "default": socks_tag(tid),
                          "interrupt_exist_connections": True})
    # Selector — и без основного, с выбором direct, и со всеми туннелями:
    # основной включается, выключается и меняется переключением через clash_api
    # (Tunnel.reload_sides), без перезапуска. Рвать соединения при смене
    # выхода: открытые через мёртвый основной туннель иначе висят до своих таймаутов.
    outbounds.append({"type": "selector", "tag": OUT_TAG,
                      "outbounds": [via_tag(tid) for tid in links] + list(AWAY_TAGS),
                      "default": via_tag(main[0]["id"]) if main else (
                          BLOCK_TAG if tunnels.guard_main(data)
                          else DIRECT_TAG),
                      "interrupt_exist_connections": True})
    dns_servers, dns_rules = dns_section(dns_tunnels, OUT_TAG, public_dns_type())

    config = {
        "log": {"level": level, "timestamp": True},
        "dns": {
            "servers": dns_servers,
            # Имена пиров — только DNS сети и без кэша: кэш общий, и адрес,
            # полученный через основной туннель, вернулся бы и отсюда.
            "rules": ([] if proxy_mode else [
                {"inbound": [PEER_DNS_IN],
                 "server": UPLINK_DNS_TAG,
                 "disable_cache": True},
                {"domain": [DNS_PROBE_NAME],
                 "server": PUBLIC_DNS_TAG,
                 "disable_cache": True},
            ]) + dns_rules,
            "final": PUBLIC_DNS_TAG,
            "strategy": "ipv4_only",
        },
        "inbounds": ([{
            "type": "tun", "tag": "tun-in",
            "mtu": int(os.environ.get("SB_TUN_MTU", TUN_MTU)),
            "address": tun_address,
            "auto_route": True,
            # Windows шлёт DNS-запрос во все адаптеры сразу и берёт первый
            # ответ — обычно от DNS провайдера, и корп-домены резолвились
            # мимо корп-DNS. strict_route закрывает DNS на остальных
            # адаптерах правилами брандмауэра. Выключить: SB_STRICT_ROUTE=0.
            "strict_route": os.environ.get("SB_STRICT_ROUTE") != "0",
            "stack": stack,
            **({"route_exclude_address": peers} if peers else {}),
        }, {
            "type": "direct", "tag": PEER_DNS_IN, "network": "udp",
            "listen": "127.0.0.1", "listen_port": peer_dns,
        }] if not proxy_mode else [{
            "type": "mixed", "tag": PROXY_IN,
            "listen": "127.0.0.1", "listen_port": proxy_port(),
        }]),
        "outbounds": outbounds,
        "experimental": {"clash_api": {
            "external_controller": f"127.0.0.1:{api['port']}",
            "secret": api["secret"],
        }},
        "route": {
            "rules": [
                *([] if proxy_mode else [{"inbound": [PEER_DNS_IN],
                                     "action": "hijack-dns"}]),
                # До sniff: на нём pre-match TCP останавливается, и отказ
                # пришёл бы закрытием уже открытого соединения, а не RST.
                # DNS на v6-адрес tun — мимо отказа, его перехватывает
                # hijack-dns. no_drop: без него после 50 отказов за 30 с
                # sing-box молча роняет пакеты, и приложение ждёт таймаута.
                {"type": "logical", "mode": "and",
                 "rules": [{"rule_set": [NO_V6_TAG]},
                           {"port": [53], "invert": True}],
                 "action": "reject", "no_drop": True},
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                *rules,
            ],
            # Нет туннеля на «весь остальной трафик» — out смотрит в direct.
            "final": OUT_TAG,
            # SB_NO_AUTODETECT=1 — не перепривязывать сокеты к интерфейсу.
            # Наш скрипт меняет маршруты сразу после старта, и при включённом
            # автоопределении sing-box может перепривязать UDP-сокет туннеля
            # к tun: пакеты тогда уходят через en0, а ответы на en0 до сокета
            # не доходят.
            "auto_detect_interface":
                os.environ.get("SB_NO_AUTODETECT") != "1",
            # Процесс соединения — для программ «мимо основного», только пока
            # они есть: поиск стоит каждому новому соединению. Флаг в основном
            # конфиге, поэтому первая программа и снятие последней — полный
            # перезапуск (live_plan), остальные правки списка — rule-set на лету.
            "find_process": bool(main and main[0]["exclude_apps"]) or any(
                t["include_apps"] for t, conf, _ in built
                if t["mode"] == "list" and t["enabled"] and conf),
            "default_domain_resolver": PUBLIC_DNS_TAG,
        },
    }
    config["route"]["rule_set"] = [
        {"type": "local", "tag": tag, "format": "source",
         "path": rule_set_json(tag)} for tag in sets]

    sides = {}
    for t, conf, ep in built:
        if not conf:
            continue
        link = links[t["id"]][0]
        if t.get("proto") == "vless":
            server = (peer_host(proxy.fields(conf)["server"], ep_tag(t["id"]), log)
                      if resolve and t["enabled"] else "")
            sides[t["id"]] = side_config_vless(conf, link, level, server)
        elif ep:
            sides[t["id"]] = side_config(ep, link, level)
    return (config, sides, sets,
            [(t["id"], t["name"]) for t, conf, _ in built if t["enabled"] and conf],
            report)


def peer_excludes(built):
    """Адреса пиров /32 — мимо маршрутов tun (route_exclude_address).

    Пока Wi-Fi моргает, Windows снимает host-маршрут к пиру, и пакеты к нему
    уходили в tun: gvisor отвечал RST, и SSH к серверу туннеля рвался за
    0,1 с. Имя выключенного (resolve=False) — прошлый удачный адрес, если он
    есть: включение тогда идёт на лету. Сменившийся адрес исключение
    перестроит только полное переподключение — до него держит host-маршрут."""
    known, out = _known_peer_ips(), set()
    for t, conf, ep in built:
        if t.get("proto") == "vless":
            host = proxy.fields(conf)["server"] if conf else ""
        elif ep:
            host = ep["peers"][0]["address"]
        else:
            continue
        if re.match(r"^[\d.]+$", host):
            out.add(f"{host}/32")
        elif ":" in host:
            out.add(f"{host}/128")
        elif known.get(host):
            out.add(f"{known[host]}/32")
    return sorted(out)


def tun_excludes(main_cfg):
    """route_exclude_address tun собранного основного конфига."""
    for ib in main_cfg.get("inbounds", []):
        if ib.get("type") == "tun":
            return list(ib.get("route_exclude_address", []))
    return []


def _slot_links(pair):
    """Связи слотов туннеля: pair, если в нём все SLOTS, иначе новые."""
    if pair and len(pair) == SLOTS and all(pair):
        return list(pair)
    return [new_link() for _ in range(SLOTS)]


def _drop_stale_sides(keep):
    """Боковые конфиги и rule-set туннелей, которых больше нет, — с диска:
    в боковых приватные ключи. Второй слот — и у оставшихся: его конфиг
    пишет запуск, а этот запуск — новый, все процессы на первом слоте."""
    try:
        names = os.listdir(paths.RUN)
    except OSError:
        return
    slot2 = os.path.basename(side_json("", 1))[:-len(".json")]
    for f in names:
        if f.startswith(slot2) and f.endswith(".json"):
            _remove(os.path.join(paths.RUN, f))
        for prefix in ("tunnel-", rules_tag(""), names_tag("")):
            if (f.startswith(prefix) and f.endswith(".json")
                    and f[len(prefix):-len(".json")] not in keep):
                _remove(os.path.join(paths.RUN, f))


def drop_side(tid):
    """Боковые конфиги одного туннеля всех слотов — с диска: у заглушки
    (туннель без .conf, assemble) в них ключ удалённого конфига."""
    for slot in range(SLOTS):
        _remove(side_json(tid, slot))


def drop_legacy():
    """Собранные конфиги из state\\ — с диска: до state\\run\\ они лежали
    там, где их читает любой пользователь, а в них приватные ключи.
    corp.json и personal.json — имена боковых до 0.4."""
    try:
        names = os.listdir(paths.STATE)
    except OSError:
        return
    for f in names:
        if f in ("config.json", "corp.json", "personal.json") or (
                f.startswith("tunnel-") and f.endswith(".json")):
            _remove(os.path.join(paths.STATE, f))


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def main(log=print, check_running=True):
    """Собирает state\\run\\config.json и боковые. [(id, имя)] собранных туннелей.

    check_running=False — без отказа «уже работает»: включение (Tunnel.start)
    свои следы уже убрало, а проверка конфига (Tunnel.trial) — тот же sing-box из
    нашей папки, и с ней конфиг не собирался."""
    os.makedirs(paths.RUN, exist_ok=True)
    out_path = paths.CONFIG_JSON

    # Перезаписывать конфиг под работающим процессом нельзя: адрес пира может
    # смениться, и sing-box падает на «sendmsg: socket is already connected»,
    # а корп-туннель молча перестаёт подниматься. `vpn start` зовёт сборку до
    # запуска, поэтому его это не касается; запрет — на ручные пересборки.
    pid = running_pid() if check_running else ""
    if pid and "--force" not in sys.argv and "--out" not in sys.argv:
        sys.exit(f"sing-box уже работает (pid {pid}) — конфиг не трогаю.\n"
                 f"Остановите его (`vpn stop`) или соберите в другой файл:\n"
                 f"  python3 {os.path.relpath(__file__, BASE)} --out /tmp/test.json")
    side_path = set_path = None
    if "--out" in sys.argv:
        out_path = sys.argv[sys.argv.index("--out") + 1]
        stem = os.path.splitext(out_path)[0]
        side_path = lambda tid: f"{stem}.{tid}.json"
        set_path = lambda tag: f"{stem}.{tag}.json"

    data, confs = sources()
    # DNS туннелей прошлой сборки — заглушкам (build).
    built = build(data, confs, out_path, side_path, log, set_path,
                  dns=tunnel_dns(read_json(out_path)))
    if side_path is None:
        # Выключенные тоже: их боковые и rule-set ждут включения.
        _drop_stale_sides(side_ids(read_json(out_path)))
        drop_legacy()
    return built


if __name__ == "__main__":
    main()
