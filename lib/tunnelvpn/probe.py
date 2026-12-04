"""Пробер состояния: что сейчас поднято и работает ли оно на самом деле.

Живёт в службе и пишет результат в state\\status.json. Трей и окно только
читают этот файл — так они остаются обычным пользовательским процессом и не
лезут в сеть сами.

Проверки разделены на две скорости. Локальные (интерфейсы, маршруты, процесс)
дёшевы и идут раз в две секунды. Сетевые (внешний адрес, корп-DNS, корп-HTTPS)
ходят наружу, поэтому идут не по расписанию, а по событию: один раз, когда
туннель поднялся, и дальше только по запросу (check_now) — трей зовёт её при
открытии меню, окно при открытии и по кнопке. Раньше они шли раз в двадцать
секунд: каждая неудачная попытка перекрашивала корп в «молчит», хотя сайт
открывался, а сервисы адреса выхода с общего адреса VPN отвечали 429.
"""

import base64
import functools
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request

from . import buildconfig, paths, settings, sysproxy, tunnels, winnet

# Быстрый опрос — несколько WMI-запросов по 10–20 мс (см. winnet). Пока они
# шли через запуск PowerShell, цикл стоил секунды и приходилось реже.
FAST_EVERY = 2.0
NET_TTL = 60.0
NET_REFRESH_AT = 45.0
# Сколько check_now ждёт уже идущую проверку: при плохой сети она до ~12 с —
# столько стоит корп-HTTPS с повтором, на свежем процессе — до SIDE_SETTLE
# сверху; запас — на медленный резолв имён.
CHECK_WAIT = 40.0
# Корп-проверка: пакет через WireGuard теряется и при живом туннеле, поэтому
# одна неудача ещё не «молчит» — повторяем. Попытки короче прежних 12 с, и
# худший случай не дольше прежнего.
CORP_TRIES = 2
CORP_DNS_TIMEOUT = 2.5
CORP_HTTP_TIMEOUT = 6.0
# Свежий процесс туннеля «по списку» отвечает не сразу: 13 октября процесс
# запустили в 08:16:56.8, а DNS через него ответил с 08:17:07 — проверка сети через
# секунду после старта записала «не отвечает». Молчание процесса
# моложе стольких секунд — не итог: спрашиваем снова (Prober._list_ask).
SIDE_SETTLE = 20.0
# Пока процесс свежий — одна короткая попытка раз в SETTLE_PAUSE: полная
# (CORP_TRIES по таймауту) замечала пришедший ответ с опозданием до 6 с.
SETTLE_DNS_TIMEOUT = 1.0
SETTLE_HTTP_TIMEOUT = 3.0
SETTLE_PAUSE = 0.5
# Что спрашивать у DNS туннеля «по списку» без домена в «пускать»: важен любой
# ответ, даже NXDOMAIN от сервера без выхода наружу — сервер жив.
DNS_ASK_NAME = "dns.msftncsi.com"
# Ответ DNS без A-записи: сервер ответил, но имени не знает.
DNS_NO_ADDR = "без адреса"
TUN_DNS_EVERY = 10.0
TUN_DNS_GAP = 30.0
TUN_DNS_TIMEOUT = 3.0
# Порт mixed-входа спрашиваем не каждый круг: каждый connect оставляет строку
# в журнале sing-box, а жив ли процесс, служба видит и без него.
PROXY_PORT_EVERY = 10.0
# Чем проверять полный конфиг вне VPN, как delay у clash_api (tunnel.DELAY_URL).
TRIAL_URL = "https://cp.cloudflare.com/generate_204"
PROXY_CHECK_URL = "https://cp.cloudflare.com/generate_204"
# Запасной адрес другого CDN: сервер может не пускать Cloudflare и везти прочее.
CHECK_FALLBACK_URL = "https://connectivitycheck.gstatic.com/generate_204"
# Ответ проверки конфига, когда ответил его DNS: адрес домена — из рабочей
# сети, а итог читает любой (test-config — без прав).
BY_DNS = "по DNS"


def is_up(st):
    """Поднят ли туннель по снимку пробера.

    В proxy-режиме tun нет: признак — открытый mixed-вход, который служба
    слушает на loopback. Одна формула на пробер, status.json и службу, иначе
    окно и сторож расходились бы в ответе «включено ли».
    """
    if st.get("net_mode") == "proxy":
        return bool(st.get("proxy_open"))
    return bool(st.get("tun")) and bool(st.get("r_low"))



def _probe_host(tunnel):
    """Чем проверять туннель «по списку»: первый домен из «пускать» — не
    подсеть и не *.домен. '' — проверить нечем."""
    return next((e for e in (tunnel or {}).get("include") or []
                 if "/" not in e and not e.startswith("*.")), "")


def _has_conf(tunnel):
    """У туннеля есть .conf для сборки: без него на ходу он остаётся в
    собранном конфиге заглушкой без процесса (buildconfig.assemble)."""
    try:
        return tunnels.active_conf(tunnel) is not None
    except ValueError:
        return False


def _list_part(p):
    """Чем проверять туннель «по списку» p: 'dns' — его DNS (домен проверки
    или, без него, DNS_ASK_NAME), 'http' — HTTPS к домену, когда DNS у туннеля
    нет. При DNS HTTPS не нужен: адрес домена бывает в «не пускать», и запрос
    мерил бы соседа."""
    return "dns" if p["dns"] else "http"


def _check_result(p, got, st):
    """(итог, ответ) проверки туннеля p по ответам его частей got и снимку st.

    Итог: up — ответил, error — молчит, rules — DNS туннеля отвечает, но
    домена из «пускать» не знает (ответ — этот домен): сервер жив, не
    подходят правила; none — «по списку» без DNS и без домена в
    «пускать», проверять нечем; '' — туннель не поднят. Основной работает,
    если выход виден и он не мимо туннеля, не запасной напрямую и не block
    kill-switch.
    """
    if not p["running"]:
        return "", ""
    if p["mode"] == "all":
        ip = st.get("exit_ip") or ""
        ok = (ip and st.get("out") not in buildconfig.AWAY_TAGS
              and st.get("exit_state") not in ("leak", "direct", "blocked"))
        return ("up" if ok else "error"), ip
    mine = got.get(p["id"]) or {}
    if p["dns"]:
        said = mine.get("dns")
        if not said:
            return "error", ""
        if not p["host"]:
            return "up", "по DNS"
        if said == DNS_NO_ADDR:
            return "rules", p["host"]
        return "up", said
    if not p["host"]:
        return "none", ""
    if mine.get("http"):
        return "up", f"HTTP {mine['http']}"
    return "error", ""


def _test_result(p, got):
    """(итог, ответ) проверки конфига «по списку» p по ответам его части got:
    как _check_result, но без адреса в ответе и с причиной молчания."""
    result, answer = _check_result({**p, "running": True}, {p["id"]: got}, {})
    if result == "up" and p["dns"]:
        answer = BY_DNS
    elif result == "error":
        answer = "сервер не отвечает"
    return result, answer


def _race(items, check):
    lock, done = threading.Lock(), threading.Event()
    hit, errors, left = {}, [], {"n": len(items)}

    def run(item):
        try:
            said = check(item) or ""
            with lock:
                if said:
                    hit.setdefault("said", said)
        except Exception as exc:
            with lock:
                errors.append(exc)
        finally:
            with lock:
                left["n"] -= 1
                if hit.get("said") or not left["n"]:
                    done.set()

    for item in items:
        threading.Thread(target=run, args=(item,), daemon=True).start()
    done.wait()
    if hit.get("said"):
        return hit["said"]
    if errors:
        raise errors[0]
    return ""


def _proxy_url(link):
    """http-вход временного процесса с логином — адресом прокси для urllib.
    Логин — hex, пароль — urlsafe (buildconfig.new_link): экранировать нечего."""
    return f"http://{link['username']}:{link['password']}@127.0.0.1:{link['port']}"


def _recv_exact(sock, size):
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise OSError("соединение закрыто")
        buf += chunk
    return buf


def _dns_query(name, qid):
    """Запрос A-записи name. Домен из «пускать» бывает кириллическим —
    в idna; неверное имя — UnicodeError (ValueError)."""
    labels = name.rstrip(".").encode("idna").split(b".")
    qname = b"".join(bytes([len(x)]) + x for x in labels) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def _skip_name(msg, at):
    """Позиция за именем в сообщении DNS (метки или указатель сжатия)."""
    while True:
        size = msg[at]
        if size >= 0xC0:
            return at + 2
        if size == 0:
            return at + 1
        at += size + 1


def _dns_addr(reply, qid):
    """IPv4 из ответа DNS; '' — ответ без A-записи (и NXDOMAIN); None — это
    не ответ на наш запрос."""
    if len(reply) < 12:
        return None
    rid, flags, qd, an = struct.unpack("!HHHH", reply[:8])
    if rid != qid or not flags & 0x8000:
        return None
    try:
        at = 12
        for _ in range(qd):
            at = _skip_name(reply, at) + 4
        for _ in range(an):
            at = _skip_name(reply, at)
            rtype, _, _, size = struct.unpack("!HHIH", reply[at:at + 10])
            at += 10
            if rtype == 1 and size == 4:
                return socket.inet_ntoa(reply[at:at + 4])
            at += size
    except (IndexError, struct.error):
        pass                  # обрезанный хвост: сервер всё равно ответил
    return ""


def _dns_via_proxy(link, server, name, tries=CORP_TRIES, timeout=CORP_HTTP_TIMEOUT):
    """Адрес name от DNS server через http-вход link: CONNECT на server:53
    и запрос по TCP. DNS_NO_ADDR — ответил без адреса (NXDOMAIN окончателен,
    повтор не нужен); '' — молчит после tries попыток. sing-box отвечает на
    CONNECT до рукопожатия, поэтому мёртвый сервер — это таймаут чтения ответа."""
    auth = base64.b64encode(f"{link['username']}:{link['password']}".encode()).decode()
    for _ in range(tries):
        qid = int.from_bytes(os.urandom(2), "big")
        try:
            query = _dns_query(name, qid)
            with socket.create_connection(("127.0.0.1", link["port"]),
                                          timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(f"CONNECT {server}:53 HTTP/1.1\r\nHost: {server}:53\r\n"
                             f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode())
                head = b""
                while not head.endswith(b"\r\n\r\n") and len(head) < 4096:
                    head += _recv_exact(sock, 1)
                if head.split(b" ", 2)[1:2] != [b"200"]:
                    continue
                sock.sendall(struct.pack("!H", len(query)) + query)
                size = struct.unpack("!H", _recv_exact(sock, 2))[0]
                ip = _dns_addr(_recv_exact(sock, size), qid)
        except (OSError, ValueError):
            continue
        if ip is not None:
            return ip or DNS_NO_ADDR
    return ""


def proxy_works(link):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=settings.tls_context()), _NoRedirect())
    credentials = f"{link['username']}:{link['password']}".encode()

    def check(url):
        request = urllib.request.Request(url)
        request.set_proxy(f"127.0.0.1:{link['port']}", "http")
        request.add_header("Proxy-Authorization", "Basic " + base64.b64encode(credentials).decode("ascii"))
        try:
            with opener.open(request, timeout=CORP_HTTP_TIMEOUT) as response:
                return "ok" if response.status == 204 else ""
        except (OSError, ValueError, urllib.error.URLError):
            return ""

    return bool(_race((PROXY_CHECK_URL, CHECK_FALLBACK_URL), check))


def trial_check(link, full, host, dns):
    """(итог, ответ) конфига через http-вход link временного sing-box
    (Tunnel.trial). Полный — HTTP 204 через него; «по списку» — как живой
    туннель (_list_part): его DNS домен проверки host или DNS_ASK_NAME, без DNS —
    HTTPS к host. Ни того, ни другого служба не запускает (none)."""
    proxy = _proxy_url(link)
    if full:
        codes = {}

        def check(url):
            started = time.monotonic()
            codes[url] = said = Prober._http_code(url, proxy)
            return f"{max(1, round((time.monotonic() - started) * 1000))} мс" if said == "204" else ""

        answer = _race((TRIAL_URL, CHECK_FALLBACK_URL), check)
        if answer:
            return "up", answer
        code = codes.get(CHECK_FALLBACK_URL) or codes.get(TRIAL_URL) or ""
        return "error", f"HTTP {code}" if code else "сервер не отвечает"
    p = {"id": "", "mode": "list", "host": host, "dns": dns}
    if dns:
        got = {"dns": _dns_via_proxy(link, dns, host or DNS_ASK_NAME)}
    else:
        got = {"http": Prober._http_code(f"https://{host}", proxy) if host else ""}
    return _test_result(p, got)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Редирект — тоже ответ корп-сайта: 302 на страницу входа уже значит,
    что сервер достижим. Идти по нему — значит мерить чужой хост."""

    def redirect_request(self, *args, **kwargs):
        return None


def _from_ipinfo(text):
    """JSON-объект или {}: при 429 сервисы отвечают и текстом, и числом."""
    try:
        data = json.loads(text or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _from_ipwho(text):
    """Ответ ipwho.is — в поля ipinfo."""
    raw = _from_ipinfo(text)
    if not raw.get("ip"):
        return {}
    return {"ip": raw["ip"], "country": raw.get("country_code", ""),
            "city": raw.get("city", ""),
            "org": (raw.get("connection") or {}).get("org", "")}


def _from_plain(text):
    """Голый адрес без страны."""
    return {"ip": text} if re.match(r"^[\d.]+$", text or "") else {}


class Prober:
    def __init__(self, log=None, started=None, link=None):
        # Журнал службы: итог сетевой проверки нужен рядом со строками сторожа,
        # а не только в status.json, который перезаписывается.
        self.log = log
        # started(id) — когда запущен процесс туннеля (time.monotonic, 0.0 —
        # неизвестно): свежий _list_ask ждёт до SIDE_SETTLE.
        self.started = started or (lambda tid: 0.0)
        # link(id) — связь входа живого процесса туннеля, None — процесса нет:
        # через неё _slow_dns спрашивает DNS туннеля.
        self.link = link or (lambda tid: None)
        self.st = {}
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        # При плохой сети probe_slow идёт до ~12 с (самая долгая часть). Без
        # флага проверка по запросу и проверка на подъёме туннеля шли бы
        # разом и наперегонки писали exit_ip — следующая ждёт, пока
        # закончится эта.
        self.slow_busy = threading.Event()
        # Проверку по запросу (check_now) и плановую запускают разные потоки:
        # «свободен ли» и «занял» должны быть одним шагом.
        self._slow_gate = threading.Lock()
        # Служба переподключила туннель: цикл мог не застать его упавшим между
        # двумя кругами, и тогда остались бы ответы прошлой сети.
        self._remeasure = threading.Event()
        # Будит цикл run до конца FAST_EVERY: после включения или правки
        # сетевая проверка иначе стартовала до двух секунд спустя.
        self._wake = threading.Event()
        # Номер сетевой проверки. check_seq — последней начатой, seq в
        # checks[id] — последней, в которой этот туннель уже проверен: по ним
        # трей и окно красят кружок каждого туннеля, не дожидаясь остальных.
        self._seq = 0
        self._dns_lock = threading.Lock()
        self._dns_at = 0.0
        self._dns_ok = 0.0
        self._dns_busy = False
        self._dns_said = False
        self._dns_fails = 0
        self._gen = 0
        # Порт mixed-входа и его ответ: спрашиваем не каждый круг
        # (PROXY_PORT_EVERY), иначе connect-пробы засоряют журнал sing-box.
        self._proxy_lock = threading.Lock()
        self._proxy_at = 0.0
        self._proxy_port = None
        self._proxy_open = False

    def remeasure(self):
        """Сетевая проверка, как на подъёме туннеля, даже если цикл не
        видел его падения. Увидел — проверка всё равно одна."""
        self.new_route()
        self._dns_reset()
        self._remeasure.set()
        self._wake.set()

    def wake(self):
        """Круг цикла run сейчас, а не по истечении FAST_EVERY."""
        self._wake.set()

    def net_fresh(self, gen=None):
        with self.lock:
            seq_gen = self.st.get("check_gen")
            at = self.st.get("check_at") or 0.0
            gen = self._gen if gen is None else gen
            return seq_gen == gen and time.monotonic() - at <= NET_TTL

    def _net_stale(self):
        with self.lock:
            at = self.st.get("check_at") or 0.0
            gen = self.st.get("check_gen")
            if not at or gen != self._gen:
                return True
            return time.monotonic() - at >= NET_REFRESH_AT

    def stop(self):
        """Остановка цикла run без досыпания текущего круга."""
        self.stop_event.set()
        self._wake.set()

    def set(self, **kw):
        with self.lock:
            moved = "out" in kw and kw["out"] != self.st.get("out")
            back = moved and kw["out"] not in buildconfig.AWAY_TAGS
            if moved:
                self._gen += 1
            self.st.update(kw)
        if back:
            self._dns_reset()

    def set_if(self, gen, **kw):
        with self.lock:
            if self._gen != gen:
                return False
            self.st.update(kw)
            return True

    def route_gen(self):
        with self.lock:
            return self._gen

    def new_route(self):
        with self.lock:
            self._gen += 1

    def snapshot(self):
        with self.lock:
            return dict(self.st)

    # ------------------------------------------------------------ быстрые

    def probe_fast(self):
        up_idx, gw = winnet.default_route()
        pid = ",".join(str(p) for p in winnet.pids_of(paths.SINGBOX))
        if self._net_mode() == "proxy":
            port, opened = self._proxy_alive()
            self.set(
                iface=up_idx, gw=gw, net_mode="proxy",
                proxy=f"127.0.0.1:{port}" if port else "",
                proxy_open=opened, tun=None, r_low=False, r_high=False,
                pid=pid, v6_off=winnet.v6_blocked(),
                profile=self.current_profile(),
            )
            return

        tun = winnet.tun_index(paths.TUN_IP)

        # Половина адресов под tun, если её задевает хоть один маршрут tun: в обход
        # пиров sing-box ставит дробные префиксы, и самой половинки с пиром нет.
        cover = [ipaddress.ip_network(p, strict=False)
                 for p in (winnet.tun_cover(tun) if tun else [])]
        halves = {half: any(net.overlaps(ipaddress.ip_network(half)) for net in cover)
                  for half in ("0.0.0.0/1", "128.0.0.0/1")}

        self.set(
            iface=up_idx, gw=gw, net_mode="tun", proxy="", proxy_open=False,
            tun=tun,
            r_low=halves["0.0.0.0/1"], r_high=halves["128.0.0.0/1"],
            pid=pid,
            v6_off=winnet.v6_blocked(),
            profile=self.current_profile(),
        )

    @staticmethod
    def _net_mode():
        """net_mode из tunnels.json; битый файл — tun, как и раньше."""
        try:
            return tunnels.load().get("net_mode", "tun")
        except (OSError, ValueError):
            return "tun"

    def _proxy_alive(self):
        """(порт, принимает ли) mixed-входа из отметки sysproxy.

        Успех держим PROXY_PORT_EVERY: connect к своему входу сам пишется в
        журнал sing-box, а для «включено ли» секундной точности не нужно.
        Отказ не кэшируем: один занятый круг accept не должен выглядеть
        выключенным VPN.
        """
        port = sysproxy.port()
        now = time.monotonic()
        with self._proxy_lock:
            if now >= self._proxy_at or port != self._proxy_port:
                self._proxy_open = (bool(port) and sysproxy.port_open(port)
                                    and sysproxy.applied())
                self._proxy_at = now + PROXY_PORT_EVERY if self._proxy_open else 0.0
                self._proxy_port = port
            return port, self._proxy_open

    def _proxy_url(self):
        """Адрес mixed-входа для сетевых проверок, '' — режим не proxy."""
        s = self.snapshot()
        return s.get("proxy", "") if s.get("net_mode") == "proxy" else ""

    @staticmethod
    def current_profile():
        """Активный конфиг работающего основного из tunnels.json; '' — не выбран
        или основной выключен."""
        try:
            main = tunnels.main_on(tunnels.load())
        except ValueError:
            return ""
        return main["active"] if main else ""

    @staticmethod
    def check_plan():
        """Что проверять у каждого туннеля, по порядку tunnels.json:
        [{id, name, mode, host, dns, running}]. host — домен проверки «по
        списку», dns — DNS туннеля из собранного конфига, running — туннель
        включён, есть в собранном конфиге и у него есть .conf (без конфига
        сборка оставляет его заглушкой без процесса,
        выключенный собирается без процесса). dns — только «по списку»: у
        основного DNS в собранном конфиге есть ради смены на лету, но
        проверяется он выходом, а не DNS."""
        try:
            items = tunnels.load()["tunnels"]
        except ValueError:
            return []
        cfg = buildconfig.read_json(paths.CONFIG_JSON)
        running = set(buildconfig.side_ids(cfg))
        dns = buildconfig.tunnel_dns(cfg)
        return [{"id": t["id"], "name": t["name"], "mode": t["mode"],
                 "conf": t.get("active", ""),
                 "host": _probe_host(t) if t["mode"] == "list" else "",
                 "dns": dns.get(t["id"], "") if t["mode"] == "list" else "",
                 "running": t["enabled"] and t["id"] in running and _has_conf(t)}
                for t in items]

    @staticmethod
    def main_tag():
        """Тег endpoint основного туннеля из собранного конфига, иначе ''."""
        try:
            with open(paths.CONFIG_JSON, encoding="utf-8") as fh:
                tid = buildconfig.main_id(json.load(fh))
        except Exception:
            return ""
        return buildconfig.ep_tag(tid) if tid else ""

    # ------------------------------------------------------------ сетевые

    @staticmethod
    def _get(url, timeout, proxy="", direct=False):
        try:
            if proxy or direct:
                rules = {"http": proxy, "https": proxy} if proxy else {}
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler(rules))
                with opener.open(url, timeout=timeout) as r:
                    return r.read().decode("utf-8", "replace").strip()
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace").strip()
        except Exception:
            return ""

    def peer_addrs(self):
        """Адреса пиров из собранных конфигов туннелей: {tag: address}."""
        out = {}
        try:
            with open(paths.CONFIG_JSON, encoding="utf-8") as fh:
                ids = buildconfig.side_ids(json.load(fh))
        except Exception:
            ids = []
        for cfg_path in map(buildconfig.side_json, ids):
            try:
                with open(cfg_path, encoding="utf-8") as fh:
                    cfg = json.load(fh)
                for e in cfg.get("endpoints", []):
                    peers = e.get("peers") or []
                    if peers:
                        out[e.get("tag", "")] = peers[0].get("address", "")
            except Exception:
                pass
        return out

    def _exit_info(self):
        """Внешний адрес и страна. Несколько сервисов по очереди.

        Выход VPN — общий адрес на многих клиентов, и ipinfo.io с него быстро
        начинает отвечать 429 Too Many Requests. С одним сервисом адрес выхода
        тогда не определялся никогда, и окно вечно показывало «проверяю».

        Спрашиваем все разом, берём первый годный по порядку: со страной
        лучше голого адреса. По очереди таймауты складывались до 28 с.
        """
        asks = (("https://ipinfo.io/json", 8, _from_ipinfo),
                ("https://ipwho.is/", 8, _from_ipwho),
                ("https://api.ipify.org", 6, _from_plain),
                ("https://ifconfig.me/ip", 6, _from_plain))
        got = [{} for _ in asks]
        proxy = self._proxy_url()

        def ask(i, url, timeout, parse):
            got[i] = parse(self._get(url, timeout, proxy))

        threads = [threading.Thread(target=ask, args=(i, *item), daemon=True)
                   for i, item in enumerate(asks)]
        for t in threads:
            t.start()
        for i, t in enumerate(threads):
            t.join()
            if got[i].get("ip"):
                return got[i]
        return {}

    def probe_slow(self):
        """Сетевая проверка. Части независимы и идут параллельно: по очереди
        их таймауты складывались, и проверка «висела» до минуты, хотя каждая
        часть по отдельности укладывается в секунды.

        Основной туннель проверяет выход, туннель «по списку» — домен
        проверки через свой DNS, а без DNS — по HTTPS (_list_part). Итог
        туннеля — в checks, как только кончились его части: молчащий сосед
        его не держит.
        """
        took = {}
        gen = self.route_gen()
        seq = self.snapshot().get("check_seq", 0)
        plan = self.check_plan()
        by_id = {p["id"]: p for p in plan}
        work = next((p for p in plan if p["mode"] == "list"), None)
        got = {p["id"]: {} for p in plan}      # id → {"dns": адрес, "http": код}
        legacy = {"dns": "corp_ip", "http": "corp_http"}

        def ask(how, fn, p):
            answer = fn(p)
            got[p["id"]][how] = answer
            if p is work:
                self.set_if(gen, **{legacy[how]: "" if answer == DNS_NO_ADDR else answer})

        jobs = {"exit": functools.partial(self._slow_exit, gen),
                "v6": functools.partial(self._slow_v6, gen)}
        # id туннеля → части, после которых известен его итог.
        waits = {}
        for p in plan:
            mine = set()
            if p["running"] and p["mode"] == "all":
                mine.add("exit")
            elif p["running"] and (p["dns"] or p["host"]):
                how = _list_part(p)
                name = f"{how} {p['id']}"
                jobs[name] = functools.partial(ask, how, self._list_ask, p)
                mine.add(name)
            waits[p["id"]] = mine
        wid = work["id"] if work else ""
        self.set_if(gen, corp_dns=work["dns"] if work else "",
                    **{field: "" for how, field in legacy.items()
                       if f"{how} {wid}" not in jobs})

        def finish(name):
            """Итог туннеля известен. Под self.lock; номер — вместе с итогом:
            кто увидел свежий seq, видит и свежий итог."""
            if self._gen != gen:
                return
            result, answer = _check_result(by_id[name], got, self.st)
            # Новый словарь, а не правка прежнего: snapshot отдаёт его без замка.
            self.st["checks"] = {**(self.st.get("checks") or {}), name: {
                "result": result, "answer": answer, "seq": seq,
                "gen": gen, "conf": by_id[name].get("conf", "")}}

        with self.lock:
            if self._gen != gen:
                return
            # Итоги удалённых туннелей не таскаем; прежний итог остаётся до свежего.
            kept = self.st.get("checks") or {}
            self.st["checks"] = {tid: kept[tid] for tid in by_id if tid in kept}
            for key, names in waits.items():
                if not names:
                    finish(key)

        def timed(name, fn):
            began = time.monotonic()
            try:
                fn()
            finally:
                took[name] = time.monotonic() - began
                with self.lock:
                    for key, names in waits.items():
                        if name in names:
                            names.discard(name)
                            if not names:
                                finish(key)

        began = time.monotonic()
        parts = [threading.Thread(target=timed, args=item, daemon=True)
                 for item in jobs.items()]
        for t in parts:
            t.start()
        for t in parts:
            t.join()
        # Туннель опустили, пока шла проверка: адрес выхода мерил уже прямую
        # сеть, и метка по нему врала бы — адрес провайдера звался «tunnel».
        try:
            self.probe_fast()
        except Exception:
            pass                  # WMI не ответил — судим по прошлому кругу
        s = self.snapshot()
        if not is_up(s):
            self.set_if(gen, exit_state="unknown", exit_is_peer=False)
        if self.log:
            self.log(self._slow_summary(time.monotonic() - began, took, plan, got))

    def _slow_summary(self, total, took, plan, got):
        """Строка для журнала: что намерила проверка и сколько шла каждая часть."""
        s = self.snapshot()

        def sec(name):
            return f"{took[name]:.1f} с" if name in took else "не дошла"

        where = " ".join(filter(None, (s.get("exit_country"), s.get("exit_org"))))
        out = (f"выход {s.get('exit_ip') or 'не узнал'}"
               f"{f' ({where})' if where else ''}, {s.get('exit_state') or 'unknown'}, "
               f"{sec('exit')}")
        lines = [out]
        for p in plan:
            if p["mode"] != "list" or not p["running"]:
                continue
            if not p["dns"] and not p["host"]:
                lines.append(f"«{p['name']}» не проверял (ни DNS в конфиге, "
                             f"ни домена в «пускать»)")
                continue
            mine, how = got.get(p["id"]) or {}, _list_part(p)
            label = "DNS" if how == "dns" else "HTTPS"
            said = mine.get(how) or "молчит"
            if how == "dns" and mine.get(how) and not p["host"]:
                said = "отвечает"
            elif said == DNS_NO_ADDR:
                said = f"отвечает, но «{p['host']}» не знает"
            lines.append(f"«{p['name']}» {label} {said} ({sec(how + ' ' + p['id'])})")
        v6 = (f"утечка IPv6 {s['v6_leak']}" if s.get("v6_leak")
              else "IPv6 без утечки")
        return (f"→ проверка сети за {total:.1f} с: {'; '.join(lines)}; "
                f"{v6}, {sec('v6')}")

    def _slow_exit(self, gen=None):
        began = time.monotonic()
        if gen is None:
            gen = self.route_gen()
        peers = self.peer_addrs()
        main_tag = self.main_tag()
        try:
            info = self._exit_info()
            ip = info.get("ip", "")
            real = ""
            try:
                with open(paths.REAL_IP_FILE, encoding="utf-8") as fh:
                    real = fh.read().strip()
            except OSError:
                pass
            # Три исхода, а не два: «подтверждено», «утечка» и «не могу
            # сказать». Молча считать неизвестность утечкой — значит пугать зря.
            out = self.snapshot().get("out")
            if not ip:
                # Kill-switch закрыл выход — адреса и не будет, это не «не смогли».
                state = "blocked" if out == buildconfig.BLOCK_TAG else "unknown"
            elif out == buildconfig.DIRECT_TAG:
                # Личный не работает, служба сама увела выход напрямую: адрес
                # провайдера тут ожидаем, это не утечка.
                state = "direct"
            elif not main_tag:
                # Основного нет: всё, что не забрал туннель «по списку», идёт
                # напрямую — так задумано, адрес провайдера тут не утечка.
                state = "direct"
            elif ip == peers.get(main_tag):
                state = "tunnel"          # одноногий сервер, адреса совпали
            elif real and ip == real:
                state = "leak"            # нас видно тем же адресом, что и без VPN
            elif real:
                state = "tunnel"          # адрес другой — значит не наш провайдер
            else:
                state = "unknown"         # реальный адрес неизвестен, сравнить не с чем
            prev = self.snapshot().get("exit_state")
            if self.set_if(gen, exit_ip=ip, exit_country=info.get("country", ""),
                           exit_city=info.get("city", ""),
                           exit_org=info.get("org", "")[:26],
                           exit_real=real, exit_state=state,
                           exit_is_peer=(state == "tunnel")):
                if self.log and state == "tunnel" and prev != "tunnel":
                    self.log(f"· фаза «первый HTTPS через выход»: "
                             f"{time.monotonic() - began:.1f} с · {state}")
        except Exception:
            self.set_if(gen, exit_ip="", exit_country="", exit_city="",
                        exit_org="", exit_is_peer=False, exit_state="unknown")

    def _slow_v6(self, gen=None):
        if gen is None:
            gen = self.route_gen()
        # IPv6 в proxy-режиме законно идёт через туннель: проверяем мимо
        # прокси, где физический аплинк закрыт брандмауэром. TUN-режим
        # отвергает IPv6 без v6-выхода rule-set.
        direct = self.snapshot().get("net_mode") == "proxy"
        v6 = self._get("https://api6.ipify.org", 6, direct=direct)
        self.set_if(gen,
                    v6_leak=v6 if re.match(r"^[0-9a-fA-F:]+$", v6 or "") else "")

    def check_one(self, tid, delay):
        """(итог, ответ) одного живого туннеля — проверка конфига, с которым
        он работает. Основной — delay(tag) через его socks (мс или None): выход
        проверяет общая проверка, а здесь важен сервер; «по списку» —
        тем же, чем probe_slow, и итог — в checks, как у неё. Нет в собранном
        конфиге — ('', '')."""
        p = next((p for p in self.check_plan() if p["id"] == tid), None)
        if not p or not p["running"]:
            return "", ""
        if p["mode"] == "all":
            ms = delay(buildconfig.via_tag(tid))
            return ("up", f"{ms} мс") if ms else ("error", "сервер не отвечает")
        gen = self.route_gen()
        before = (self.snapshot().get("checks") or {}).get(tid)
        got = {}
        if p["dns"] or p["host"]:
            got[_list_part(p)] = self._list_ask(p)
        self._note_check(p, got, before, gen)
        return _test_result(p, got)

    def _note_check(self, p, got, before, gen):
        """Итог check_one туннеля «по списку» — в checks. Без этого ↻ на карточке
        говорил «работает», а пилюля держала «не отвечает» прошлой сетевой
        проверки: 13 октября её сделали через секунду после замены конфига, пока
        новый процесс не установил соединение с сервером, и до следующей итог
        не менялся. seq прежний: проверкой сети ↻ не считается, а окно по seq
        сверяет свежесть ↻. Итог сменился за время замера (сетевая проверка
        закончила туннель, VPN опустили) — он свежее, не трогаем."""
        with self.lock:
            if self._gen != gen:
                return
            checks = self.st.get("checks") or {}
            if checks.get(p["id"]) is not before:
                return
            result, answer = _check_result(p, {p["id"]: got}, self.st)
            self.st["checks"] = {**checks, p["id"]: {
                "result": result, "answer": answer,
                "seq": (before or {}).get("seq", 0),
                "gen": gen, "conf": p.get("conf", "")}}

    def tunnel_answer(self, tid):
        """Ответ DNS туннеля tid через туннель (_slow_dns): адрес или DNS_NO_ADDR —
        сервер жив; '' — молчит или DNS у туннеля нет."""
        p = next((p for p in self.check_plan() if p["id"] == tid), None)
        return self._slow_dns(p) if p and p["dns"] else ""

    def _list_ask(self, p):
        """Ответ туннеля «по списку» p тем, чем его проверять (_list_part);
        '' — молчит. Процесс моложе SIDE_SETTLE спрашиваем короткой попыткой
        раз в SETTLE_PAUSE, пока не ответит: до первого соединения с сервером
        он молчит и с рабочим конфигом. Срок вышел — полная попытка, её
        молчание и есть итог. В probe_slow пилюля это время не горит: туннель
        ещё checking."""
        ask = self._slow_dns if _list_part(p) == "dns" else self._slow_http
        until = self.started(p["id"]) + SIDE_SETTLE
        while True:
            fresh = time.monotonic() < until
            answer = ask(p, quick=True) if fresh else ask(p)
            if answer or not fresh or self.stop_event.is_set():
                return answer
            self.stop_event.wait(SETTLE_PAUSE)

    def _slow_dns(self, p, quick=False):
        """DNS туннеля p через вход его процесса (link), а не через tun: там
        запрос перехватывает DNS основного процесса — отвечает из кэша, а имя
        не из «пускать» спрашивает у публичного DNS. Процесса нет — молчит."""
        link = self.link(p["id"])
        if not link:
            return ""
        name = p["host"] or DNS_ASK_NAME
        if quick:
            return _dns_via_proxy(link, p["dns"], name,
                                  tries=1, timeout=SETTLE_DNS_TIMEOUT)
        return _dns_via_proxy(link, p["dns"], name, timeout=CORP_DNS_TIMEOUT)

    def _slow_http(self, p, quick=False):
        if quick:
            return self._http_code(f"https://{p['host']}",
                                   tries=1, timeout=SETTLE_HTTP_TIMEOUT)
        return self._http_code(f"https://{p['host']}")

    @staticmethod
    def _http_code(url, proxy="", tries=CORP_TRIES, timeout=CORP_HTTP_TIMEOUT):
        """Код ответа корп-сайта. Нас устраивает любой — важно, что он есть.
        proxy — http-вход временного sing-box (trial_check).

        Даже 403 значит, что до сервера дошли: без туннеля не было бы и его.

        Сертификат не проверяем: служба под LocalSystem не видит корп-CA из
        хранилища пользователя, и проверка падала на TLS при открытом в
        браузере сайте. Мерим только достижимость: HEAD без данных и без
        учётных записей. Прокси не берём — сайт ходит через туннель напрямую.
        """
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
            _NoRedirect())
        for _ in range(tries):
            try:
                req = urllib.request.Request(url, method="HEAD")
                with opener.open(req, timeout=timeout) as r:
                    return str(r.status)
            except urllib.error.HTTPError as exc:
                return str(exc.code)
            except Exception:
                continue
        return ""

    # -------------------------------------------------------------- запись

    def write_status(self):
        """Кладёт состояние в state\\status.json — его читают трей и окно.

        Пишем через временный файл и os.replace: читатель либо видит прошлую
        версию целиком, либо новую, но никогда не половину.
        """
        data = self.snapshot()
        data["updated"] = time.time()
        data["net_mode"] = data.get("net_mode", "tun")
        data["proxy"] = data.get("proxy", "")
        data["up"] = is_up(data)
        data["version"] = paths.version()
        tmp = paths.STATUS_JSON + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=1, default=str)
            os.replace(tmp, paths.STATUS_JSON)
        except OSError:
            pass

    def run(self):
        was_up = False
        want_slow = False
        while not self.stop_event.is_set():
            try:
                self.probe_fast()
            except Exception:
                pass
            s = self.snapshot()
            up = is_up(s)
            prev_up = was_up

            # Сетевая проверка — один раз на подъём туннеля, дальше только
            # check_now. До подъёма мерить выход наружу бессмысленно: получим
            # свой реальный адрес, как будто туннель не работает.
            if up and (not was_up or self._remeasure.is_set()):
                self._remeasure.clear()
                want_slow = True
            elif up and self._net_stale():
                want_slow = True
            was_up = up

            if not up:
                want_slow = False
                self.set(exit_ip="", corp_ip="", corp_http="", v6_leak="",
                         exit_is_peer=False, exit_state="unknown")
                if prev_up:
                    self.new_route()
                self._forget_checks()
                self._dns_reset()
            else:
                # В proxy-режиме tun-DNS нет: система ходит через mixed-вход,
                # а его живость уже видна по порту.
                if s.get("net_mode") != "proxy":
                    self._tun_dns()
            if up and want_slow and self._take_slow():
                # Занято — ответ той проверки мерил прошлый туннель (она шла
                # во время переподключения): ждём её конца и меряем заново.
                want_slow = False
                threading.Thread(target=self._slow_guarded,
                                 daemon=True).start()
            self.write_status()
            self._wake.wait(FAST_EVERY)
            self._wake.clear()

    def _forget_checks(self):
        """Туннель опущен: итоги прошлой сети не в счёт, номера проверок остаются."""
        with self.lock:
            self.st["checks"] = {tid: {**c, "result": "", "answer": ""}
                                 for tid, c in (self.st.get("checks") or {}).items()}

    def _dns_reset(self):
        with self._dns_lock:
            self._dns_at = self._dns_ok = 0.0
            self._dns_said = False
            self._dns_fails = 0

    def _tun_dns(self):
        now = time.monotonic()
        gen = self.route_gen()
        with self._dns_lock:
            if self._dns_busy or now < self._dns_at:
                return
            self._dns_at = now + TUN_DNS_EVERY
            if not self._dns_ok:
                self._dns_ok = now
            self._dns_busy = True
        threading.Thread(target=self._dns_ask, args=(gen,), daemon=True).start()

    def _dns_ask(self, gen):
        try:
            answered, addr = winnet.dns_ask_via(buildconfig.DNS_PROBE_NAME,
                                                paths.TUN_DNS,
                                                timeout=TUN_DNS_TIMEOUT)
            # Отказ — не только молчание: ответ без A (SERVFAIL, пустой ответ)
            # тоже не годится. Спрашиваем имя, которое обязано существовать:
            # случайный поддомен example.com штатно даёт NXDOMAIN без A.
            ok = bool(answered and addr)
        except Exception:
            ok = False
        with self.lock:
            with self._dns_lock:
                now = time.monotonic()
                self._dns_busy = False
                if self._gen != gen:
                    return
                if ok:
                    fails, self._dns_fails = self._dns_fails, 0
                    self._dns_ok = now
                    said, self._dns_said = self._dns_said, False
                    if fails and self.log:
                        self.log(f"· фаза «DNS снова отвечает»: "
                                 f"после отказов {fails}")
                else:
                    self._dns_fails += 1
                    if self._dns_fails == 1 and self.log:
                        self.log(f"· фаза «первая неудачная проба DNS»: "
                                 f"поколение {gen}")
                    silent = now - self._dns_ok
                    said = not self._dns_said and silent > TUN_DNS_GAP
                    if said:
                        self._dns_said = True
        if said and self.log:
            if ok:
                self.log("→ DNS через туннель снова отвечает")
            else:
                self.log(f"!! DNS через туннель молчит {silent:.0f} с")

    def tun_dns_dead(self):
        with self._dns_lock:
            return bool(self._dns_ok) and time.monotonic() - self._dns_ok > TUN_DNS_GAP

    def tun_dns_fails(self):
        with self._dns_lock:
            return self._dns_fails

    def forget_check(self, tid):
        """Туннель tid удалён — его итог прочь: service._new_tid отдаёт
        освободившийся id новому туннелю, и тот до первой проверки нёс бы
        «работает» удалённого."""
        with self.lock:
            checks = self.st.get("checks") or {}
            if tid in checks:
                self.st["checks"] = {k: c for k, c in checks.items() if k != tid}

    def _take_slow(self):
        """Занимает сетевую проверку. False — она уже идёт."""
        with self._slow_gate:
            if self.slow_busy.is_set():
                return False
            # Номер — раньше флага: кто увидел флаг, видит и номер этой проверки.
            self._seq += 1
            self.set(check_seq=self._seq)
            self.slow_busy.set()
            return True

    def check_now(self, wait=CHECK_WAIT):
        """Сетевая проверка сейчас — трей зовёт её при открытии меню, окно
        при открытии и по кнопке.

        Если проверка уже идёт, вторую не запускаем, а ждём её конца: ответ
        будет таким же свежим, а сервисы адреса выхода реже отвечают 429.
        """
        if self._take_slow():
            self._slow_guarded()
            return
        deadline = time.monotonic() + wait
        while (self.slow_busy.is_set() and not self.stop_event.is_set()
               and time.monotonic() < deadline):
            time.sleep(0.1)

    def _slow_guarded(self):
        gen = self.route_gen()
        try:
            self.probe_slow()
        except Exception:
            pass
        finally:
            if gen == self.route_gen():
                self.set_if(gen, check_gen=gen, check_at=time.monotonic())
            self.slow_busy.clear()
