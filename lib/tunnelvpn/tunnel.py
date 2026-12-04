"""Подъём и остановка туннеля. Всё, что трогает систему, проходит здесь.

Главное правило файла — **чужое не трогаем**. Половинки дефолтного маршрута
(0.0.0.0/1 и 128.0.0.0/1) это общий ресурс: ровно их же ставят себе Amnezia,
официальный клиент WireGuard и любой другой VPN. Безусловное удаление на
выключении сносило бы маршруты чужого поднятого туннеля — «выключил своё,
сломал соседнее». Поэтому у каждого снятия есть проверка владельца.

Второе правило — **журнал пишется до применения**. Если процесс убьют посреди
операции, лишняя запись безобидна (удаление несуществующего маршрута — no-op),
а потерянная означала бы маршрут, который потом никто не снимет. Журнал
переживает и падение службы, и перезагрузку, поэтому «аварийно выключился»
лечится следующим включением, а не руками.
"""

import contextlib
import ctypes
import datetime
import ipaddress
import json
import os
import queue
import re
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import buildconfig, killguard, paths, probe, proxy, sysproxy, tunnels, winnet

KEEP_LOGS = 10
PROXY_CHECK_WORKERS = 16

# Потолок файла журнала: сверх него следующий запуск процесса пишет в новый.
# Под трафиком sing-box пишет постоянно, свежий файл open_log продолжает — и
# без потолка все перезапуски сессии шли в один файл: 12 октября
# vpn-…_065058.log вырос до 10 МБ за 15 ч, а ротация по KEEP_LOGS не наступала.
LOG_ROLL_BYTES = 4 * 1024 * 1024

# Обе половины адресного пространства. Пишем именно так, а не 0.0.0.0/0:
# более специфичный префикс выигрывает у маршрута по умолчанию, не удаляя его,
# и исходная картина сети возвращается сама, как только мы уберём свои строки.
HALVES = ("0.0.0.0/1", "128.0.0.0/1")

# Сколько ждём маршруты sing-box на tun после появления его адреса: ставит он
# их следом, и половинки, добитые раньше, накрыли бы пиров поверх дробных.
TUN_ROUTE_WAIT = 3

# Сколько ждём mixed-вход системного прокси: обычно он открывается сразу.
PROXY_WAIT = 30

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Сколько ждём, пока боковой процесс откроет socks на loopback.
SIDE_WAIT = 15

# Сколько ждём, пока sing-box перечитает rule-set: на 1.14.2 — до 1,5 с. Успех
# он не пишет, только отказ («reload rule-set <тег>: …»): отказ виден сразу,
# принятие — тишиной всего срока (_await_sets). Журнал смотрим раз в RULE_SET_POLL.
RULE_SET_WAIT = 2
RULE_SET_POLL = 0.1

# Журнал временного процесса проверки конфига (Tunnel.trial): trial-<id туннеля>,
# у каждого свой — проверки разных туннелей идут разом.
TRIAL_PREFIX = "trial"

# Чем clash_api меряет выход. Только по имени: голый 1.1.1.1 sing-box
# через selector не меряет и отвечает таймаутом даже живому туннелю.
DELAY_URL = "https://cp.cloudflare.com/generate_204"
# Запасной адрес другого CDN: сервер или путь к нему может не пускать
# Cloudflare (порт 80 у cp.cloudflare.com — обычно), а остальное везти.
DELAY_FALLBACK_URL = "https://connectivitycheck.gstatic.com/generate_204"

# Ответ start, брошенного по cancel: «Выключить» пришло посреди включения.
CANCELLED = "отменено: выключаю"
NO_ROUTE = "нет маршрута по умолчанию — сеть не поднята?"
ROUTE_UNKNOWN = "не удалось получить маршрут по умолчанию — WMI не ответил"

# Сколько ждём реальный адрес от запуска запроса. Обычно он приходит за
# доли секунды; на плохой сети один сервис висел до 15 с и держал всё
# включение, поэтому спрашиваем все разом и ждём недолго.
REAL_IP_WAIT = 1.5

# Кто называет реальный адрес голым текстом. Все разом, берём первый годный
# ответ: один сервис бывает недоступен или отвечает 429.
REAL_IP_URLS = ("https://ifconfig.me/ip", "https://api.ipify.org",
                "https://icanhazip.com", "https://checkip.amazonaws.com")

# Сколько ждём sing-box check одного конфига. Без предела зависший sing-box
# повесил бы весь start навсегда, а клиент ждёт ответ по каналу без таймаута —
# снаружи это ровно ««Включить» зависло».
CHECK_WAIT = 20

# Пока туннель поднят, не даём системе засыпать по простою: во сне keepalive
# не уходит, WG-сессия протухает, а TCP-соединения, открытые до сна, после
# пробуждения уже мертвы — их не воскрешает ничто. Крышку это не покрывает.
_ES_CONTINUOUS = 0x80000000
_ES_SYSTEM_REQUIRED = 0x00000001


def log_prefix(tid):
    """Префикс журнала бокового процесса туннеля tid."""
    return f"tunnel-{tid}"


def _is_peer_addr(ip):
    """Нужен ли адресу host-маршрут мимо туннеля: только серверу снаружи.

    127.0.0.1 локального прокси и 0.0.0.0 из мёртвой ноды из-под туннеля выводить
    незачем, а /32 через шлюз сети конкретнее системной петли: петля вместе с DNS
    за ней перестаёт отвечать, и это выглядит как «TunnelVPN уронил Wi-Fi». Снимает
    WMI такой маршрут тоже отказывается («Неправильный параметр»), и он пережил бы
    и выключение, и сон.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified or addr.is_link_local
                or addr.is_multicast or addr.is_reserved)


class Side:
    """Боковой процесс sing-box — один туннель за socks на loopback.

    У каждого свой журнал tunnel-<id>-<дата>.log: сторож читает оттуда
    таймауты туннеля и перезапускает процесс один, не трогая tun.
    """

    def __init__(self, tid, title):
        self.tid = tid            # id туннеля из tunnels.json
        self.title = title        # имя туннеля — для журнала службы
        self.proc = None
        self.logfile = None
        # (путь, смещение) начала текущего запуска в его журнале.
        self.log_start = None
        # Метка .conf, из которого собран процесс (_conf_stamp): по ней
        # reload_sides узнаёт, у кого сменился конфиг.
        self.source = None
        # Слот socks, на котором работает процесс, — его выбирает selector
        # via-<id>; перезапуск живого идёт на другой (Tunnel.restart_side).
        self.slot = 0
        # Когда запущен текущий процесс (time.monotonic), 0.0 — не запущен:
        # свежий отвечает не сразу, и пробер ждёт его (probe.SIDE_SETTLE).
        self.started = 0.0

    @property
    def tag(self):
        """Тег endpoint туннеля: wg-<id>."""
        return buildconfig.ep_tag(self.tid)

    @property
    def log_prefix(self):
        return log_prefix(self.tid)

    def alive(self):
        return self.proc is not None and self.proc.poll() is None


class Tunnel:
    """Один туннель на процесс службы. Методы зовутся из одного потока."""

    def __init__(self, log):
        self.log = log
        # Основной процесс: tun, маршрутизация и DNS.
        self.proc = None
        self.logfile = None
        # (путь, смещение) начала текущего запуска в журнале sing-box: сторож
        # службы читает оттуда соединения. None — туннель не запущен.
        self.log_start = None
        # Туннели — в своих процессах: их перезапускают по одному. Список
        # строит start из собранного конфига; до первого включения он пуст.
        self.sides = []
        # id основного туннеля (за selector out) и его активный конфиг, с
        # которым собран запуск. None — ещё не собирали.
        self.main_id = None
        self.profile = None
        # kill_switch из tunnels.json, каким away() прочёл его в последний раз.
        self.kill_switch = False
        self.guarded = None
        # Индекс нашего tun, каким мы его запомнили. Нужен уборке после того,
        # как интерфейс исчез, а журнал уже удалён.
        self._tun_hint = None
        # (интерфейс, шлюз), на которых поднят туннель, или None. На них
        # завязаны host-маршруты пиров и адрес корп-сервера: служба сверяет
        # их с текущим аплинком и при смене сети переподключается.
        self.uplink = None
        self.start_route = ""
        # tun или proxy: в proxy системный прокси на loopback вместо tun.
        self.net_mode = "tun"
        self.proxy = ""
        # Пир → [сколько проверок (trial) держат поставленный ими
        # host-маршрут, его шлюз]: у двух туннелей бывает один сервер, и закончившая первой сняла бы
        # маршрут из-под второй — её пакеты ушли бы в tun.
        self._trial_routes = {}
        self._trial_routes_lock = threading.Lock()
        # PID-ы идущих проверок (trial): тот же sing-box из нашей папки, но не
        # след прошлого запуска. 11 октября «Проверить все» и сразу «Включить»:
        # уборка приняла проверки за следы, гасила их и ждала до 10 с, а итог
        # проверки выходил «не отвечает». Старт процесса проверки и поиск
        # следов — под одним замком: иначе уборка застала бы процесс, ещё не
        # записанный сюда.
        self._trials = set()
        self._trials_lock = threading.Lock()
        # «Выключить» посреди start: включение идёт до 30 с, и без отмены
        # человек ждал бы его конца, чтобы выключить. start бросает на
        # следующем шаге с CANCELLED, уборка — у вызывающего, как при ошибке.
        self.cancel = threading.Event()

    @property
    def main(self):
        """Боковой процесс основного туннеля, иначе None."""
        return next((s for s in self.sides if s.tid == self.main_id), None)

    def away(self):
        """Выход, пока основной не везёт: block с kill-switch, иначе direct.
        Без основного — direct всегда: всё остальное напрямую так задумано.

        Галочку читаем с диска на каждом уводе: снимок, взятый start до
        set-kill-switch, иначе перетёр бы новое значение. Испорчен tunnels.json — прежнее
        значение: посреди правки файла kill-switch не должен пускать напрямую."""
        if self.main is None:
            try:
                guard = tunnels.guard_main(tunnels.load())
                self.guarded = bool(guard)
            except (OSError, ValueError):
                return (buildconfig.DIRECT_TAG if self.guarded is False
                        else buildconfig.BLOCK_TAG)
            return buildconfig.BLOCK_TAG if guard else buildconfig.DIRECT_TAG
        try:
            self.kill_switch = tunnels.load()["kill_switch"]
        except (OSError, ValueError):
            pass
        return buildconfig.BLOCK_TAG if self.kill_switch else buildconfig.DIRECT_TAG

    # ------------------------------------------------------ журнал владения

    def own(self, *parts):
        """Записывает в журнал то, что мы собираемся навесить на систему."""
        paths.ensure_dirs()
        with open(paths.OWNED_FILE, "a", encoding="utf-8") as fh:
            fh.write(" ".join(str(p) for p in parts) + "\n")

    def owned_lines(self):
        try:
            with open(paths.OWNED_FILE, encoding="utf-8") as fh:
                return [l.strip().split() for l in fh if l.strip()]
        except OSError:
            return []

    def _our_tun_index(self):
        """Индекс tun из журнала, если он там есть."""
        for parts in self.owned_lines():
            if parts[0] == "tun" and len(parts) > 1:
                try:
                    return int(parts[1])
                except ValueError:
                    pass
        return None

    def is_ours(self, if_index):
        """Наш ли это интерфейс.

        Наш — либо несущий адрес нашего tun, либо уже исчезнувший: маршрут на
        мёртвый интерфейс не может принадлежать работающему соседу. Проверки по
        одному индексу мало — Windows их переиспользует ровно так же, как macOS
        переиспользует номера utun, и именно так уборка попадала бы по чужому
        туннелю, занявшему освободившийся номер.

        Подсказку об индексе берём из self._tun_hint, а не из журнала: журнал
        удаляется в середине stop(), а проверять владельца надо и после этого.
        """
        if if_index is None:
            return False
        live = winnet.tun_index(paths.TUN_IP)
        if live is not None:
            # Туннель жив — своим считаем ровно его интерфейс.
            return if_index == live
        if self._tun_hint is not None and if_index == self._tun_hint:
            return True
        # Интерфейса нет вовсе: маршрут на него ничей и мешает всем.
        return not winnet.interface_exists(if_index)

    # ------------------------------------------------------------ снятие

    def del_net_ours(self, prefix):
        """Снимает сетевой маршрут, только если он указывает на наш tun."""
        rows = winnet.routes_for(prefix)
        ours = [r for r in rows if self.is_ours(r.get("InterfaceIndex"))]
        alien = [r for r in rows if not self.is_ours(r.get("InterfaceIndex"))]
        if not ours:
            if alien:
                self.log(f"→ {prefix} есть, но он не наш — не трогаю")
            return
        for r in ours:
            winnet.del_route(prefix, r.get("InterfaceIndex"))
        # Успех определяем по таблице, а не по коду возврата: командлет бодро
        # отчитывается и тогда, когда снял не ту строку.
        left = [r for r in winnet.routes_for(prefix)
                if self.is_ours(r.get("InterfaceIndex"))]
        if left:
            self.log(f"!! {prefix} снять не удалось")
            self.log(f"   вручную: Remove-NetRoute -DestinationPrefix {prefix}")
        else:
            self.log(f"→ убран маршрут {prefix}")

    def del_host_ours(self, ip, want_gw=""):
        """Снимает host-маршрут на пира, если он всё ещё наш.

        want_gw — шлюз, через который мы его ставили. Сменился шлюз, значит
        сменилась сеть и маршрут уже не тот, что мы заводили.
        """
        prefix = f"{ip}/32"
        rows = winnet.routes_for(prefix)
        if not rows:
            return
        for r in rows:
            gw = r.get("NextHop", "")
            idx = r.get("InterfaceIndex")
            if want_gw and gw != want_gw:
                self.log(f"→ маршрут на {ip} теперь через {gw}, "
                         f"а мы ставили через {want_gw} — не трогаю")
                continue
            if not want_gw and self.is_ours(idx):
                # Наш host-маршрут на пира всегда идёт мимо туннеля, через
                # физический аплинк. Указывает на tun — значит ставили не мы.
                self.log(f"→ маршрут на {ip} живёт на туннеле — не наш, не трогаю")
                continue
            winnet.del_route(prefix, idx)
        left = [str(r.get("NextHop") or "") for r in winnet.routes_for(prefix)]
        if not left:
            self.log(f"→ убран маршрут на {ip}")
        elif want_gw and want_gw in left:
            self.log(f"!! маршрут на {ip} через {want_gw} снять не удалось: "
                     f"{winnet.last_error or 'без причины'}")
            self.log(f"   вручную: route delete {ip} mask 255.255.255.255 {want_gw}")

    # -------------------------------------------------------------- логи

    def open_log(self, prefix="vpn"):
        """Свежий файл лога <prefix>-<дата>.log, открытый на дозапись;
        старые сверх KEEP_LOGS удаляются — у каждого префикса свои десять.

        При битом конфиге sing-box падает, служба поднимает его снова, и каждый
        заход создавал бы новый файл: за две минуты история из десяти запусков
        вытеснялась бы циклом перезапуска. Свежий лог в такой ситуации
        продолжаем, а не заводим ещё один, — пока он не дорос до LOG_ROLL_BYTES.
        """
        paths.ensure_dirs()
        existing = paths.log_files(prefix)
        st = os.stat(existing[-1]) if existing else None
        if st and time.time() - st.st_mtime < 60 and st.st_size < LOG_ROLL_BYTES:
            path = existing[-1]
        else:
            stamp = datetime.datetime.now().strftime(paths.LOG_STAMP)
            path = os.path.join(paths.LOGS, f"{prefix}-{stamp}.log")
            existing.append(path)
        # Имя — это дата, поэтому сортировка по имени хронологическая.
        for old in existing[:-KEEP_LOGS]:
            try:
                os.remove(old)
            except OSError:
                pass
        fh = open(path, "a", encoding="utf-8", errors="replace")
        fh.write(
            f"\n=== {datetime.datetime.now():%Y-%m-%d %H:%M:%S} TunnelVPN ===\n")
        fh.flush()
        return fh

    # -------------------------------------------------------------- старт

    def start(self, profile=""):
        """Поднимает туннель. Возвращает '' или текст ошибки; CANCELLED —
        выставили cancel. Уборка после ошибки — у вызывающего (stop).

        profile — конфиг основного туннеля: становится его active в
        tunnels.json. Пустой — тот, что там уже выбран.
        """
        self.start_route = ""
        paths.ensure_dirs()
        try:
            data = tunnels.load()
        except ValueError as exc:
            return str(exc)
        self.net_mode = data.get("net_mode", "tun")
        proxy_mode = self.net_mode == "proxy"
        main = tunnels.main_tunnel(data)
        if profile:
            # Имя приходит через канал — сравниваем со списком, а не склеиваем
            # в путь: «..\\» здесь вывел бы за пределы conf\. Проверяем до
            # остановки: опечатка в имени не должна ронять живой туннель.
            if main is None:
                return (f"нет туннеля для всего остального трафика — "
                        f"профиль «{profile}» некуда поставить")
            if profile not in tunnels.list_confs(main["id"], main.get("proto", "wg")):
                return f"нет профиля «{profile}» у туннеля «{main['name']}»"
        want = profile or (main["active"] if main else "")
        if proxy_mode:
            port = sysproxy.port()
            running = (self.proc is not None and self.proc.poll() is None
                       and want == self.profile and port is not None
                       and _port_open(port))
        else:
            running = (self.proc is not None and self.proc.poll() is None
                       and want == self.profile
                       and winnet.tun_index(paths.TUN_IP) is not None)
        route, _idx, _gw = winnet.route_status()
        if not running and route == winnet.ROUTE_FAILED:
            self.start_route = winnet.ROUTE_FAILED
            return ROUTE_UNKNOWN
        if not running and route == winnet.ROUTE_NONE:
            self.start_route = winnet.ROUTE_NONE
            return NO_ROUTE
        # Реальный адрес спрашиваем в фоне, пока собирается и проверяется
        # конфиг: туннеля ещё нет, ответ придёт мимо него.
        real_ip = []
        fetch = threading.Thread(
            target=lambda: real_ip.append(self._fetch_real_ip()), daemon=True)
        fetch.start()
        fetch_deadline = time.time() + REAL_IP_WAIT
        fetch.join(max(0.0, fetch_deadline - time.time()))
        if not proxy_mode:
            try:
                with tunnels.LOCK:
                    killguard.apply(tunnels.load(), winnet.tun_index(paths.TUN_IP))
            except OSError as exc:
                self.log(f"!! системный kill-switch не установлен: {exc}")
                return "Не удалось установить системную блокировку трафика"

        # Уже работает: второе «Включить» (двойной клик по значку, окно и
        # трей разом) раньше принимало свой же живой туннель за следы
        # прошлого запуска, сносило его и поднимало заново.
        if running:
            self.log("→ уже работает")
            # Основной жив, а туннель упал: поднимаем только его, иначе
            # «Включить» отвечало бы «работает» при мёртвом туннеле.
            for side in self.sides:
                if not side.alive():
                    self.log(f"→ процесс «{side.title}» не работает, поднимаю")
                    err = self._start_side(side)
                    self._report_side(side, err)
                    if side is self.main and not err:
                        self.set_out(buildconfig.via_tag(side.tid))
            return ""

        # Уборка за прошлым запуском — до того, как поднимем свой. Прошлый мог
        # уйти в KILL, упасть вместе с машиной или потерять питание: следы
        # тогда остаются, и разгрести их некому, кроме нас.
        if self.leftovers():
            self.log("→ вижу следы прошлого запуска, сначала убираю")
            self.stop()
            self.log("")
        if self.cancel.is_set():
            return CANCELLED

        if profile:
            if main["active"] != profile:
                # Свежий файл под замком: пока шла уборка, окно могло его
                # править, и запись data из начала старта затёрла бы правку.
                try:
                    with tunnels.LOCK:
                        data = tunnels.load()
                        main = tunnels.main_tunnel(data)
                        if main is None:
                            raise ValueError("основной туннель убран")
                        main["active"] = profile
                        tunnels.save(data)
                except (OSError, ValueError) as exc:
                    return f"профиль не записать: {exc}"
            self.log(f"→ профиль «{main['name']}»: {profile}")

        if not os.path.isfile(paths.SINGBOX):
            return f"нет {paths.SINGBOX} — переустановите приложение"
        if not proxy_mode and not os.path.isfile(paths.WINTUN):
            return (f"нет {paths.WINTUN}: без wintun.dll sing-box не создаст "
                    f"сетевой адаптер")

        self.log("→ собираю конфиг из conf\\…")
        built_at = time.monotonic()
        try:
            # Без отказа «sing-box уже работает»: следы прошлого запуска убраны
            # выше, а из нашей папки сейчас работают только проверки (trial).
            built = buildconfig.main(log=self.log, check_running=False)
        except SystemExit as exc:
            # buildconfig сообщает об ошибках через sys.exit с текстом.
            return str(exc) or "не удалось собрать конфиг — проверьте conf\\*.conf"
        self.log(f"· фаза «buildconfig»: {time.monotonic() - built_at:.1f} с")
        if self.cancel.is_set():
            return CANCELLED
        self.profile = want
        main_cfg = buildconfig.read_json(paths.CONFIG_JSON)
        self.main_id = buildconfig.main_id(main_cfg)
        proxy_port = next((ib.get("listen_port")
                           for ib in main_cfg.get("inbounds", [])
                           if ib.get("tag") == buildconfig.PROXY_IN), None)
        self.sides = [Side(tid, name) for tid, name in built]
        stamps = _stamps()
        for side in self.sides:
            side.source = stamps.get(side.tid)

        # Отдельной строкой: сборка и проверка шли под одной, и по журналу
        # нельзя было сказать, кто из них ест до 11 с включения.
        self.log("→ проверяю конфиг (sing-box check)…")
        check_at = time.monotonic()

        # Все конфиги разом: по очереди каждый check (~0,4 с) прибавлялся к
        # включению. Ошибку отдаём первую по порядку — основной раньше туннелей.
        cfgs = (paths.CONFIG_JSON,
                *(buildconfig.side_json(s.tid) for s in self.sides))
        with ThreadPoolExecutor(len(cfgs)) as pool:
            err = next((e for e in pool.map(_check_config, cfgs) if e), "")
        self.log(f"· фаза «sing-box check»: {time.monotonic() - check_at:.1f} с")
        if err:
            return err
        if self.cancel.is_set():
            return CANCELLED

        # Шлюз по умолчанию определяем ДО старта, пока туннель не перебил
        # маршруты. Ничего не захардкожено: работает и на Wi-Fi, и на раздаче.
        route, up_idx, gw = winnet.route_status()
        if route == winnet.ROUTE_FAILED:
            self.start_route = winnet.ROUTE_FAILED
            return ROUTE_UNKNOWN
        if route != winnet.ROUTE_OK:
            self.start_route = winnet.ROUTE_NONE
            return NO_ROUTE
        self.log(f"→ аплинк: интерфейс {up_idx}, шлюз {gw}")

        # До старта туннеля: иначе первые же запросы браузера уйдут по v6 мимо.
        self.own("v6block")
        if winnet.v6_block(up_idx):
            self.log("→ исходящий IPv6 мимо туннеля заблокирован на время сеанса")
        else:
            self.log(f"!! IPv6 заблокировать не вышло: {winnet.last_error or 'без причины'}")

        peers_at = time.monotonic()
        peers = [] if proxy_mode else self._peer_ips([side.tid for side in self.sides])
        if not proxy_mode and not peers:
            return "не определить адреса пиров — прерываю, иначе будет петля"
        self.log(f"· фаза «адреса пиров»: {time.monotonic() - peers_at:.1f} с")
        if peers:
            self.log(f"→ пиры (пойдут мимо туннеля): {', '.join(peers)}")

        # Порядок важен: сперва вывести пиров из-под туннеля, потом ставить
        # половинки. Иначе трафик к серверу сам уходит в туннель — петля.
        for ip in peers:
            self.own("host", ip, gw, up_idx)
        winnet.add_routes([(f"{ip}/32", up_idx, gw, 1) for ip in peers])

        # Дожидаемся адреса до старта sing-box: после него запрос ушёл бы в
        # туннель, и адрес выхода записался бы как «реальный» — пробер видел бы
        # утечку в рабочем туннеле. Опоздавший ответ поэтому отбрасываем.
        fetch.join(max(0.0, fetch_deadline - time.time()))
        # Наших половинок ещё нет — значит, эти стоят у другого поднятого VPN
        # (Amnezia, WireGuard). Запрос ушёл через него, и его выход записался бы
        # как «реальный»: пробер потом звал бы адрес провайдера туннелем.
        foreign = sorted({r.get("InterfaceIndex") for half in HALVES
                          for r in winnet.routes_for(half)})
        if foreign:
            real_ip = []
            self.log(f"!! поднят другой VPN (интерфейс "
                     f"{', '.join(map(str, foreign))}): его маршруты спорят с "
                     f"нашими, реальный адрес не записываю")
        elif not real_ip:
            self.log(f"→ реальный адрес не узнал за {REAL_IP_WAIT}с — "
                     f"утечку сравнить будет не с чем")
        self._save_real_ip(real_ip[0] if real_ip else "")
        if self.cancel.is_set():
            return CANCELLED

        # Туннели — до основного: тот сразу начнёт отдавать им трафик
        # и DNS в socks. Упал туннель — включение идёт дальше: без туннеля
        # «по списку» работает интернет, без основного — выход напрямую, а упавший
        # поднимет сторож. Все сразу: каждый ждёт свой socks ~0.8 с, по очереди
        # ожидания складывались. Журналы у них разные, общего состояния
        # нет; map пробрасывает исключение потока сюда, как и при запуске по очереди.
        with ThreadPoolExecutor(max(1, len(self.sides))) as pool:
            side_err = dict(zip([side.tid for side in self.sides],
                                pool.map(self._start_side, self.sides)))
        for side in self.sides:
            self._report_side(side, side_err[side.tid])
        if self.cancel.is_set():
            return CANCELLED

        self.logfile = self.open_log()
        log_path = self.logfile.name
        self.log_start = (log_path, self.logfile.tell())
        self.log(f"→ журнал sing-box: {log_path}")
        self.log("→ запускаю sing-box…")
        self.proc = subprocess.Popen(
            # --disable-color: лог читает окно, а не терминал. С цветом каждая
            # строка в окне шла с мусором вида «[36mINFO[0m».
            [paths.SINGBOX, "run", "-c", paths.CONFIG_JSON, "--disable-color"],
            cwd=paths.BIN,          # рядом лежит wintun.dll, его ищут здесь
            stdout=self.logfile, stderr=subprocess.STDOUT,
            creationflags=_NO_WINDOW,
        )

        tun_idx = None
        if proxy_mode:
            if not proxy_port:
                self.stop()
                return "в конфиге нет входа системного прокси"
            proxy_at = time.monotonic()
            deadline = time.time() + PROXY_WAIT
            while time.time() < deadline:
                if self.cancel.wait(0.25):
                    return CANCELLED
                if self.proc.poll() is not None:
                    for side in self.sides:
                        self._stop_side(side)
                    return (f"sing-box упал на старте (pid {self.proc.pid}): "
                            f"{_fatal_line(log_path, self.log_start[1])}")
                if _port_open(proxy_port):
                    break
            else:
                self.stop()
                return "прокси-вход не открылся за 30с"
            self.log(f"· фаза «прокси»: {time.monotonic() - proxy_at:.1f} с")
            self.proxy = f"127.0.0.1:{proxy_port}"
            ex_domains = (buildconfig.split_entries(main["exclude"], False)[1]
                          if main else [])
            try:
                sysproxy.apply(proxy_port, sysproxy.override(ex_domains))
            except OSError as exc:
                self.stop()
                return f"системный прокси не включить: {exc}"
            self.log(f"→ системный прокси: {self.proxy}")
            self._keep_awake(True)
            self.uplink = (up_idx, gw)
            self.log("→ работает")
            return ""
        tun_at = time.monotonic()
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.cancel.wait(0.25):
                return CANCELLED
            if self.proc.poll() is not None:
                # Туннели без основного никому не нужны: в socks никто не зайдёт.
                for side in self.sides:
                    self._stop_side(side)
                return (f"sing-box упал на старте (pid {self.proc.pid}): "
                        f"{_fatal_line(log_path, self.log_start[1])}")
            tun_idx = winnet.tun_index(paths.TUN_IP)
            if tun_idx is not None:
                break
        if tun_idx is None:
            self.stop()
            return "tun не поднялся за 30с"
        self.log(f"· фаза «tun»: {time.monotonic() - tun_at:.1f} с")
        self.log(f"→ tun: интерфейс {tun_idx}")
        self.own("tun", tun_idx)
        self._tun_hint = tun_idx
        try:
            with tunnels.LOCK:
                killguard.apply(tunnels.load(), tun_idx)
        except OSError as exc:
            self.log(f"!! системный kill-switch не обновлён: {exc}")
            return "Не удалось разрешить трафик через VPN-интерфейс"

        # Маршруты ставит сам sing-box через auto_route: в обход пиров
        # (route_exclude_address) — дробными префиксами, иначе половинками.
        # Добиваем половинки, только если его маршрутов на tun нет вовсе:
        # половинка поверх дробных снова накрыла бы пира, и пока Wi-Fi моргает,
        # SSH к нему получал бы RST от tun. Половинки записываем как своё в любом
        # случае: снимать их всё равно нам, иначе половина интернета останется
        # смотреть в мёртвый tun.
        for half in HALVES:
            self.own("net", half, tun_idx)
        cover_at = time.monotonic()
        cover = self._await_cover(tun_idx)
        self.log(f"· фаза «маршруты»: {time.monotonic() - cover_at:.1f} с")
        if self.cancel.is_set():
            return CANCELLED
        if cover:
            self.log(f"→ маршруты выставлены: {len(cover)} через tun")
        else:
            winnet.add_routes([(half, tun_idx, "0.0.0.0", 1) for half in HALVES])
            self.log("!! sing-box не поставил маршрутов на tun — ставлю половинки "
                     "сам, пиры держит только host-маршрут")
        # Первый запуск после старта службы бывал мёртвым: ни один туннель
        # не делал рукопожатия. Подозрение — host-маршрута к пиру к этому
        # моменту нет, и WireGuard уходит в tun петлёй. Сверяем и пишем в журнал.
        self.mend_peer_routes((up_idx, gw))

        names = self._corp_domains()
        if names and winnet.nrpt_set(names, paths.TUN_DNS):
            self.log(f"→ корп-домены спрашиваю только у DNS туннеля: {', '.join(names)}")
        elif names:
            self.log("!! правило NRPT не встало: несуществующие корп-имена "
                     "будут отвечать по 12 с")

        # Основной не поднялся — выход напрямую (с kill-switch — в block) сразу, не
        # дожидаясь сторожа: socks без процесса за ним отказывал бы каждому
        # соединению.
        if self.main and side_err[self.main.tid]:
            self.set_out(self.away())
        if self.cancel.is_set():
            return CANCELLED

        self._keep_awake(True)
        self.uplink = (up_idx, gw)
        self.log("→ работает")
        return ""

    def _await_cover(self, tun_idx):
        """Маршруты sing-box на tun (winnet.tun_cover), ждём до TUN_ROUTE_WAIT;
        [] — не поставил или включение отменили."""
        deadline = time.time() + TUN_ROUTE_WAIT
        while True:
            cover = winnet.tun_cover(tun_idx)
            if cover or time.time() >= deadline or self.cancel.wait(0.25):
                return cover

    def _fetch_real_ip(self):
        """Настоящий адрес провайдера, пока туннель не поднят, или ''.

        Утечкой считается совпадение с ним. Сравнивать с адресом сервера
        ненадёжно: он может выходить не тем адресом, на котором принимает
        соединения, и тогда рабочий туннель показывался бы как утечка.

        Сервисы REAL_IP_URLS спрашиваем разом, отдаём первый годный ответ.
        Ждём, пока ответят все: сколько ждать нас, решает start.
        """
        got = queue.Queue()

        def ask(url):
            try:
                with urllib.request.urlopen(url, timeout=REAL_IP_WAIT) as r:
                    ip = r.read().decode("ascii", "replace").strip()
            except Exception:
                ip = ""
            # Не адрес v4 — не гадаем: v6 и страница ошибки сюда не годятся.
            got.put(ip if ip and all(c in "0123456789." for c in ip) else "")

        for url in REAL_IP_URLS:
            threading.Thread(target=ask, args=(url,), daemon=True).start()
        for _ in REAL_IP_URLS:
            ip = got.get()
            if ip:
                return ip
        return ""

    def _save_real_ip(self, ip):
        if not ip:
            try:
                with open(paths.REAL_IP_FILE, encoding="utf-8") as fh:
                    if fh.read().strip():
                        return
            except OSError:
                pass
        try:
            with open(paths.REAL_IP_FILE, "w", encoding="utf-8") as fh:
                fh.write(ip)
        except OSError:
            pass

    def _peer_ips(self, tids=None):
        """Адреса пиров из собранных конфигов, имена резолвим сейчас, все разом.

        Пока DNS ещё системный: после подъёма туннеля он уйдёт внутрь, и имя
        сервера станет нерезолвимым ровно тогда, когда оно нужнее всего.
        Боковые — по основному конфигу, а не по self.sides: после перезапуска
        службы список пуст, а stop без журнала чистит именно по ним.
        tids — только эти туннели: включение не ждёт имени выключенного, его
        пира резолвит включение туннеля (_place_side).
        """
        out, hosts = [], []
        main_cfg = buildconfig.read_json(paths.CONFIG_JSON)
        for cfg_path in (paths.CONFIG_JSON,
                         *(buildconfig.side_json(tid)
                           for tid in buildconfig.side_ids(main_cfg)
                           if tids is None or tid in tids)):
            host = buildconfig.side_host(buildconfig.read_json(cfg_path))
            if not host:
                continue
            if all(c in "0123456789." for c in host):
                out.append(host)
            else:
                hosts.append(host)
        if hosts:
            with ThreadPoolExecutor(len(hosts)) as pool:
                out += [ip for ip in pool.map(winnet.resolve4, hosts) if ip]
        peers = {ip for ip in out if _is_peer_addr(ip)}
        junk = sorted(set(out) - peers)
        if junk:
            self.log(f"→ не адреса серверов, маршрут не ставлю: {', '.join(junk)}")
        return sorted(peers)

    @staticmethod
    def _corp_domains():
        """Домены, которые собранный конфиг отдаёт DNS туннелей."""
        return buildconfig.tunnel_domains(buildconfig.read_json(paths.CONFIG_JSON))

    # ---------------------------------------------------- боковые процессы

    def _start_side(self, side):
        """Запускает боковой процесс на его слоте с новым журналом и ждёт
        socks (_spawn). '' или ошибка."""
        link = self._link(side, side.slot)
        if not link:
            return f"в собранном конфиге нет связи с процессом {side.tag}"
        self._stop_side(side)
        side.logfile = self.open_log(side.log_prefix)
        side.log_start = (side.logfile.name, side.logfile.tell())
        side.proc, err = self._spawn(side, side.slot, link, side.logfile)
        if side.proc is None:
            self._stop_side(side)
        else:
            side.started = time.monotonic()
        return err

    @staticmethod
    def _link(side, slot):
        """Связь socks слота slot из собранного конфига, иначе None."""
        link = buildconfig.side_link(buildconfig.read_json(paths.CONFIG_JSON),
                                     side.tid, slot)
        return link if link and link.get("port") else None

    def link_of(self, side):
        """Связь входа, на котором сейчас работает процесс side, иначе None."""
        return self._link(side, side.slot)

    def _spawn(self, side, slot, link, logfile):
        """Процесс туннеля side на слоте slot (связь link) с выводом в logfile:
        (процесс, '') или (упавший процесс или None, ошибка); не открыл socks
        за SIDE_WAIT — погашен, None.

        Ждём именно socks, а не просто живой процесс: основной отдаёт трафик
        на этот порт, и до его открытия первые запросы получили бы отказ.
        """
        cfg_path = buildconfig.side_json(side.tid)
        if slot:
            # Сборка пишет конфиг первого слота; другой — тот же с его связью.
            cfg = buildconfig.read_json(cfg_path)
            if not cfg.get("inbounds"):
                return None, f"конфиг процесса «{side.title}» не прочитать"
            cfg_path = buildconfig.side_json(side.tid, slot)
            try:
                buildconfig.write_json(cfg_path, buildconfig.slot_config(cfg, link))
            except OSError as exc:
                return None, f"конфиг процесса «{side.title}» не записать: {exc}"
        self.log(f"→ запускаю процесс «{side.title}», журнал: {logfile.name}")
        start = logfile.tell()
        proc = subprocess.Popen(
            [paths.SINGBOX, "run", "-c", cfg_path, "--disable-color"],
            cwd=paths.BIN,
            stdout=logfile, stderr=subprocess.STDOUT,
            creationflags=_NO_WINDOW,
        )
        deadline = time.time() + SIDE_WAIT
        while time.time() < deadline:
            if proc.poll() is not None:
                return proc, (f"процесс «{side.title}» упал на старте "
                              f"(pid {proc.pid}): {_fatal_line(logfile.name, start)}")
            if _port_open(link["port"]):
                return proc, ""
            time.sleep(0.25)
        _end(proc)
        return None, (f"процесс «{side.title}» не открыл socks за {SIDE_WAIT}с "
                      f"(pid {proc.pid})")

    def side_with_key(self, key):
        """id работающего бокового процесса с приватным ключом key, иначе None.

        Второй процесс с тем же ключом увёл бы у него сервер: WireGuard
        отвечает туда, откуда пришёл последний пакет, и живой туннель молчал бы
        до своего следующего пакета.
        """
        if self.uplink is None or not key:
            return None
        for side in self.sides:
            if not side.alive():
                continue
            eps = buildconfig.read_json(buildconfig.side_json(side.tid)).get("endpoints")
            if eps and eps[0].get("private_key") == key:
                return side.tid
        return None

    @contextlib.contextmanager
    def trial(self, tid, conf):
        """Временный sing-box с одним конфигом conf туннеля tid — проверить
        его, не трогая основной процесс, tun и боковые. Отдаёт (связь, '')
        — http-вход с логином на loopback (форма buildconfig.new_link), или
        (None, короткая причина); подробности — в журнал службы, причину
        читает любой.

        При поднятом VPN к пиру — временный host-маршрут через аплинк, как
        у боковых: без автоопределения интерфейса пакеты ушли бы в tun. Снимается
        только свой и последней из проверок с тем же пиром: уже стоявший
        и взятый тем временем в журнал владения — остаются. В журнал владения сам не пишет: mend_peer_routes ставил бы
        снятый заново, а забытый host-маршрут к серверу VPN через свой же
        шлюз безвреден. Собранный json — с ключом, удаляется на выходе.
        """
        tag = buildconfig.ep_tag(tid)
        try:
            ep = buildconfig.endpoint(conf, tag, 1280, self.log,
                                      net_dns=self._net_dns())
        except SystemExit as exc:
            self.log(f"!! проверка [{tag}]: {exc}")
            yield None, "конфиг не собирается"
            return
        with self._trial_run(
                tid, f"проверка [{tag}]",
                lambda link: buildconfig.trial_config(ep, link),
                ep["peers"][0]["address"]) as got:
            yield got

    @contextlib.contextmanager
    def trial_vless(self, tid, profile):
        tag = buildconfig.ep_tag(tid)
        try:
            peer = buildconfig.peer_host(proxy.fields(profile)["server"], tag,
                                         self.log, self._net_dns())
        except SystemExit as exc:
            self.log(f"!! проверка [{tag}]: {exc}")
            yield None, "сервер не резолвится"
            return
        with self._trial_run(
                tid, f"проверка [{tag}]",
                lambda link: buildconfig.side_config_vless(profile, link,
                                                           server=peer),
                peer) as got:
            yield got

    def check_proxies(self, profiles):
        working = []
        tid = "proxy-" + buildconfig.new_link()["username"]
        for start in range(0, len(profiles), PROXY_CHECK_WORKERS):
            batch = profiles[start:start + PROXY_CHECK_WORKERS]
            links = []

            def config(first):
                links.append(first)
                ports = {first["port"]}
                while len(links) < len(batch):
                    link = buildconfig.new_link()
                    if link["port"] not in ports:
                        links.append(link)
                        ports.add(link["port"])
                return buildconfig.proxy_check_config(batch, links)

            with self._trial_run(tid, "проверка прокси", config) as (link, error):
                if link is None:
                    raise ValueError(error)
                with ThreadPoolExecutor(max_workers=PROXY_CHECK_WORKERS) as pool:
                    futures = {pool.submit(probe.proxy_works, entry): profile
                               for profile, entry in zip(batch, links)}
                    for fut in as_completed(futures):
                        try:
                            ok = fut.result()
                        except Exception as exc:
                            self.log(f"!! проверка прокси [{futures[fut].get('name', '')}]: {exc}")
                            ok = False
                        if ok:
                            working.append(futures[fut])
            self.log(f"→ проверено прокси: {start + len(batch)}/{len(profiles)}, рабочих: {len(working)}")
        return working

    @contextlib.contextmanager
    def _trial_run(self, tid, label, config, peer=""):
        if not os.path.isfile(paths.SINGBOX):
            yield None, "нет sing-box — переустановите приложение"
            return
        link = buildconfig.new_link()
        path = os.path.join(paths.RUN, f"{TRIAL_PREFIX}-{tid}.json")
        uplink, route, proc, logfile = self.uplink, None, None, None
        got = None, "sing-box не запустился"
        try:
            try:
                paths.ensure_dirs()
                buildconfig.write_json(path, config(link))
                if peer:
                    route = self._trial_route_up(peer, uplink)
                logfile = self.open_log(f"{TRIAL_PREFIX}-{tid}")
                start = logfile.tell()
                with self._trials_lock:
                    proc = subprocess.Popen(
                        [paths.SINGBOX, "run", "-c", path, "--disable-color"],
                        cwd=paths.BIN, stdout=logfile, stderr=subprocess.STDOUT,
                        creationflags=_NO_WINDOW)
                    self._trials.add(proc.pid)
                deadline = time.time() + SIDE_WAIT
                while proc.poll() is None and time.time() < deadline:
                    if _port_open(link["port"]):
                        got = link, ""
                        break
                    time.sleep(0.25)
                else:
                    self.log(f"!! {label}: sing-box не открыл вход "
                             f"(pid {proc.pid}): {_fatal_line(logfile.name, start)}")
            except OSError as exc:
                self.log(f"!! {label}: {exc}")
            yield got
        finally:
            _end(proc)
            if proc is not None:
                with self._trials_lock:
                    self._trials.discard(proc.pid)
            if logfile is not None:
                logfile.close()
            try:
                os.remove(path)
            except OSError:
                pass
            if route:
                self._trial_route_down(route)

    def _trial_route_up(self, peer, uplink):
        """Пир, чей host-маршрут теперь держит эта проверка, или None: VPN
        выключен, пир не IPv4 или маршрут чужой. Поставленный соседней
        проверкой — тоже свой: счётчик в _trial_routes."""
        with self._trial_routes_lock:
            if peer in self._trial_routes:
                self._trial_routes[peer][0] += 1
                return peer
            if (not uplink or not all(c in "0123456789." for c in peer)
                    or winnet.routes_for(f"{peer}/32")):
                return None
            winnet.add_routes([(f"{peer}/32", uplink[0], uplink[1], 1)])
            self._trial_routes[peer] = [1, uplink[1]]
            return peer

    def _trial_route_down(self, peer):
        """Отпускает маршрут _trial_route_up; последняя проверка снимает его,
        если его тем временем не взяли в журнал владения."""
        with self._trial_routes_lock:
            held = self._trial_routes[peer]
            held[0] -= 1
            if held[0]:
                return
            del self._trial_routes[peer]
            if peer not in self._peers_owned():
                self.del_host_ours(peer, want_gw=held[1])

    def _report_side(self, side, err):
        if err:
            what = ("выход напрямую" if side is self.main
                    else f"туннель «{side.title}» недоступен")
            self.log(f"!! {err} — {what}, интернет работает")

    def _stop_side(self, side):
        """Гасит один боковой процесс и закрывает его журнал."""
        _end(side.proc)
        side.proc = None
        if side.logfile is not None:
            try:
                side.logfile.close()
            except OSError:
                pass
            side.logfile = None
        side.log_start = None

    def restart_side(self, side):
        """Перезапускает один боковой процесс. '' или текст ошибки.

        Живой — без разрыва (_swap_slot): новый процесс на свободном слоте,
        via-<id> на него, стоп старого; не вышло — старый работает дальше.
        Лежащий — заново на своём слоте: его via-<id> уже туда смотрит.

        tun, маршруты и второй туннель не трогаем: интернет на это время не
        падает. Пира заново не резолвим: DNS сейчас туннельный, а не сети, и
        7 октября в офисе отдал корп-имя внешним адресом вместо внутреннего —
        корп час перезапускался вхолостую. Адрес, взятый при включении у DNS
        самой сети, верен, пока сеть та же; сменилась — переподключает сторож.
        Выход наружу не переключает: на личный его возвращает тот, кто проверил,
        что туннель снова везёт.
        """
        if self.uplink is None:
            return "туннель не поднят"
        err = self._swap_slot(side) if side.alive() else self._start_side(side)
        if not err:
            self.log(f"→ процесс «{side.title}» перезапущен")
        return err

    def _swap_slot(self, side):
        """Живой боковой side — на новый процесс на свободном слоте. '' или ошибка.

        Журнал — тот же открытый файл: с двумя дескрипторами одного файла
        процессы писали бы каждый со своего места и затирали друг друга, а сторож
        читает его дальше с прежнего log_start.
        """
        slot = (side.slot + 1) % buildconfig.SLOTS
        link = self._link(side, slot)
        if not link:
            return f"в собранном конфиге нет связи с процессом {side.tag}"
        proc, err = self._spawn(side, slot, link, side.logfile)
        if not err and not self._select(buildconfig.via_tag(side.tid),
                                        buildconfig.socks_tag(side.tid, slot)):
            err = f"на новый процесс «{side.title}» не переключиться"
        if err:
            _end(proc)
            return err
        _end(side.proc)
        side.proc, side.slot, side.started = proc, slot, time.monotonic()
        return ""

    def live_plan(self):
        """Сборка правки для reload_sides или None, если на лету её не
        применить (причины — там). Ничего не трогает: по нему служба
        спрашивает человека до полного перезапуска."""
        if self.uplink is None or self.proc is None or self.proc.poll() is not None:
            return None
        running = buildconfig.read_json(paths.CONFIG_JSON)
        links = buildconfig.links_of(running)
        try:
            data, confs = buildconfig.sources()
            # Имена пиров не резолвим: в основном конфиге адресов пиров нет,
            # а резолвить всех заново незачем — только сменившихся, ниже.
            config, sides, sets, built, _ = buildconfig.assemble(
                data, confs, self.log, links, _api_link(running), resolve=False,
                dns=buildconfig.tunnel_dns(running),
                peers=buildconfig.tun_excludes(running))
        except SystemExit:
            return None
        if _fixed(config) != _fixed(running):
            return None
        return running, data, confs, config, sides, sets, built

    def reload_sides(self, plan=None):
        """Правка конфигов на поднятом VPN без падения tun. [(процесс, ошибка
        или '')] затронутых боковых или None, если без полного перезапуска не
        обойтись. plan — готовый live_plan, без него собирается здесь.
        Сменились rule-set — ответ после того, как sing-box их принял (_write_sets),
        а кеш DNS и соединения по старым правилам сброшены (_drop_stale).

        На лету: смена .conf (перезапуск одного бокового), вкл/выкл туннеля
        «по списку», списки и смена основного — файлы rule-set, NRPT и выбор
        selector out. Удалённый и вернувшийся .conf — тоже: туннель
        без конфига остаётся в основном заглушкой (assemble, dns).
        Полный нужен, когда новая сборка меняет сам основной
        конфиг: новый туннель или первый .conf туннеля, собранного без
        него (новый socks), адрес DNS туннеля (у выключенного — при его включении:
        его DNS, которого не было, assemble на лету не кладёт), SB_TUN_MTU
        (MTU tun — постоянный TUN_MTU, не от туннелей; v6-адрес у tun тоже
        постоянный, выход без v6 — rule-set no-v6), — или rule-set не
        записать, или sing-box их не принял.
        Сменившийся боковой перезапускается без разрыва (restart_side), основной
        тоже: выход наружу на это время напрямую не уходит.

        Порядок: включённый — старт бокового и socks до rule-set, иначе первые
        соединения получили бы отказ; выключенный — пустой rule-set до остановки.

        Уровень журнала полного не требует: боковые перезапускаются с ним сразу,
        основной возьмёт его на следующем включении — ради журнала tun не роняем.
        """
        plan = plan or self.live_plan()
        if plan is None:
            return None
        running, data, confs, config, sides, sets, built = plan
        stamps = {tid: _conf_stamp(path) for tid, path in confs.items()}
        main = tunnels.main_tunnel(data)
        self.profile = main["active"] if main else ""
        done, have, order = [], {s.tid: s for s in self.sides}, []
        for tid, title in built:
            side = have.pop(tid, None)
            if side is None:
                side = Side(tid, title)
                done.append((side, self._enable_side(side, sides[tid],
                                                     stamps.get(tid))))
                order.append(side)
                continue
            # Имя туннеля идёт за его .conf: без этого журнал до перезапуска
            # службы звал процесс по прежнему конфигу.
            side.title = title
            if stamps.get(tid) != side.source:
                done.append((side, self._swap_side(side, sides[tid],
                                                   stamps.get(tid))))
            else:
                cfg = buildconfig.read_json(buildconfig.side_json(tid))
                if cfg.get("log") != sides[tid].get("log"):
                    done.append((side, self._relog_side(side, cfg,
                                                        sides[tid].get("log"))))
            order.append(side)
        self.sides = order
        names = self._corp_domains()
        before = self._write_sets(sets)
        if before is None:
            return None
        self._renew_nrpt(names)
        # Выход — до остановки: прежний основной мог стать выключенным «по списку».
        self._switch_main(buildconfig.main_id(config), {**config, "log": running.get("log")})
        for side in have.values():
            self._stop_side(side)
            self.log(f"→ туннель «{side.title}» выключен — его процесс остановлен")
            done.append((side, ""))
        # Туннель без .conf остался в основном заглушкой (assemble): в его
        # боковых — ключ удалённого конфига, а side_ids их ещё отдаёт.
        for tid in buildconfig.side_ids(config):
            if tid not in sides:
                buildconfig.drop_side(tid)
        if before:
            self._drop_stale(before, sets)
        return done

    def _enable_side(self, side, cfg, stamp):
        """Боковой включённого туннеля: пир, маршрут, конфиг, старт с ожиданием
        socks. '' или ошибка; не поднялся — его поднимет сторож, как на включении."""
        err = self._place_side(side, cfg, stamp)
        if err:
            return err
        self.log(f"→ туннель «{side.title}» включён — запускаю его процесс")
        return self._start_side(side)

    def _write_sets(self, sets):
        """Пишет сменившиеся rule-set и ждёт, примет ли их sing-box. {тег:
        прежнее содержимое} записанных или None — не записались или отвергнуты.

        Отказ sing-box — только в его журнале, а процесс молча держит старые
        правила. Правка ждёт до RULE_SET_WAIT (решение 14.10.2026): фоновая
        проверка отдавала «Сохранено», пока действовали старые правила."""
        before = {tag: buildconfig.read_json(buildconfig.rule_set_json(tag)) for tag in sets}
        changed = [tag for tag, rs in sets.items()
                   if json.loads(json.dumps(rs)) != before[tag]]
        if not changed:
            return {}
        log_path = self.log_start[0] if self.log_start else ""
        try:
            at = os.path.getsize(log_path) if log_path else 0
        except OSError:
            at = 0
        try:
            for tag in changed:
                buildconfig.write_json(buildconfig.rule_set_json(tag), sets[tag])
        except OSError as exc:
            self.log(f"!! rule-set не записать: {exc}")
            return None
        self.log(f"→ правила туннелей на лету: {', '.join(changed)}")
        bad = self._await_sets(log_path, at, changed)
        for line in bad:
            self.log(f"!! sing-box не принял rule-set: {line.strip()}")
        return None if bad else {tag: before[tag] for tag in changed}

    @staticmethod
    def _await_sets(log_path, at, changed):
        """Строки отказа перечитать changed в журнале основного с места at:
        первая — сразу, нет их — [] по истечении RULE_SET_WAIT."""
        deadline = time.monotonic() + RULE_SET_WAIT
        while True:
            bad = [line for line in _tail(log_path, at)
                   if "reload rule-set" in line and any(tag in line for tag in changed)]
            if bad or time.monotonic() >= deadline:
                return bad
            time.sleep(RULE_SET_POLL)

    def _drop_stale(self, before, sets):
        """После принятых rule-set before → sets: открытое соединение sing-box ведёт
        по старым правилам до закрытия, а ответ в кеше DNS — от прежнего сервера.
        Кеши Windows и sing-box сбрасываем; закрываем соединения, чьи имя, адрес
        или программа есть среди сменившихся записей (с запасом: исключение
        тоже запись), — приложение откроет их заново уже по новым. Остальные
        не трогаем: правка списка не должна рвать чужой SSH или звонок."""
        winnet.flush_dns()
        entries = set()
        for tag, old in before.items():
            entries |= _set_entries(old) ^ _set_entries(sets[tag])
        try:
            self._clash("/cache/dns/flush", "POST")
        except (OSError, ValueError) as exc:
            self.log(f"!! кеш DNS sing-box не сбросить: {exc}")
        try:
            conns = self._clash("/connections").get("connections") or []
            stale = [c["id"] for c in conns
                     if _conn_hit(c.get("metadata") or {}, entries)]
            for cid in stale:
                self._clash(f"/connections/{urllib.parse.quote(str(cid))}", "DELETE")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.log(f"!! соединения по старым правилам не закрыть: {exc}")
            return
        if stale:
            self.log(f"→ закрыл соединений по старым правилам: {len(stale)}")

    def _renew_nrpt(self, before):
        """Правило NRPT — по доменам теперь, если они сменились с before."""
        names = self._corp_domains()
        if names == before:
            return
        if not names:
            winnet.nrpt_clear()
            self.log("→ правило NRPT снято: доменов туннелей нет")
        elif winnet.nrpt_set(names, paths.TUN_DNS):
            self.log(f"→ корп-домены спрашиваю только у DNS туннеля: {', '.join(names)}")
        else:
            self.log("!! правило NRPT не встало: несуществующие корп-имена "
                     "будут отвечать по 12 с")

    def _switch_main(self, new, config):
        """Основной сменился — selector out на его socks (или away(), основного
        нет или его процесс лежит), а config.json — с новым default: по нему
        main_id находят основной пробер и следующая правка. Процесс
        конфиг не перечитывает, а всё, кроме default и журнала, в нём то же."""
        if new == self.main_id:
            return
        self.main_id = new
        main = self.main
        tag = buildconfig.via_tag(new) if main and main.alive() else self.away()
        self.log(f"→ основной туннель: {main.title if main else 'нет, остальное напрямую'}")
        self.set_out(tag)
        try:
            buildconfig.write_json(paths.CONFIG_JSON, config)
        except OSError as exc:
            self.log(f"!! config.json не записать: {exc}")

    def _relog_side(self, side, cfg, log_cfg):
        """Боковой процесс на новый уровень журнала: его работающий конфиг cfg,
        сменена только секция log. Пира заново не резолвим — см. restart_side."""
        if not cfg.get("endpoints"):
            return f"конфиг процесса «{side.title}» не прочитать"
        try:
            buildconfig.write_json(buildconfig.side_json(side.tid),
                                   {**cfg, "log": log_cfg})
        except OSError as exc:
            return f"конфиг процесса «{side.title}» не записать: {exc}"
        self.log(f"→ сменился уровень журнала — перезапускаю процесс «{side.title}»")
        return self.restart_side(side)

    def _swap_side(self, side, cfg, stamp):
        """Боковой процесс на новый конфиг cfg (пир ещё именем) из .conf с меткой
        stamp. '' или ошибка; не записался конфиг или не поднялся новый процесс при
        живом старом — старый работает дальше, а метка прежняя — следующая правка
        попробует снова."""
        before = side.source
        path = buildconfig.side_json(side.tid)
        previous = buildconfig.read_json(path)
        err = self._place_side(side, cfg, stamp)
        if err:
            return err
        self.log(f"→ сменился конфиг «{side.title}» — перезапускаю только его процесс")
        err = self.restart_side(side)
        if err and side.alive():
            if previous:
                try:
                    buildconfig.write_json(path, previous)
                except OSError as exc:
                    self.log(f"!! прежний конфиг «{side.title}» не вернуть: {exc}")
            side.source = before
        return err

    def _place_side(self, side, cfg, stamp):
        """Конфиг бокового на диск до старта: пир резолвлен, host-маршрут к нему
        стоит, метка stamp записана. '' или ошибка."""
        host = buildconfig.side_host(cfg)
        if not host:
            return f"«{side.title}»: в конфиге нет адреса сервера"
        try:
            # Через DNS сети, как на включении: системный сейчас туннельный.
            ip = buildconfig.peer_host(host, side.tag, self.log, self._net_dns())
        except SystemExit as exc:
            return f"«{side.title}»: {exc}"
        if not buildconfig.set_side_host(cfg, ip):
            return f"«{side.title}»: адрес сервера в конфиг не записать"
        up_idx, gw = self.uplink
        if _is_peer_addr(ip) and ip not in self._peers_owned():
            # Мимо туннеля до старта процесса — иначе его пакеты к пиру уйдут
            # в tun петлёй.
            self.own("host", ip, gw, up_idx)
            winnet.add_routes([(f"{ip}/32", up_idx, gw, 1)])
            self.log(f"→ пир «{side.title}» {ip} пойдёт мимо туннеля")
        try:
            buildconfig.write_json(buildconfig.side_json(side.tid), cfg)
        except OSError as exc:
            return f"конфиг процесса «{side.title}» не записать: {exc}"
        # На диске уже новый: не поднимется — сторож поднимет его из этого файла.
        side.source = stamp
        return ""

    def _net_dns(self):
        """Порт DNS-входа работающего основного процесса (buildconfig.PEER_DNS_IN),
        иначе None: VPN не поднят, и системный DNS — сам DNS сети."""
        if self.uplink is None or self.proc is None or self.proc.poll() is not None:
            return None
        return buildconfig.peer_dns_port(buildconfig.read_json(paths.CONFIG_JSON))

    def _peers_owned(self):
        """Адреса пиров, host-маршруты к которым мы уже ставили."""
        return {parts[1] for parts in self.owned_lines()
                if parts[0] == "host" and len(parts) > 1}

    def mend_peer_routes(self, uplink=None):
        """Ставит заново пропавшие host-маршруты к пирам. Список их адресов.

        Пиров берём из журнала своего: там и включение, и перезапуск туннеля
        со сменившимся адресом.
        """
        uplink = uplink or self.uplink
        if uplink is None:
            return []
        up_idx, gw = uplink
        owned = {parts[1] for parts in self.owned_lines()
                 if parts[0] == "host" and len(parts) >= 4
                 and parts[2] == gw and parts[3] == str(up_idx)}
        junk = sorted(ip for ip in owned if not _is_peer_addr(ip))
        for ip in junk:
            self.log(f"→ {ip} в журнале — не адрес сервера, маршрут убираю")
            self.del_host_ours(ip, gw)
        lost = []
        for ip in sorted(owned - set(junk)):
            if not any(r.get("NextHop") == gw
                       and str(r.get("InterfaceIndex")) == str(up_idx)
                       for r in winnet.routes_for(f"{ip}/32")):
                lost.append(ip)
        for ip in lost:
            self.log(f"!! маршрут к пиру {ip} пропал — ставлю заново")
        winnet.add_routes([(f"{ip}/32", up_idx, gw, 1) for ip in lost])
        return lost

    # ----------------------------------------------------- выход наружу

    def _clash(self, path, method="GET", body=None, timeout=5):
        """Запрос к clash_api основного процесса; ответ — разобранный JSON.

        Прокси обходим явно: urllib берёт системный прокси Windows, и запрос
        на 127.0.0.1 ушёл бы к нему. Ошибки — OSError (HTTPError тоже он).
        """
        api = buildconfig.api_of(buildconfig.read_json(paths.CONFIG_JSON))
        if api is None:
            raise OSError("в конфиге нет clash_api")
        addr, secret = api
        req = urllib.request.Request(
            f"http://{addr}{path}", method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {secret}",
                     "Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read()
        return json.loads(data) if data else {}

    def set_out(self, tag, deadline=None):
        """Переключает выход наружу на tag без перезапуска. True — вышло."""
        if not self._select(buildconfig.OUT_TAG, tag, deadline=deadline):
            return False
        self.log(f"→ выход наружу: {tag}")
        return True

    def _select(self, group, tag, deadline=None):
        """Выбор selector group — tag через clash_api. True — вышло."""
        timeout = 5
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout <= 0:
                return False
        try:
            self._clash(f"/proxies/{group}", "PUT", {"name": tag},
                        timeout=timeout)
        except (OSError, ValueError) as exc:
            self.log(f"!! {group} на {tag} не переключить: {exc}")
            return False
        return True

    def out_now(self, deadline=None):
        """Текущий выход наружу или '', если основной процесс не ответил."""
        timeout = 5
        if deadline is not None:
            timeout = min(timeout, deadline - time.monotonic())
            if timeout <= 0:
                return ""
        try:
            return self._clash(f"/proxies/{buildconfig.OUT_TAG}",
                               timeout=timeout).get("now", "")
        except (OSError, ValueError):
            return ""

    def delay(self, tag, timeout_ms=3000, deadline=None):
        """Задержка до DELAY_URL (иначе до DELAY_FALLBACK_URL) через выход tag
        в мс; None — не дошло ни до одного. Один недоступный адрес не делает
        вердикт «сервер не отвечает»: туннель мог везти остальное."""
        def check(url):
            limit = timeout_ms
            wait = limit / 1000 + 2
            if deadline is not None:
                left = deadline - time.monotonic()
                if left < 0.001:
                    return None
                limit = min(limit, max(1, int(left * 1000)))
                wait = min(wait, left)
            query = urllib.parse.urlencode({"url": url, "timeout": limit})
            try:
                reply = self._clash(
                    f"/proxies/{urllib.parse.quote(tag)}/delay?{query}",
                    timeout=wait)
            except (OSError, ValueError):
                return None
            ms = reply.get("delay")
            if isinstance(ms, int) and ms > 0:
                return ms
            return None

        return probe._race((DELAY_URL, DELAY_FALLBACK_URL), check) or None

    def _keep_awake(self, on):
        try:
            flags = _ES_CONTINUOUS | (_ES_SYSTEM_REQUIRED if on else 0)
            ctypes.windll.kernel32.SetThreadExecutionState(flags)
        except Exception:
            pass

    # --------------------------------------------------------------- стоп

    def leftovers(self):
        """Есть ли следы прошлого запуска: журнал, живой процесс или наш tun."""
        if sysproxy.mark():
            return True
        if os.path.exists(paths.OWNED_FILE) and os.path.getsize(paths.OWNED_FILE):
            return True
        if self._strays():
            return True
        if winnet.tun_index(paths.TUN_IP) is not None:
            return True
        return winnet.v6_blocked()

    def stop(self):
        """Снимает процесс и всё, что мы навесили на систему.

        Каждый шаг независим и переживает падение предыдущего: stop зовут
        именно тогда, когда всё уже сломано, и он обязан доводить уборку
        до конца.
        """
        self.uplink = None
        if self.proxy or sysproxy.mark():
            try:
                if sysproxy.restore():
                    self.log("→ системный прокси снят")
            except OSError as exc:
                self.log(f"!! системный прокси не снять: {exc}")
        self.proxy = ""
        self._keep_awake(False)

        # Индекс tun поднимаем из журнала до того, как начнём его разбирать:
        # дальше уборка спрашивает «наш ли этот маршрут» уже без журнала.
        if self._tun_hint is None:
            self._tun_hint = self._our_tun_index()

        # 1. Процессы. Сначала свои, потом любой оставшийся от прошлых запусков.
        _end(self.proc)
        self.proc = None
        for side in self.sides:
            self._stop_side(side)
        self._kill_strays()

        if self.logfile is not None:
            try:
                self.logfile.close()
            except OSError:
                pass
            self.logfile = None
        self.log_start = None

        # 2. Маршруты — по журналу, в порядке, обратном постановке. Там
        # записано ровно то, что навесили мы, включая пиров прошлого профиля.
        lines = self.owned_lines()
        if lines:
            for parts in reversed(lines):
                kind = parts[0]
                if kind == "host" and len(parts) >= 3:
                    self.del_host_ours(parts[1], parts[2])
                elif kind == "net" and len(parts) >= 2:
                    self.del_net_ours(parts[1])
            # Журнал убираем только после полного прохода: если stop прервут
            # на середине, следующий запуск увидит его и доуберёт остальное.
            try:
                os.remove(paths.OWNED_FILE)
            except OSError:
                pass
        else:
            self.log("→ журнала нет — чищу по конфигу, что найду")
            for ip in self._peer_ips():
                self.del_host_ours(ip)

        # 3. Обе половинки — ещё раз, уже без журнала. sing-box ставит их сам
        # через auto_route, и после жёсткого падения они остаются висеть.
        for half in HALVES:
            self.del_net_ours(half)

        # 4. Всё, что ещё висит на нашем tun: дробные префиксы sing-box в обход
        # пиров (в журнал их не пишем) и всё, что он прописал помимо половинок.
        tun_idx = winnet.tun_index(paths.TUN_IP)
        if tun_idx is not None:
            for prefix in winnet.routes_on_interface(tun_idx):
                if prefix not in ("0.0.0.0/0",):
                    winnet.del_route(prefix, tun_idx)
                    self.log(f"→ убран остаточный маршрут {prefix}")

        # 5. IPv6 — на случай, если прошлый запуск убили жёстко.
        # Правило NRPT смотрит на DNS туннеля, которого после стопа нет:
        # оставшись, оно сломало бы корп-домены без туннеля совсем.
        # 6. Кеш резолвера: в нём осели ответы корп-DNS, недоступного без
        # туннеля, и без сброса корп-домены висят ещё несколько минут.
        jobs = [threading.Thread(target=job, daemon=True)
                for job in (winnet.v6_unblock, winnet.nrpt_clear,
                            winnet.flush_dns)]
        for job in jobs:
            job.start()
        for job in jobs:
            job.join()

        self._verify_clean()
        # Индекс переиспользуется системой — держать его до следующего запуска
        # значит однажды принять за свой чужой интерфейс с тем же номером.
        self._tun_hint = None

    def _strays(self):
        """PID-ы sing-box из нашей папки, кроме идущих проверок (trial)."""
        with self._trials_lock:
            return [pid for pid in winnet.pids_of(paths.SINGBOX)
                    if pid not in self._trials]

    def _kill_strays(self):
        """Добивает sing-box из нашей папки, оставшийся от прошлых запусков.

        Сразу /F: без окна просьбу закрыться sing-box не получает, и taskkill
        без /F только отвечал отказом, а уборка ждала его 10 с впустую.
        """
        pids = self._strays()
        if not pids:
            return
        for pid in pids:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           capture_output=True, creationflags=_NO_WINDOW)
        for _ in range(10):
            time.sleep(0.5)
            pids = self._strays()
            if not pids:
                self.log("→ sing-box остановлен")
                return
        self.log(f"!! sing-box не умер даже принудительно: pid {pids}")
        self.log("   маршруты всё равно уберу, но процесс придётся снять вручную")

    def _verify_clean(self):
        """Проверяем, что вышли в чистое состояние, а не отчитались вслепую.

        Ругаемся только на свои остатки: чужие половинки при поднятом соседнем
        туннеле — норма, и пугать ими незачем.
        """
        stuck = []
        for half in HALVES:
            for r in winnet.routes_for(half):
                if self.is_ours(r.get("InterfaceIndex")):
                    stuck.append(f"{half}({r.get('InterfaceIndex')})")
        # tun пережил уборку — на нём могли остаться дробные префиксы sing-box.
        tun_idx = winnet.tun_index(paths.TUN_IP)
        if tun_idx is not None:
            stuck += [f"{p}({tun_idx})" for p in winnet.tun_cover(tun_idx)
                      if p not in (*HALVES, "0.0.0.0/0")]
        if stuck:
            self.log(f"!! наши маршруты через tun на месте: {' '.join(stuck)}")
            self.log("   снять вручную: Remove-NetRoute -DestinationPrefix <префикс>")
            return
        _, gw = winnet.default_route()
        if gw:
            self.log(f"→ готово, сеть вернулась в исходное состояние (шлюз {gw})")
        else:
            self.log("!! маршрут по умолчанию отсутствует — сеть не поднята?")



def _conf_stamp(path):
    """(путь, mtime_ns, размер) .conf или None: сменился файл или выбран
    другой — метка другая."""
    if not path:
        return None
    if isinstance(path, dict):
        return path.get("id"), path.get("fingerprint")
    try:
        st = os.stat(path)
    except OSError:
        return None
    return path, st.st_mtime_ns, st.st_size


def _stamps():
    """{id: метка активного .conf} включённых туннелей по tunnels.json;
    испорчен — пусто."""
    try:
        data = tunnels.load()
    except ValueError:
        return {}
    return {t["id"]: _conf_stamp(tunnels.active_conf(t))
            for t in data["tunnels"] if t["enabled"]}


def _fixed(main_cfg):
    """Основной конфиг без того, что меняется на лету: журнала и выбора
    selector out. Сравнение после json: собранный и прочитанный с диска равны."""
    cfg = json.loads(json.dumps({**main_cfg, "log": None}))
    for ob in cfg.get("outbounds", []):
        if ob.get("tag") == buildconfig.OUT_TAG:
            ob["default"] = None
    return cfg


def _tail(path, at):
    """Строки файла после смещения at; нет файла — []."""
    try:
        with open(path, "rb") as fh:
            fh.seek(at)
            return fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


# Записи rule-set, по которым открытое соединение сверяется с правкой (_drop_stale):
# других полей buildconfig в rule-set не пишет.
_ENTRY_KEYS = ("ip_cidr", "domain_suffix", "process_path_regex")


def _set_entries(rs):
    """{(поле, запись)} rule-set rs со всех правил, исключения (invert) тоже."""
    out, rules = set(), list(rs.get("rules") or [])
    while rules:
        rule = rules.pop()
        rules += rule.get("rules") or []
        out |= {(key, v) for key in _ENTRY_KEYS for v in rule.get(key) or []}
    return out


def _conn_hit(meta, entries):
    """Соединение clash_api (metadata) подпадает под одну из entries — по имени
    (domain_suffix, как в sing-box: «x.su» — сам и поддомены, «.x.su» — только
    поддомены), адресу назначения или пути программы. Непонятная регулярка —
    подпадает: лишний обрыв лучше правила, которое не действует."""
    host = (meta.get("host") or "").lower().rstrip(".")
    path = meta.get("processPath") or ""
    try:
        ip = ipaddress.ip_address(meta.get("destinationIP") or "")
    except ValueError:
        ip = None
    for key, value in entries:
        if key == "domain_suffix" and host:
            value = value.lower()
            if host.endswith(value) if value.startswith(".") else (
                    host == value or host.endswith("." + value)):
                return True
        elif key == "ip_cidr" and ip is not None:
            try:
                if ip in ipaddress.ip_network(value, strict=False):
                    return True
            except (ValueError, TypeError):
                continue
        elif key == "process_path_regex" and path:
            try:
                if re.search(value, path):
                    return True
            except re.error:
                return True
    return False


def _api_link(main_cfg):
    """clash_api собранного конфига в форме buildconfig.new_api, иначе None."""
    api = buildconfig.api_of(main_cfg)
    if api is None:
        return None
    addr, secret = api
    port = addr.rpartition(":")[2]
    return ({"port": int(port), "secret": secret,
             "dns": buildconfig.peer_dns_port(main_cfg)}
            if port.isdigit() else None)


def _port_open(port):
    """Принимает ли кто-то TCP на этом порту loopback."""
    return sysproxy.port_open(port)


def _end(proc):
    """Гасит наш процесс sing-box: по-хорошему, потом принудительно."""
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        # Дожидаемся смерти: новый боковой процесс займёт тот же порт socks.
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def _check_config(cfg_path):
    """sing-box check одного конфига: '' или текст ошибки для окна и трея."""
    try:
        check = subprocess.run(
            [paths.SINGBOX, "check", "-c", cfg_path],
            capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=CHECK_WAIT, creationflags=_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return f"sing-box check не ответил за {CHECK_WAIT}с"
    if check.returncode != 0:
        return (f"конфиг {os.path.basename(cfg_path)} не прошёл "
                f"проверку: {(check.stderr or '').strip()}")
    return ""


def _fatal_line(log_path, start=0):
    """Причина падения sing-box из его лога — одной строкой, для окна и трея.

    Раньше в статус уходил только путь к логу: человек видел «упал, смотри
    vpn-<дата>.log», а сам лог в ProgramData из-под обычного пользователя
    ещё и не открыть.
    """
    try:
        with open(log_path, "rb") as fh:
            fh.seek(start)
            lines = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return f"подробности — в {log_path}"
    for word in ("FATAL", "ERROR"):
        for line in reversed(lines):
            if word in line:
                rest = line.split(word, 1)[1].strip()
                if rest.startswith("["):
                    end = rest.find("]")
                    if end != -1:
                        rest = rest[end + 1:].lstrip()
                if rest:
                    return rest[:200]
    if not lines:
        return "sing-box ничего не напечатал"
    return f"подробности — в {log_path}"
