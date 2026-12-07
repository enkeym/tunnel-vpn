"""Служба Windows: владеет туннелем, отвечает трею, пишет состояние.

Работает под LocalSystem, потому что правка таблицы маршрутов и создание
сетевого адаптера требуют прав, которых у обычного пользователя нет. Всё
остальное приложение — трей и окно — обычные пользовательские процессы,
и общаются они со службой через именованный канал (см. ipc.py).

Служба ставится один раз установщиком и запускается вручную или при входе в
систему; сама она туннель не поднимает, пока не попросят. Автоподключение —
это отдельный флажок в state\\autostart, который читается при старте службы.
"""

import collections
import contextlib
import datetime
import hashlib
import ipaddress
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback

from . import (buildconfig, exports, forwardproxy, gateway, ipc, killguard,
               paths, probe, proxy, routelist, subscriptions, tunnel,
               tunnels, winnet)

AUTOSTART_FILE = os.path.join(paths.STATE, "autostart")
# Ответ «Включить», когда ни у одного туннеля нет .conf: не сбой, last_error не ставится.
NO_CONFS = "конфигов нет — добавьте файл .conf, и VPN можно будет включить"
SERVICE_LOG = os.path.join(paths.LOGS, "service.log")
# Строки пишут несколько потоков разом (процессы туннелей запускаются
# параллельно). Дозапись «a» на Windows — переход в конец и запись, не одна
# операция: без замка две строки в одну миллисекунду затирали друг друга.
_LOG_LOCK = threading.Lock()
# Потолок журнала службы: перерос — уходит в service.log.1 (прежний .1
# затирается), новые строки идут в пустой. Без него файл копился с установки:
# служба живёт неделями и не перезапускается, а журнал ничем не чистился.
SERVICE_LOG_BYTES = 4 * 1024 * 1024
# Сколько читать с конца журнала sing-box: окно просит 400 строк, это
# десятки КБ. Запас — на длинные строки с адресами и ошибками TLS.
LOG_TAIL_BYTES = 256 * 1024
# Итог последней проверки по каждому конфигу: без туннеля мерить нечем, но
# «как он отработал в прошлый раз» видно и при выключенном VPN.
LAST_CHECK_FILE = os.path.join(paths.STATE, "last-check.json")
# Записей в одном списке правил через канал — тот же предел, что видит лист окна.
MAX_RULES = routelist.MAX_RULES
# Команды, что правят conf\ (load → изменить → save): идут целиком под tunnels.LOCK,
# иначе параллельная правка из окна, трея или CLI затирала бы эту. apply, start, stop
# и команды, что качают сеть (add-link, add-subscription, update-subscription), сюда
# не входят: у первых свой self.lock, а под замком файла ждали бы и статус, и пробер.
CONF_OPS = frozenset({
    "set-profile", "set-active", "set-enabled", "add-config", "remove-config",
    "remove-configs", "save-config",
    "move-config", "add-tunnel", "set-tunnel", "remove-tunnel", "set-log-level",
    "set-kill-switch", "remove-subscription", "remove-profile",
    "dedupe-subscriptions", "set-allow-private"})
JOBS_KEPT = 20
VLESS_TEST_WORKERS = 4
AUTO_TRIES = 8
AUTO_CANDIDATES = 2
AUTO_BUDGET = 60.0
AMNEZIA_TRIAL = "amnezia"
# Сколько кругов пробера (по FAST_EVERY) новая сеть должна продержаться,
# прежде чем переподключаться: Wi-Fi при смене точки и пробуждении моргает,
# и на каждый пропавший на секунду маршрут перезапуск только мешал бы.
UPLINK_SETTLE = 3
# Новая сеть бывает не готова сразу (в 14:51 DNS ещё не резолвил корп-сервер):
# не подняли — пробуем ещё столько раз с таким шагом, а не бросаем VPN выключенным.
# Больше двух не нужно: если сеть не поднялась за полминуты, повторы только
# дёргают маршруты, а человек всё равно увидит ошибку и включит сам.
RECONNECT_TRIES = 2
RECONNECT_GAP = 10.0
START_GUARD_TRIES = 3
# Сколько apply ждёт идущую операцию: быстрый второй щелчок ⏻ туннеля уже
# записан в tunnels.json, и отказ «уже идёт» оставил бы его неприменённым.
# С запасом на start (до 30 с).
APPLY_WAIT = 40.0
# Сколько проверка добавленного конфига ждёт перезапуска его живого процесса
# (Core._await_swap): _apply окна сам ждёт замок до APPLY_WAIT.
SWAP_WAIT = APPLY_WAIT
# Мёртвый туннель: keepalive идёт, а TCP через него не открывается (5 октября личный
# молчал две минуты, корп — до замены конфига). Сетевой пинг давал бы постоянный
# трафик и ложное «молчит», поэтому смотрим на живые соединения в журнале
# процесса туннеля. Один адрес может лежать сам — нужны разные. Перезапускается
# только процесс этого туннеля, tun и второй туннель не трогаем (полный
# перезапуск по таймерам человек запретил 6 октября: «я руками сам перезапущу»);
# один и тот же — не чаще DEAD_GAP, чтобы лежащий сервер не дёргал его по кругу.
DEAD_RE = re.compile(
    r"ERROR .*open connection to (\S+) "
    r"using (?:outbound|endpoint)/[\w-]+\[([^\]]+)\]: "
    r"(?:context deadline exceeded|(?:dial tcp|connect) \S+: "
    r"(?:i/o timeout|connection refused))")
# Таймауты в журнале бывают и при живом туннеле (6 октября в 12:03 перезапуск
# порвал оба туннеля, а человек видел, что всё работает): прежде чем
# перезапускать, сторож сам спрашивает корп-DNS или задержку через socks личного.
# Адреса не считаем: 6 октября в 13:25 оба туннеля молчали три минуты, а таймауты
# шли к одному адресу (проверка сети Windows, корп-DNS) — порог «два разных»
# сторожа не будил, и интернет стоял.
DEAD_HITS = 3
DEAD_WINDOW = 60.0
DEAD_GAP = 60.0
MANUAL_SETTLE = 10.0
LONG_CLOSED_RE = re.compile(
    r"ERROR \[(\d+) (?:(\d+)m)?([\d.]+)(m?s)\] connection: connection "
    r"(?:download|upload) closed: close \S+ (?:\S+->)?(\S+): ")
CONN_ID_RE = re.compile(
    r"\[(\d+) [^\]]*\] (?:endpoint|outbound)/\w+\[([^\]]+)\]: "
    r"outbound (?:packet )?connection to ")
LONG_CLOSED = 15.0
LONG_HITS = 2
LONG_WINDOW = 60.0
CONN_KEEP = 900.0


def _closed_after(m):
    secs = float(m.group(3))
    if m.group(2):
        secs += int(m.group(2)) * 60
    return secs / 1000 if m.group(4) == "ms" else secs


# Живой процесс, через который нет выхода: AWG-пир держит соединение, sing-box
# не пишет «context deadline exceeded», и DEAD_RE молчит (18 ноября так четыре
# минуты висело «не работает»). Тогда смотрим на проверку выхода в probe: адреса
# нет вовсе или виден свой — столько секунд подряд, и основной молчащий.
SILENT_GAP = 30.0
SILENT_FAST = 8.0
DNS_FAIL_HITS = 2
# Пока выход идёт напрямую, личный проверяем задержкой через его socks не чаще
# этого: проверка ждёт до 5 с, а круг сторожа — раз в FAST_EVERY.
BACK_EVERY = 15.0
RETRY_BACK_BUDGET = 8.0
BACK_CONFIRM = probe.CHECK_WAIT
SPARE_VERIFY_BUDGET = probe.SIDE_SETTLE + 5.0
FAILOVER_TRIES = 2
FAILOVER_BUDGET = 60.0
# Пауза между кругами сторожа длиннее этого (при шаге FAST_EVERY) — компьютер спал:
# после пробуждения сеть и туннель чаще всего и ломаются, и без отметки
# о сне дыра в штампах журнала читается как зависшая служба.
SLEEP_GAP = 60.0
# После сна в той же сети сторож не переподключает, а процесс туннеля мог
# потерять сокет к серверу, пока не было Wi-Fi: 21 и 23 октября личный так и
# молчал, пока человек не переподключил руками — таймаутов в журнале не было
# или их ждали полминуты. Поэтому после сна сторож сам спрашивает задержку
# через основной; столько проверок подряд без ответа — полное переподключение:
# перезапуск одного процесса 23 октября не помог, полное поднялось за 2 с.
WAKE_CHECKS = 2
# Современный режим ожидания (S0) службу не замораживает: круги идут, паузы
# нет, а Wi-Fi на время сна пропадает. 26 октября в 10:00 личный после такого
# сна молчал, пока его не перезапустили таймауты, — 21 с без интернета. Поэтому
# пропажа шлюза и возврат в ту же сеть взводят ту же проверку, что и сон.
# Куда что ходит: число соединений по тегу туннеля и адресу — по нему решать, что
# из site.env действительно нужно, а что лишнее. Строки info-уровня sing-box:
# соединение несёт только IP, домен берём из DNS-ответа с тем же номером запроса
# (первое имя — то, что спрашивали, дальше цепочка CNAME). DNS-серверы (:53) не
# считаем: это настройка, а не трафик. SB_LOG_LEVEL выше info глушит эти строки.
PATHS_FILE = os.path.join(paths.STATE, "paths.json")
PATHS_EVERY = 600.0
PATHS_KEEP = 1000      # адресов на тег в файле: хвост из единичных не копим
PATHS_NAMES = 20000    # сколько IP → имя помнить, потом память сбрасываем
CONN_RE = re.compile(
    r"\] (?:endpoint|outbound)/\w+\[([^\]]+)\]: outbound (?:packet )?connection to (\S+)")
PREMATCH_RE = re.compile(
    r"pre-match: .* connection from \S+ to (\S+) via (?:endpoint|outbound)/\w+\[([^\]]+)\]")
DNS_RE = re.compile(r"\[(\d+) [^\]]*\] dns: \w+ \w+ (\S+?)\.? \d+ IN (\w+) (\S+?)\.?$")
# Штамп строки sing-box и заголовка запуска из open_log: по нему команда log сводит
# журналы трёх процессов в один.
STAMP_RE = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")
# Строка журнала службы (Core.log): «2026-10-15 14:32:39.223 → …». Строки без
# даты (до 1.0.12) в окно не идут: их не поставить рядом со строками sing-box.
SERVICE_LINE_RE = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.\d{3} (.*)")
# Сколько строк журнала службы окно получает сверх строк sing-box: тех под
# трафиком сотни в минуту, и решения службы иначе сразу уходили бы из окна.
SERVICE_TAIL = 200


def _read_conf(tid, name):
    """Разобранный конфиг туннеля; нет файла или это не конфиг — None."""
    try:
        with open(tunnels.conf_path(tid, name), encoding="utf-8", errors="replace") as fh:
            return buildconfig.parse_text(fh.read())
    except (OSError, ValueError):
        return None


# Что статус знает о конфиге, {путь: (mtime, {full, awg, v6})}: статус окно
# спрашивает каждые пару секунд, а файл меняется редко.
_conf_cache = {}
_NO_FACTS = {"full": False, "awg": False, "v6": False}


def _conf_facts(tid, name, proto="wg"):
    if not name:
        return _NO_FACTS
    if proto == "vless":
        return {"full": True, "awg": False, "v6": True, "proto": "vless"}
    try:
        path = tunnels.conf_path(tid, name)
        stamp = os.stat(path).st_mtime_ns
    except (OSError, ValueError):
        return _NO_FACTS
    hit = _conf_cache.get(path)
    if hit and hit[0] == stamp:
        return hit[1]
    conf = _read_conf(tid, name)
    facts = {"full": bool(conf) and buildconfig.is_full(conf),
             "awg": bool(conf) and buildconfig.is_awg(conf),
             "v6": bool(conf) and buildconfig.has_v6(conf)}
    _conf_cache[path] = (stamp, facts)
    return facts


def _conf_full(tid, name, proto="wg"):
    """Есть ли у конфига туннеля 0.0.0.0/0; нет или не читается — False."""
    return _conf_facts(tid, name, proto)["full"]


def _carries(t, name, v6):
    if t.get("mode") != "list":
        return True
    if not name:
        return False
    inc_nets, domains = buildconfig.split_entries(t["include"], v6)
    if inc_nets or domains:
        return True
    if t.get("proto") == "vless":
        return False
    conf = _read_conf(t["id"], name)
    return bool(conf and buildconfig.allowed_nets(conf, v6))


def _private_dns(conf):
    """Частные адреса из [Interface] DNS. Публичный (1.1.1.1) общий у разных
    провайдеров — о том, куда ведёт конфиг, он ничего не говорит."""
    out = set()
    for d in buildconfig.conf_dns(conf):
        try:
            if not ipaddress.ip_address(d).is_global:
                out.add(d)
        except ValueError:
            pass
    return out


def _same_dns(conf, other):
    """Общий частный DNS — новый доступ в ту же сеть (решение #13)."""
    return bool(_private_dns(conf) & _private_dns(other))


def _nets(entries):
    """Подсети из записей списка или AllowedIPs; домены пропускаются."""
    out = []
    for entry in entries:
        try:
            out.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            pass
    return out


def _taken(a, b):
    """Пересекаются ли подсети a и b."""
    return a.version == b.version and a.overlaps(b)


def _domains(entries):
    """[(домен, только поддомены)] из записей списка; подсети пропускаются.

    Как split_entries для sing-box: «x.su» — сам домен и поддомены, «*.x.su» —
    только поддомены.
    """
    return [(e[2:], True) if e.startswith("*.") else (e, False)
            for e in entries if not _nets([e])]


def _covers(x, y):
    """Все ли имена доменной записи y попадают под запись x."""
    (xd, x_sub), (yd, y_sub) = x, y
    return (xd == yd and (y_sub or not x_sub)) or yd.endswith("." + xd)


def _domain_taken(a, b):
    """Одна доменная запись накрывает другую."""
    return _covers(b, a) or _covers(a, b)


def _clash(t, other, conf, conf_name=""):
    """[(запись, причина)] записей «пускать» туннеля t, которые уже
    забирает other; [] — не забирает.

    Порядок туннелей на маршрут не влияет (решение #16), а sing-box берёт
    первое совпавшее правило: запись, которую забирают два туннеля «по
    списку», ушла бы в тот, что выше в файле. Забирает — та же запись в его
    «пускать», пересечение с его подсетями (AllowedIPs конфига conf и
    «пускать») или доменами по суффиксу (a.ru забирает x.a.ru). Все записи, а
    не первая: окно показывает их под полем разом, а не по одной на каждое
    «Сохранить». conf_name — имя активного конфига other: в тексте видно,
    какой из его конфигов забирает запись.

    Списки «Мимо VPN» и «Программы мимо VPN» у основного в сверке не участвуют:
    у туннеля «по списку» их нет, а лежащие в файле со времён основного не
    действуют.
    """
    nets = _nets(other["include"])
    if conf:
        nets += _nets(buildconfig.allowed_nets(conf, v6=True))
    domains = _domains(other["include"])
    where = f"«{other['name']}»" + (f" (конфиг {conf_name})" if conf_name else "")
    found = []
    for entry in t["include"]:
        if entry in other["include"]:
            found.append((entry, f"«{entry}» уже в {where} → одна запись — у одного "
                                 f"туннеля: удалите её там или здесь"))
        elif (any(_taken(a, b) for a in _nets([entry]) for b in nets)
              or any(_domain_taken(a, b)
                     for a in _domains([entry]) for b in domains)):
            found.append((entry, f"«{entry}» из «{t['name']}» уже идёт через "
                                 f"{where} → уберите его здесь или там"))
    return found


_ActiveChoice = collections.namedtuple("_ActiveChoice", "tunnel previous token")


class Core:
    """Логика службы, отделённая от обвязки Windows.

    Отдельным классом — чтобы её можно было запустить и в консоли
    (`tunnelvpn.exe run-service`) при отладке, не устанавливая службу.
    """

    def __init__(self):
        self.lock = threading.Lock()      # один start/stop одновременно
        self.tunnel = tunnel.Tunnel(self.log)
        self.prober = probe.Prober(self.log, self._side_started, self._side_link)
        self.server = ipc.Server(self.handle, self.log)
        self.last_error = ""
        self.busy = ""
        # Журнал sing-box читают сторож и остановка туннеля — из разных потоков.
        self.log_lock = threading.Lock()
        self._paths = {}         # тег → Counter адресов с прошлой записи в файл
        self._ip_names = {}      # IP → имя из DNS-ответа
        # Начало запуска в журнале (log_start основного процесса или туннеля) →
        # до какого байта сторож дочитал.
        self._log_at = {}
        # kind туннеля → раньше чего его процесс снова не перезапускаем, и для
        # какой паузы уже записали «жду»: раз за паузу, не каждый круг.
        self._side_after = {}
        self._side_noted = {}
        # Туннели, чей DNS отвечает при таймаутах: «не перезапускаю» — раз на смену
        # состояния, а не на каждую пачку таймаутов к адресу чужой сети.
        self._side_said = set()
        self._dns_said = set()
        self._long_hits = ()
        self._conn_tid = {}
        self._long_said = set()
        # Проверки конфигов (_test_conf): запись итога — по одной; временные
        # процессы — по одному на туннель (id → замок): json в run\ и журнал у
        # них по id, а разные туннели — «Проверить все» без VPN — проверяются разом.
        self._tests_lock = threading.Lock()
        self._trial_locks = {}
        self._test_queues = {}
        self._test_workers = {}
        self._test_busy = set()
        self._jobs = {}
        self._jobs_lock = threading.Lock()
        self._jobs_done = {}
        self._job_seq = 0
        self._job_queue = queue.Queue()
        self._job_worker = None
        self._amnezia_lock = threading.Lock()
        self._amnezia_jobs = {}
        self._amnezia_ask = {}

    # Сколько ещё попыток поднять туннель после неудачного переподключения.
    # Команда человека (start/stop) их отменяет: он уже решил сам.
    _retry_left = 0
    _retry_only = ""
    _boot_pending = ""
    _early_trial = None
    _main_tried = frozenset()
    # Номер последней команды человека и тот, что сторож видел в начале круга:
    # круг ждёт проверок по нескольку секунд, и решение, принятое до «Выключить»,
    # после него уже не в силе.
    _human = 0
    _round_human = 0
    # Номер последней start/stop человека (_command) и та, что выполняется сейчас:
    # {key, done, reply} — повтор той же ждёт её итога.
    _cmd = 0
    _cmd_lock = threading.Lock()
    _running = None
    _job_last = None
    _job_now = None

    # Таймауты (время, тег, адрес) за DEAD_WINDOW.
    _dead_hits = ()
    # Когда в следующий раз проверять, везёт ли личный, пока выход напрямую.
    _back_at = 0.0
    _back_wait = 0.0
    _back_forced = {}
    _dns_fast_said = frozenset()
    _confirm_at = 0.0
    _confirm_ask = 0.0
    _confirm_gen = 0
    # Сторож перезапускал процессы этих туннелей, а лучше не стало: тогда пробуем
    # их запасные конфиги (_fallback), круг — не раньше _fallback_at этого туннеля.
    _kicked = ()
    _fallback_at = {}
    _spares_next = {}
    _manual_until = 0.0
    _spare_due = 0.0
    _spare_cmd = 0
    # Когда проверка выхода впервые сказала, что через основной его нет (time.monotonic).
    _silent_at = 0.0
    # Сколько ещё проверок основного после сна до переподключения (_wake_dead).
    _wake_left = 0
    # Шлюз пропадал при поднятом туннеле: его возврат в ту же сеть — как сон.
    _uplink_lost = False
    # Когда статистику адресов снова писать в PATHS_FILE.
    _paths_at = 0.0
    # (id туннеля, имя конфига) → {result, answer, at, stamp, checking}: итоги
    # _test_conf. Пишется новым словарём под _tests_lock: статус читает без замка.
    _conf_checks = {}
    _active_choices = {}
    # Номер статуса (rev): окно не кладёт статус старше показанного (core.js:render).
    # От часов с загрузки системы — перезапущенная служба счёт с нуля не начинает;
    # +1 — часы Windows грубые, два статуса в один тик всё равно по порядку.
    _rev = 0
    _rev_lock = threading.Lock()

    # ---------------------------------------------------------------- лог

    def log(self, line):
        paths.ensure_dirs()
        # С миллисекундами: по разнице штампов соседних строк видно, какой
        # шаг включения ест время, — секунд для этого мало. С датой: по ней
        # окно ставит строку рядом со строками sing-box (_tail_log).
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        try:
            with _LOG_LOCK:
                with open(SERVICE_LOG, "a", encoding="utf-8") as fh:
                    fh.write(f"{stamp} {line}\n")
                    full = fh.tell() >= SERVICE_LOG_BYTES
                # Переименовать открытый файл Windows не даст — только после
                # закрытия, и под тем же замком, чтобы чужая строка не ушла в .1.
                if full:
                    os.replace(SERVICE_LOG, SERVICE_LOG + ".1")
        except OSError:
            pass

    # -------------------------------------------------------------- жизнь

    def _autostart_guarded(self):
        if not self.autostart_enabled():
            return False
        try:
            data = tunnels.load()
        except ValueError:
            return False
        return (killguard.enabled(data)
                and any(t["enabled"]
                        and tunnels.list_confs(t["id"], t.get("proto", "wg"))
                        for t in data["tunnels"]))

    def _ensure_start_guard(self):
        try:
            data = tunnels.load()
        except (OSError, ValueError) as exc:
            self.log(f"!! системная блокировка не установлена: {exc}")
            return "Не удалось установить системную блокировку трафика", False
        if winnet.route_status()[0] == winnet.ROUTE_NONE:
            guard_err = self._release_guard()
            if guard_err:
                return guard_err, False
            self.log("→ сети ещё нет — защиту не ставлю, жду аплинк")
            return "", False
        for _ in range(START_GUARD_TRIES):
            try:
                if killguard.present():
                    return "", True
                killguard.apply(data)
                return "", True
            except OSError as exc:
                self.log(f"!! системная блокировка не установлена: {exc}")
        return "Не удалось установить системную блокировку трафика", False

    def start(self):
        paths.ensure_dirs()
        self.log(f"=== служба запущена, версия {paths.version()} ===")
        keep_guard = self._autostart_guarded()
        if keep_guard:
            guard_err, guarded = self._ensure_start_guard()
            if guard_err:
                self.last_error = guard_err
            elif guarded:
                self.log("→ защита действует до восстановления VPN")
        else:
            self._release_guard(tries=START_GUARD_TRIES, remember=True)
        # Запасного пути через PowerShell нет: каждый отказ WMI и COM — в журнал.
        winnet.on_error = lambda msg: self.log(f"!! {msg}")
        self._migrate()
        threading.Thread(target=self.prober.run, daemon=True).start()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        threading.Thread(target=self._watch, daemon=True).start()
        if self.autostart_enabled():
            self.log("→ автоподключение включено")
            # Служба стартует при загрузке раньше сети: 9 октября в 08:19 первая
            # попытка упала на «нет маршрута по умолчанию», и VPN так и стоял
            # красным, пока его не включили руками. Повторы сторож тратит, только
            # когда шлюз появился, — то есть ждёт сеть.
            threading.Thread(target=self._do_start,
                             kwargs={"retries": RECONNECT_TRIES, "wake": True,
                                     "auto": True, "keep_guard": keep_guard,
                                     "boot": True},
                             daemon=True).start()

    def shutdown(self):
        """Остановка службы. Туннель снимаем обязательно.

        Оставить его поднятым нельзя: без службы никто не уберёт маршруты, и
        после перезагрузки половина интернета смотрела бы в мёртвый адаптер.
        """
        self.log("=== служба останавливается ===")
        self.prober.stop()
        self.server.stop_event.set()
        # Идущее включение бросает на следующем шаге, а не держит остановку до 30 с.
        self.tunnel.cancel.set()
        with self.lock:
            self._cancel_early_trial()
            self._flush_paths()
            self.tunnel.stop()
            self._release_guard()

    # ----------------------------------------------------------- автозапуск

    @staticmethod
    def autostart_enabled():
        return os.path.exists(AUTOSTART_FILE)

    @staticmethod
    def set_autostart(on):
        paths.ensure_dirs()
        if on:
            with open(AUTOSTART_FILE, "w", encoding="utf-8") as fh:
                fh.write("1\n")
        else:
            try:
                os.remove(AUTOSTART_FILE)
            except OSError:
                pass

    # -------------------------------------------------------------- команды

    def handle(self, op, payload, trusted):
        """Обработчик команд из канала. Права уже проверены в ipc.Server;
        правки conf\\ (CONF_OPS) идут по одной."""
        if op not in CONF_OPS:
            return self._handle(op, payload, trusted)
        if op in ("set-active", "set-profile"):
            with self._cmd_lock:
                self._human += 1
                self._cmd += 1
                self._manual_until = max(self._manual_until,
                                         time.monotonic() + MANUAL_SETTLE)
                tid = payload.get("tunnel", "")
                self._spare_due = 0.0
                self._fallback_at = {k: v for k, v in
                                     getattr(self, "_fallback_at", {}).items()
                                     if k != tid}
                self._side_after = {k: v for k, v in
                                    getattr(self, "_side_after", {}).items()
                                    if k != tid}
                if not tid or tid == getattr(getattr(self, "tunnel", None),
                                             "main_id", None):
                    self._back_at = 0.0
                    self._back_wait = 0.0
                    self._silent_at = 0.0
                if op == "set-active":
                    self._spares_next = {
                        k: v for k, v in self._spares_next.items() if k != tid}
        if op == "set-active" and payload.get("apply") is True:
            return self._switch_active(payload.get("name", ""), payload.get("tunnel", ""))
        with tunnels.LOCK:
            return self._handle(op, payload, trusted)

    def _handle(self, op, payload, trusted):
        """Туннель команды — по id или имени (tunnel), а без него — по старому
        типу (kind: corp|personal): так зовут окно и трей до шага окна.
        """
        tid = payload.get("tunnel", "")
        if op == "status":
            return {"ok": True, "status": self._status()}
        if op == "howto":
            return {"ok": True, "howto": self._howto(trusted)}
        if op == "start":
            return self._do_start(payload.get("profile", ""), wake=True,
                                  failover=True, auto=True)
        if op == "start-only":
            return self._do_start(only=tid, failover=True, auto=True)
        if op == "stop":
            return self._do_stop()
        if op == "apply":
            return self._apply()
        if op == "set-profile":
            return self._set_profile(payload.get("profile", ""))
        if op == "set-active":
            return self._set_active(payload.get("name", ""), tunnel=tid)
        if op == "set-enabled":
            # Строго True, как on: строка «false» из канала выключила бы чужие туннели.
            return self._set_enabled(tid, payload.get("on"), payload.get("replace") is True)
        if op == "check":
            return self._check()
        if op == "set-autostart":
            self.set_autostart(bool(payload.get("on")))
            return {"ok": True, "autostart": self.autostart_enabled()}
        if op == "add-config":
            return self._write_config(payload.get("name", ""),
                                      payload.get("text", ""),
                                      payload.get("kind", ""), tid,
                                      payload.get("place", ""))
        if op == "test-config":
            return self._test_conf(tid, payload.get("name", ""),
                                   wait=payload.get("wait", True))
        if op == "remove-config":
            return self._remove_config(payload.get("name", ""),
                                       payload.get("kind", ""), tid,
                                       bool(payload.get("drop_tunnel")))
        if op == "remove-configs":
            return self._remove_configs(tid, payload.get("kind", ""),
                                        bool(payload.get("drop_tunnel")))
        if op == "move-config":
            return self._move_config(tid, payload.get("name", ""),
                                     payload.get("to", ""),
                                     bool(payload.get("drop_tunnel")))
        if op == "read-config":
            return self._read_config(payload.get("name", ""),
                                     payload.get("kind", ""), tid)
        if op == "save-config":
            return self._save_config(payload.get("name", ""),
                                     payload.get("kind", ""), tid,
                                     payload.get("text", ""))
        if op == "get-tunnels":
            return self._get_tunnels()
        if op == "add-tunnel":
            return self._add_tunnel(payload.get("name", ""),
                                    payload.get("mode", "list"))
        if op == "set-tunnel":
            reply = self._set_tunnel(tid, payload)
            # Итог rules зависит от домена проверки из «пускать» и режима туннеля.
            # Ушёл запасным — проверка по туннелю, а у основного свой id.
            moved = reply.get("moved")
            if moved:
                self._test_conf(moved["tunnel"], moved["name"], wait=False)
            elif reply.get("ok") and ("include" in payload or "mode" in payload):
                self._test_active(tid)
            return reply
        if op == "check-rules":
            return self._check_rules(tid, payload)
        if op == "remove-tunnel":
            return self._remove_tunnel(tid)
        if op == "set-log-level":
            return self._set_log_level(payload.get("level", ""))
        if op == "set-kill-switch":
            # Строго True/False, как on у set-enabled.
            return self._set_kill_switch(payload.get("on"))
        if op == "add-link":
            return self._add_link(payload.get("link", ""), tid,
                                  payload.get("place", ""))
        if op == "add-subscription":
            return self._add_subscription(payload.get("url", ""),
                                          payload.get("name", ""),
                                          payload.get("allow_private") is True,
                                          payload.get("kind", "auto"))
        if op == "preview":
            return self._preview(payload.get("link", ""), payload.get("url", ""),
                                 payload.get("name", ""),
                                 payload.get("allow_private") is True,
                                 payload.get("kind", "auto"))
        if op == "update-subscription":
            return self._update_subscription(payload.get("id", ""))
        if op == "list-subscriptions":
            return self._list_subscriptions()
        if op == "export-links":
            return self._export_links(payload.get("scope", ""), payload.get("id", ""),
                                      payload.get("tunnel", ""),
                                      payload.get("name", ""))
        if op == "export-configs":
            return self._export_configs(payload.get("scope", ""),
                                        payload.get("tunnel", ""),
                                        payload.get("name", ""))
        if op == "remove-subscription":
            return self._remove_subscription(payload.get("id", ""))
        if op == "dedupe-subscriptions":
            return self._dedupe_subscriptions()
        if op == "remove-profile":
            return self._remove_profile(payload.get("id", ""), tid,
                                        payload.get("drop_tunnel") is True)
        if op == "set-allow-private":
            return self._set_allow_private(payload.get("id", ""),
                                           payload.get("on") is True)
        if op == "set-subscription-auto":
            return self._set_subscription_auto(payload.get("id", ""),
                                               payload.get("on") is True)
        if op == "log":
            return {"ok": True, "lines": self._tail_log(int(payload.get("lines", 200)))}
        return {"ok": False, "error": f"неизвестная команда: {op}"}

    def _next_rev(self):
        with self._rev_lock:
            self._rev = max(self._rev + 1, time.monotonic_ns() // 1000)
            return self._rev

    def _mark(self, phase, began, result="", src=False):
        took = max(time.monotonic() - began, 0.0)
        who = " · ручная" if src and self._round_human != self._human else (
            " · сторож" if src else "")
        said = f" · {result}" if result else ""
        self.log(f"· фаза «{phase}»: {took:.1f} с{said}{who}")

    def _link(self, st, main):
        """Одна оценка связи для трея и окна: причина вместо повторных правил."""
        if not st.get("up"):
            if st.get("retrying"):
                return "waiting"
            return "error" if st.get("last_error") else "off"
        if st.get("v6_leak") or st.get("exit_state") == "leak":
            return "leak"
        if st.get("out") == buildconfig.BLOCK_TAG or st.get("exit_state") == "blocked":
            return "blocked"
        if not main:
            live = [t for t in st.get("tunnels") or []
                    if t.get("enabled") is not False]
            if not any(t.get("carries") is not False for t in live):
                return "idle"
            return "list"
        if st.get("out") == buildconfig.DIRECT_TAG or st.get("exit_state") == "direct":
            return "fallback"
        if not self.prober.net_fresh(st.get("route_gen")):
            return "checking"
        if st.get("exit_state") == "tunnel" and st.get("exit_is_peer"):
            return "tunnel"
        if st.get("exit_state") in ("", "unknown"):
            return "checking"
        return "main_down"

    def _status(self):
        # Номер — раньше снимка: статус, начатый позже, и номер получит больший.
        rev = self._next_rev()
        st = self.prober.snapshot()
        st["route_gen"] = self.prober.route_gen()
        st["rev"] = rev
        st["up"] = probe.is_up(st)
        st["busy"] = self.busy
        # Идёт ли сетевая проверка — и та, что сама после подъёма туннеля:
        # без этого окно до её ответа показывало «корп молчит».
        st["checking"] = self.prober.slow_busy.is_set()
        checks = st.pop("checks", None) or {}
        st["last_error"] = self.last_error
        # Подъём не вышел, а сторож ещё повторит (_watch_once): при загрузке ПК
        # сеть встаёт позже службы. Не busy — тот запер бы сторож и кнопки, а
        # «Выключить» в это время обязано работать.
        st["retrying"] = bool(self._retry_left) and not st["up"]
        st["autostart"] = self.autostart_enabled()
        data = self._tunnels()
        # Туннели без списков правил: в них рабочая сеть, а статус читает
        # любой (get-tunnels — администратору). Окну хватает числа записей (rules):
        # есть ли что терять при удалении. full — у выбранного конфига 0.0.0.0/0:
        # такой туннель «по списку» можно вернуть в основной (move-config).
        # awg — бейдж WG/AWG у каждого конфига, запасные тоже.
        profiles = []
        if any(t.get("proto") == "vless" for t in data["tunnels"]):
            try:
                profiles = subscriptions.list_profiles()
            except (OSError, ValueError):
                pass
        names = {p["id"]: p["name"] for p in profiles}
        profile_stamps = {p["id"]: p["fingerprint"] for p in profiles}
        profile_ids = list(names)
        confs_by_id = {t["id"]: profile_ids if t.get("proto") == "vless"
                       else tunnels.list_confs(t["id"]) for t in data["tunnels"]}
        in_use = self._in_use(data, confs_by_id)
        main = tunnels.main_on(data)
        st["main_v6"] = bool(main) and _conf_facts(
            main["id"], in_use[main["id"]], main.get("proto", "wg"))["v6"]
        st["tunnels"] = [{"id": t["id"], "name": t["name"], "mode": t["mode"],
                          "proto": t.get("proto", "wg"),
                          "active": t["active"], "enabled": t["enabled"],
                          "confs": confs,
                          "rules": (len(t["include"]) + len(t["exclude"])
                                    + len(t["include_apps"])
                                    + len(t["exclude_apps"])),
                          "records": len(t["exclude"] if t["mode"] == "all" else t["include"]),
                          "apps": len(t["exclude_apps"] if t["mode"] == "all"
                                      else t["include_apps"]),
                          "carries": _carries(t, in_use[t["id"]], st["main_v6"]),
                          "full": _conf_full(t["id"], in_use[t["id"]],
                                             t.get("proto", "wg")),
                          "awg": {c: _conf_facts(t["id"], c,
                                                 t.get("proto", "wg"))["awg"]
                                  for c in confs}}
                          for t in data["tunnels"]
                          for confs in [confs_by_id[t["id"]]]]
        # Итог проверки каждого туннеля; checking — как у сторон: туннель
        # проверен раньше соседей, его кружок уже свежий.
        last = self._last_results(data, in_use, profile_stamps)
        for t in st["tunnels"]:
            if t["proto"] == "vless":
                t["names"] = names
            c = checks.get(t["id"]) or {}
            seq = c.get("seq", 0)
            fresh = (c.get("gen") == st["route_gen"]
                     and c.get("conf", "") == t.get("active", ""))
            t.update(check=c.get("result", "") if fresh else "",
                     answer=c.get("answer", "") if fresh else "",
                     seq=seq if fresh else 0, last=last.get(t["id"], ""),
                     checking=st["checking"] and (
                         not fresh or seq < st.get("check_seq", 0)),
                     tests=self._tests_of(t["id"], t["confs"], t.get("proto", "wg"),
                                          profile_stamps))
        # Основной включили или сменили на живом VPN (_apply): пока его процесс
        # поднимается, выход и его замер — от прежней раскладки, без основного
        # это direct. Окно и трей прочли бы его как запасной выход нового
        # основного: «не работает · интернет напрямую» на секунды подъёма.
        if (st["up"] and main and in_use[main["id"]]
                and main["id"] != self.tunnel.main_id):
            st.update(out="", exit_state="unknown", exit_is_peer=False)
            next(t for t in st["tunnels"] if t["id"] == main["id"])["checking"] = True
        main_st = next((t for t in st["tunnels"]
                        if t["id"] == (main or {}).get("id")), None)
        st["link"] = {"kind": self._link(st, main_st), "gen": st["route_gen"]}
        if st["link"]["kind"] == "checking":
            st.update(exit_state="unknown", exit_is_peer=False, exit_ip="",
                      exit_country="", exit_city="", exit_org="")
        st["version"] = paths.version()
        st["singbox"] = self._singbox_version()
        # Галочка «подробный журнал» в окне: set-log-level пишет, читать — любому.
        st["log_level"] = data["log_level"]
        # Галочка kill-switch: пишет set-kill-switch (администратор), читать — любому.
        st["kill_switch"] = data["kill_switch"]
        if hasattr(self, "_jobs_lock"):
            with self._jobs_lock:
                st["job"] = self._job_now or self._job_last
                st["jobs_finished"] = [dict(j, problems=list(j["problems"]))
                                       for j in self._jobs.values()
                                       if j["state"] != "running"]
        else:
            st["job"] = self._job_now or self._job_last
            st["jobs_finished"] = []
        return st

    @staticmethod
    def _howto(trusted):
        """Что собрано, для «Как подключиться» в окне: собранные конфиги
        лежат в state\\run\\, окну без прав туда не заглянуть. Ключи и пароли
        не отдаются; подсети и домены туннеля — только администратору,
        как списки правил в get-tunnels: в них рабочая сеть."""
        main_cfg = buildconfig.read_json(paths.CONFIG_JSON)
        # Выключенный собран без процесса: подключения через него нет.
        try:
            off = {t["id"] for t in tunnels.load()["tunnels"] if not t["enabled"]}
        except ValueError:
            off = set()
        ids = [tid for tid in buildconfig.side_ids(main_cfg) if tid not in off]
        dns = buildconfig.tunnel_dns(main_cfg)
        endpoints = []
        for tid in ids:
            side = buildconfig.read_json(buildconfig.side_json(tid))
            for ep in side.get("endpoints", []):
                peers = ep.get("peers") or [{}]
                endpoints.append({
                    "tag": ep.get("tag", ""),
                    "tid": tid,
                    "address": ", ".join(ep.get("address") or []),
                    "mtu": ep.get("mtu"),
                    "awg": any(k in ep for k in ("jc", "s1", "h1")),
                    "peer": peers[0].get("address", ""),
                    "dns": dns.get(tid, ""),
                    "nets": buildconfig.tunnel_nets(main_cfg, tid) if trusted else [],
                    "domains": buildconfig.tunnel_domains(main_cfg, tid) if trusted else [],
                })
            for ob in side.get("outbounds", []):
                if ob.get("type") not in proxy.OUTBOUND_TYPES:
                    continue
                endpoints.append({
                    "tag": ob.get("tag", ""),
                    "tid": tid,
                    "address": f"{ob.get('server', '')}:{ob.get('server_port', '')}",
                    "proto": "socks" + ob.get("version", "5") if ob["type"] == "socks" else ob["type"],
                    "mtu": None,
                    "awg": False,
                    "peer": "",
                    "dns": dns.get(tid, ""),
                    "nets": buildconfig.tunnel_nets(main_cfg, tid) if trusted else [],
                    "domains": buildconfig.tunnel_domains(main_cfg, tid) if trusted else [],
                })
        return {"endpoints": endpoints}

    @staticmethod
    def _conf_stamp(tid, name, proto="wg"):
        if proto == "vless":
            try:
                profiles = subscriptions.load()["profiles"]
            except (OSError, ValueError):
                return None
            return next((p["fingerprint"] for p in profiles
                         if p["id"] == name), None)
        try:
            return os.stat(tunnels.conf_path(tid, name)).st_mtime_ns
        except (OSError, ValueError):
            return None

    def _in_use(self, data=None, confs_by_id=None):
        """{id: имя} конфигов каждого туннеля, с которыми соберётся
        включение; имя '' — не выбран. Как tunnels.active_conf: без выбора
        единственный конфиг и есть активный."""
        data = data if data is not None else self._tunnels()
        out = {}
        for t in data["tunnels"]:
            if confs_by_id is not None:
                confs = confs_by_id[t["id"]]
            elif t.get("proto") == "vless":
                confs = tunnels.list_confs(t["id"], "vless")
            else:
                confs = tunnels.list_confs(t["id"])
            out[t["id"]] = t["active"] or (confs[0] if len(confs) == 1 else "")
        return out

    def _last_results(self, data=None, in_use=None, profile_stamps=None):
        """{id: 'up'|'error'|''} — прошлый итог файлов, что лежат сейчас."""
        try:
            with open(LAST_CHECK_FILE, encoding="utf-8") as fh:
                saved = json.load(fh)
        except (OSError, ValueError):
            saved = {}
        out = {}
        if in_use is None:
            in_use = self._in_use(data)
        for tid, name in in_use.items():
            rec = saved.get(tid) or {}
            if not name or rec.get("name") != name:
                out[tid] = ""
                continue
            proto = self._proto_of(data, tid)
            stamp = (profile_stamps.get(name) if proto == "vless" and profile_stamps is not None
                     else self._conf_stamp(tid, name, proto))
            out[tid] = rec.get("result", "") if rec.get("stamp") == stamp else ""
        return out

    def _last_up_here(self, t, name):
        """Прошлая проверка этого конфига была up в той же сети: проба не нужна."""
        try:
            with open(LAST_CHECK_FILE, encoding="utf-8") as fh:
                saved = json.load(fh)
        except (OSError, ValueError):
            return False
        rec = saved.get(t["id"]) if isinstance(saved, dict) else None
        if not isinstance(rec, dict):
            return False
        snap = getattr(self.prober, "snapshot", None)
        if snap is None:
            return False
        st = snap()
        net = [st.get("iface"), st.get("gw") or ""]
        return (rec.get("name") == name and rec.get("result") == "up"
                and rec.get("net") == net
                and rec.get("stamp") == self._conf_stamp(
                    t["id"], name, t.get("proto", "wg")))

    def _remember_check(self, st):
        """Запоминает итог проверки при поднятом туннеле: up и error из
        st["tunnels"]; «не с чем проверить» и не поднятый — без итога."""
        # rules — сервер отвечал, не подошли правила: конфиг работал.
        result = {t["id"]: {"up": "up", "rules": "up", "error": "error"}.get(t.get("check"), "")
                  for t in st.get("tunnels") or []}
        net = [st.get("iface"), st.get("gw") or ""]
        data = {tid: {"name": n, "stamp": self._conf_stamp(
                          tid, n, self._proto_of(self._tunnels(), tid)),
                      "result": result.get(tid, ""), "net": net}
                for tid, n in self._in_use().items() if n}
        try:
            paths.ensure_dirs()
            with open(LAST_CHECK_FILE, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
        except OSError:
            pass

    def _check(self):
        """Проверяет туннели сейчас и отдаёт статус.

        При выключенном VPN проверять нечем: WireGuard без рукопожатия не
        отвечает. Итог каждого туннеля — в st["tunnels"][i]["check"].
        """
        st = self.prober.snapshot()
        if probe.is_up(st) and not self.busy:
            self.prober.check_now()
        st = self._status()
        if st["up"] and not self.busy:
            self._remember_check(st)
            # last в статусе — уже из только что записанного.
            st = self._status()
        return {"ok": True, "status": st}

    # ------------------------------------------------- проверка конфига

    def _tests_of(self, tid, confs, proto="wg", profile_stamps=None):
        """{имя: {result, answer, at, checking}} проверок конфигов туннеля tid,
        что лежат сейчас: заменённый файл — уже не тот конфиг."""
        out = {}
        confs = set(confs)
        for (owner, name), rec in self._conf_checks.items():
            if owner != tid or name not in confs or not (rec.get("result") or rec.get("checking")):
                continue
            stamp = (profile_stamps.get(name) if proto == "vless" and profile_stamps is not None
                     else self._conf_stamp(tid, name, proto))
            if rec.get("stamp") == stamp:
                out[name] = {"result": rec.get("result"), "answer": rec.get("answer"),
                             "at": rec.get("at"), "checking": bool(rec.get("checking"))}
        return out

    def _note_test(self, key, **rec):
        """Запись проверки key: новым словарём, прежний итог — если файл тот же."""
        with self._tests_lock:
            self._note_test_locked(key, **rec)

    def _note_test_locked(self, key, **rec):
        old = self._conf_checks.get(key) or {}
        if old and old.get("stamp") != rec.get("stamp") and not rec.get("checking"):
            return
        base = old if old.get("stamp") == rec.get("stamp") else {}
        self._conf_checks = {**self._conf_checks, key: {**base, **rec}}

    def _test_active(self, tunnel):
        """В фоне проверяет конфиг, с которым туннель соберётся на включении."""
        data = self._tunnels()
        try:
            tid = self._target(data, tunnel)["id"]
        except ValueError:
            return
        name = self._in_use(data)[tid]
        if name:
            self._test_conf(tid, name, wait=False)

    def _test_conf(self, tunnel, name, wait=True, swap=0.0):
        """Проверяет конфиг name туннеля: отвечает ли его сервер, — и при
        выключенном VPN, и для запасного. Итог — в статусе (tunnels[].tests),
        wait — и в ответе; без wait проверка идёт в потоке, а статус уже
        показывает checking. swap — _swap_from: поток сначала ждёт перезапуска
        процесса (_await_swap). Имя приходит через канал от кого угодно — сверяем
        со списком, а не склеиваем в путь."""
        try:
            t = self._target(self._tunnels(), tunnel)
            proto = t.get("proto", "wg")
            if name not in tunnels.list_confs(t["id"], proto):
                raise ValueError(f"нет {'профиля' if proto == 'vless' else 'конфига'}"
                                 f" {name} в туннеле «{t['name']}»")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if not wait:
            self._queue_test(t, name, swap)
            return {"ok": True}
        key = (t["id"], name)
        stamp = self._conf_stamp(*key, proto)
        self._note_test(key, stamp=stamp, checking=True)
        return {"ok": True, "test": self._finish_test(t, name, settle=True)}

    def _queue_test(self, t, name, swap=0.0):
        tid = t["id"]
        proto = t.get("proto", "wg")
        vless = proto == "vless"
        queue_id = None if vless else tid
        live = bool(self._swap_from(tid, name))
        key = (tid, name)
        stamp = self._conf_stamp(*key, proto)
        job = (t, name, swap)
        with self._tests_lock:
            q = self._test_queues.setdefault(queue_id, collections.deque())
            if not swap and (key in self._test_busy
                             or any((owner["id"], other) == key for owner, other, _ in q)):
                return
            self._note_test_locked(key, stamp=stamp, checking=True, queued=True)
            if swap:
                q.appendleft(job)
            elif live:
                self._test_busy.add(key)
                threading.Thread(target=self._test_job, args=(t, name),
                                 daemon=True).start()
                return
            else:
                q.append(job)
            workers = self._test_workers.get(queue_id, 0)
            if workers < (VLESS_TEST_WORKERS if vless else 1):
                worker = threading.Thread(target=self._test_worker, args=(queue_id,),
                                          daemon=True)
                self._test_workers[queue_id] = workers + 1
                worker.start()

    def _test_worker(self, queue_id):
        while True:
            with self._tests_lock:
                q = self._test_queues.get(queue_id)
                if not q:
                    self._test_queues.pop(queue_id, None)
                    workers = self._test_workers[queue_id] - 1
                    if workers:
                        self._test_workers[queue_id] = workers
                    else:
                        del self._test_workers[queue_id]
                    return
                t, name, swap = q.popleft()
                self._test_busy.add((t["id"], name))
            while self.busy:
                time.sleep(probe.SETTLE_PAUSE)
            self._test_job(t, name, swap)

    def _test_job(self, t, name, swap=0.0):
        key = (t["id"], name)
        with self._tests_lock:
            self._test_busy.add(key)
        try:
            self._note_test(key, stamp=self._conf_stamp(t["id"], name,
                                                       t.get("proto", "wg")),
                            checking=True, queued=False)
            self._finish_test(t, name, swap=swap, settle=True)
        except Exception as exc:                       # noqa: BLE001
            self.log(f"!! проверка {name} упала: {exc!r}")
        finally:
            with self._tests_lock:
                self._test_busy.discard(key)

    def _finish_test(self, t, name, alone=False, swap=0.0, settle=False):
        """Проверка после _test_conf: итог в _conf_checks и в журнал, его же — наружу.
        alone — в _run_test, swap — в _await_swap."""
        key = (t["id"], name)
        stamp = self._conf_stamp(t["id"], name, t.get("proto", "wg"))
        if swap:
            self._await_swap(t["id"], swap)
        try:
            result, answer = self._run_test(t, name, alone, settle)
        except Exception as exc:
            self.log(f"!! проверка {name} упала: {exc!r}")
            result, answer = "error", "проверка упала"
        rec = {"result": result, "answer": answer, "at": time.time()}
        self._note_test(key, stamp=stamp, checking=False, queued=False, **rec)
        # Не ответил — предупреждение: окно покажет его в фильтре «Предупреждения».
        sign = "→" if result in ("up", "none") else "!!"
        self.log(f"{sign} проверка {name} («{t['name']}»): {result or 'нет итога'}"
                 + (f", {answer}" if answer else ""))
        return {**rec, "checking": False}

    def _swap_from(self, tid, name):
        """Когда запущен живой процесс туннеля tid (_side_started), если
        добавленный конфиг name — тот, с которым его перезапустит _apply окна;
        иначе 0.0."""
        started = self._side_started(tid)
        return started if started and self._in_use().get(tid) == name else 0.0

    def _await_swap(self, tid, started):
        """Ждёт до SWAP_WAIT, пока процесс туннеля tid, запущенный в started,
        не сменится новым. Проверка добавленного конфига шла раньше замены:
        временный sing-box с ключом нового конфига работал рядом с новым
        процессом и уводил у него сервер — 13 октября тот после замены 15 с не
        соединялся. После перезапуска _run_test находит процесс по ключу и
        спрашивает его. Не дождались — проверяем как есть."""
        deadline = time.monotonic() + SWAP_WAIT
        while self._side_started(tid) == started and time.monotonic() < deadline:
            time.sleep(0.25)

    def _await_settled(self, tid):
        deadline = time.monotonic() + SWAP_WAIT
        while not self.prober.stop_event.is_set():
            started = self._side_started(tid)
            now = time.monotonic()
            left = min(started + probe.SIDE_SETTLE, deadline) - now
            if not started or left <= 0:
                return
            time.sleep(min(left, probe.SETTLE_PAUSE))

    def _trial_lock(self, tid):
        with self._tests_lock:
            return self._trial_locks.setdefault(tid, threading.Lock())

    def _test_running(self, t, config, what, alone):
        if alone:
            return None
        twin = (self._side_with_profile(config) if t.get("proto") == "vless" else
                self.tunnel.side_with_key(config["interface"].get("privatekey")))
        if twin:
            self.log(what + f"работающий процесс {twin} — спрашиваю его")
            return self.prober.check_one(twin, self.tunnel.delay)
        return None

    @contextlib.contextmanager
    def _test_slot(self, t, config, what, alone):
        lock = self._trial_lock(t["id"])
        while not lock.acquire(timeout=probe.SETTLE_PAUSE):
            running = self._test_running(t, config, what, alone)
            if running is not None:
                yield running
                return
        try:
            yield None
        finally:
            lock.release()

    def _run_test(self, t, name, alone=False, settle=False):
        """(итог, ответ) конфига name туннеля t.

        Тот же ключ уже работает в боковом процессе — проверка этого туннеля
        пробером: второй процесс с ним увёл бы у живого сервер. Иначе —
        временный sing-box (Tunnel.trial). alone — временный всегда: у запасного
        конфига основного (_fallback) ключ бывает тот же, что у не везущего
        основного, и пробер мерил бы тот самый процесс, от которого уходим.
        Полный — конфиг основного туннеля или с 0.0.0.0/0; «по списку» без DNS и домена в «пускать» — none без запуска.
        """
        if t.get("proto") == "vless":
            return self._run_test_vless(t, name, alone, settle)
        conf = _read_conf(t["id"], name)
        if conf is None:
            return "error", "конфиг не читается"
        return self._check_conf(t, conf, f"→ проверка {name}.conf («{t['name']}»): ",
                                alone, settle)

    def _check_conf(self, t, conf, what, alone, settle=False, local_errors=False):
        running = self._test_running(t, conf, what, alone)
        if running is not None:
            return running
        full = t["mode"] == "all" or buildconfig.is_full(conf)
        host = probe._probe_host(t) if t["mode"] == "list" else ""
        dns = next(iter(buildconfig.conf_dns(conf)), "")
        if not (full or dns or host):
            return "none", ""
        # Что именно спрашиваем (probe.trial_check): без этого «сервер не отвечает»
        # не отличить мёртвый сервер от молчащего DNS или сайта.
        self.log(what + "временный sing-box, " + (
            "HTTP 204 через туннель" if full
            else f"DNS туннеля {dns} — имя {host or probe.DNS_ASK_NAME}" if dns
            else f"HTTPS к {host}"))
        with self._test_slot(t, conf, what, alone) as running:
            if running is not None:
                return running
            if settle:
                self._await_settled(t["id"])
            running = self._test_running(t, conf, what, alone)
            if running is not None:
                return running
            with self.tunnel.trial(t["id"], conf) as (link, err):
                if err:
                    return ("local_error" if local_errors else "error"), err
                return probe.trial_check(link, full, host, dns)

    def _run_test_vless(self, t, name, alone=False, settle=False):
        try:
            profile = subscriptions.find_profile(subscriptions.load(), name)
        except (OSError, ValueError) as exc:
            return "error", str(exc)
        if profile is None:
            return "error", "профиль не найден"
        what = f"→ проверка {name} («{t['name']}»): "
        running = self._test_running(t, profile, what, alone)
        if running is not None:
            return running
        v = proxy.fields(profile)
        self.log(what + f"временный sing-box, {profile['proto']} {v['server']}:{v['server_port']}")
        if settle:
            self._await_settled(t["id"])
        running = self._test_running(t, profile, what, alone)
        if running is not None:
            return running
        with self.tunnel.trial_vless(t["id"], profile) as (link, err):
            if err:
                return "error", err
            return probe.trial_check(link, True, "", "")

    def _side_with_profile(self, profile):
        if self.tunnel.uplink is None:
            return None
        mark = proxy.fingerprint(profile)
        for side in self.tunnel.sides:
            source = side.running_source
            if source and len(source) == 2 and source[1] == mark and side.alive():
                return side.tid
        return None

    _singbox_cached = None

    @classmethod
    def _singbox_version(cls):
        """Версия sing-box. Спрашиваем один раз: бинарник между запусками
        службы не меняется, а запуск процесса на каждый опрос статуса —
        это раз в две секунды на пустом месте."""
        if cls._singbox_cached is not None:
            return cls._singbox_cached
        cls._singbox_cached = ""
        try:
            out = subprocess.run(
                [paths.SINGBOX, "version"], capture_output=True, text=True,
                timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            first = (out.stdout or "").strip().splitlines()
            if first:
                # «sing-box version 1.14.0-lx.35» → «1.14.0-lx.35»
                parts = first[0].split()
                cls._singbox_cached = parts[-1] if parts else ""
        except Exception:
            pass
        return cls._singbox_cached

    def _do_start(self, profile="", reconnect=False, retries=0, wake=False, only="",
                  failover=False, auto=False, keep_guard=False, boot=False):
        """Поднимает туннель (_start_locked). Переподключение сторожа берёт
        замок без ожидания: занято — значит, человек или правка уже делают своё.
        Команда человека и автозапуск — через _command."""
        if not reconnect:
            return self._command(
                ("start", profile, wake, only),
                lambda: self._start_locked(profile, retries=retries, wake=wake,
                                           only=only, failover=failover,
                                           auto=auto, keep_guard=keep_guard,
                                           fresh=True, boot=boot))
        if not self.lock.acquire(blocking=False):
            return {"ok": False, "error": f"уже идёт: {self.busy or 'операция'}"}
        try:
            return self._start_locked(profile, reconnect=True, retries=retries,
                                      only=only, failover=False,
                                      keep_guard=keep_guard)
        finally:
            self.lock.release()

    def _command(self, key, run):
        """start/stop человека: run() под замком, ответ — его.

        Идущую операцию ждёт (APPLY_WAIT), а не отказывает «уже идёт»: правка
        конфига на лету или прошлый щелчок не должны съедать команду. Та же
        команда (key), что уже идёт, — её итог: двойной «Включить» не собирает
        второй раз. stop ставит Tunnel.cancel — идущее включение бросает на
        следующем шаге. Замок отдаётся не по очереди: выполняется последняя
        пришедшая, а та, что дождалась замка после неё, отвечает cancelled. Отмена —
        не ошибка (ok): трей и окно не показывают её и сразу берут статус."""
        queued = time.monotonic()
        cur = self._running
        if cur is not None and cur["key"] == key:
            if cur["done"].wait(APPLY_WAIT):
                return cur["reply"]
            return {"ok": False, "error": f"уже идёт: {self.busy or 'операция'}"}
        # Решение человека — с момента, как оно пришло: круг сторожа, начатый
        # раньше, уже не в силе, даже пока команда ждёт замка.
        with self._cmd_lock:
            self._human += 1
            self._cmd += 1
            mine = self._cmd
        if key[0] == "stop":
            self.tunnel.cancel.set()
        if not self.lock.acquire(timeout=APPLY_WAIT):
            return {"ok": False, "error": f"уже идёт: {self.busy or 'операция'}"}
        self._mark("очередь команды", queued, key[0], src=True)
        began = time.monotonic()
        rec = {"key": key, "done": threading.Event(),
               "reply": {"ok": True, "cancelled": True}}
        try:
            if mine == self._cmd:
                self.tunnel.cancel.clear()
                self._running = rec
                rec["reply"] = run()
            self._mark("ответ команды", began,
                       "ok" if rec["reply"].get("ok") else "ошибка", src=True)
            return rec["reply"]
        finally:
            # Отмена отработала или опоздала: старая не должна сорвать переподключение
            # сторожа или перезапуск правки.
            self.tunnel.cancel.clear()
            self._running = None
            rec["done"].set()
            self.lock.release()

    def _start_locked(self, profile="", reconnect=False, retries=0, wake=False, only="",
                      failover=False, keep_guard=False, auto=False, fresh=False,
                      boot=False):
        """Поднимает туннель; замок уже взят. reconnect — сначала снять текущий:
        без этого start принял бы живой процесс за «уже работает» и ничего не
        сделал. retries — сколько повторов взвести, если не поднимется. Взводим
        под замком: иначе переподключение, заставшее «Выключить» человека,
        потом включило бы VPN обратно. wake — «Включить» человека или
        автозапуск: ничего не включено — включить всё (_wake_all). apply его не
        ставит: выключенный последним туннель включился бы обратно. only —
        ⏻ плитки при выключенном VPN: включён один этот туннель (_only), не
        поднялся — флаги как были. Отмена (Tunnel.CANCELLED) — уборка как
        при ошибке, но без last_error и повторов."""
        try:
            # Круг сторожа мог начаться до остановки службы и дождаться замка
            # после неё: поднятый тогда туннель уже некому было бы снять.
            if reconnect and self.prober.stop_event.is_set():
                return {"ok": False, "error": "служба останавливается"}
            if reconnect and self._round_human != self._human:
                return {"ok": False, "error": "человек уже решил сам"}
            self._cancel_early_trial()
            if not reconnect:
                self._retry_left = 0
                self._retry_only = ""
                self._boot_pending = ""
            if not self._any_conf():
                # Свежая установка: трей на первом запуске (_bring_up) и автоподключение
                # жмут «Включить» сами. Включать нечего — это не сбой: с last_error окно
                # показывало «Не запускается», а значок трея — красный, хотя человек
                # ещё ничего не добавил. Окно само говорит «Добавьте конфиг».
                self.last_error = ""
                self.log("→ конфигов нет — включать нечего")
                return {"ok": False, "error": NO_CONFS}
            self.busy = "переподключаю" if reconnect else "включаю"
            self._spare_due = 0.0
            was_up = keep_guard or (reconnect and (
                self.tunnel.uplink is not None or self._guard_on()))
            if reconnect:
                self._flush_paths()
                self.tunnel.stop()
            began = time.monotonic()
            was = None
            picked, auto_was = "", None
            command = self._cmd
            if only:
                target, err = None, ""
                if not reconnect:
                    try:
                        _data, target = self._load_target(only)
                        err = ("" if tunnels.active_conf(target)
                               else f"у «{target['name']}» нет конфига")
                    except ValueError as exc:
                        err = str(exc)
                if err:
                    self.last_error = err
                    self.log(f"!! {err}")
                    return {"ok": False, "error": err}
                route = (self._physical_route()
                         if self.tunnel.uplink is None else "")
                where = target["name"] if target is not None else only
                if route == winnet.ROUTE_FAILED:
                    self.last_error = tunnel.ROUTE_UNKNOWN
                    self.log(f"→ только «{where}»: {tunnel.ROUTE_UNKNOWN}")
                    return {"ok": False, "error": tunnel.ROUTE_UNKNOWN}
                if route == winnet.ROUTE_NONE:
                    if self._retry_only != only:
                        self._retry_left = retries or RECONNECT_TRIES
                    self._retry_only = only
                    self.last_error = tunnel.NO_ROUTE
                    self.log(f"→ только «{where}»: {tunnel.NO_ROUTE} — жду сеть")
                    return {"ok": False, "error": tunnel.NO_ROUTE,
                            "retrying": True}
                if not err:
                    was, err = self._only(only)
            else:
                err = self._wake_all() if wake else ""
            if boot and not err and self.tunnel.uplink is None:
                route, iface, _ = winnet.route_status()
                if route == winnet.ROUTE_FAILED:
                    err = tunnel.ROUTE_UNKNOWN
                elif route == winnet.ROUTE_NONE or iface is None or not winnet.iface_addrs(iface):
                    self._boot_pending = "route" if retries else ""
                    err = tunnel.NO_ROUTE
            if (auto and not err and not profile and not reconnect
                    and self.tunnel.uplink is None):
                picked, auto_err, auto_was = self._auto_select(only)
                if auto_err:
                    if (self.tunnel.cancel.is_set()
                            or self.prober.stop_event.is_set()):
                        self.last_error = auto_err
                        self.log(f"!! автоподбор профиля: {auto_err}")
                        if retries:
                            self._retry_left = retries
                        if was:
                            self._restore_flags(was)
                        return {"ok": False, "error": auto_err}
                    self.log(f"!! автоподбор профиля: {auto_err} — поднимаю "
                             f"с текущим active")
                    picked = ""
                if picked:
                    self.log(f"→ автоподбор профиля: «{picked}» отвечает")
            start_route = ""
            temporary_dns = False
            if fresh and self.tunnel.uplink is None:
                # Ручное включение после простоя — новый сеанс: DoH пробуем снова.
                self._reset_dns_fallback()
            if not err:
                if boot:
                    self.log("→ начинаю автоподключение")
                err = self.tunnel.start(profile)
                start_route = getattr(self.tunnel, "start_route", "")
                temporary_dns = getattr(self.tunnel, "start_dns_temporary", False)
            if err and only and was is not None and start_route:
                self._restore_flags(was)
                if start_route == winnet.ROUTE_NONE:
                    if self._retry_only != only:
                        self._retry_left = retries or RECONNECT_TRIES
                    self._retry_only = only
                    self.last_error = tunnel.NO_ROUTE
                    self.log(f"!! {tunnel.NO_ROUTE} — жду сеть")
                    return {"ok": False, "error": tunnel.NO_ROUTE,
                            "retrying": True}
                self.last_error = tunnel.ROUTE_UNKNOWN
                self.log(f"!! {tunnel.ROUTE_UNKNOWN}")
                return {"ok": False, "error": tunnel.ROUTE_UNKNOWN}
            if not err and failover and self.tunnel.main is not None:
                self._spare_cmd = command
                self._spare_due = time.monotonic()
            took = time.monotonic() - began
            if err == tunnel.CANCELLED:
                self.log(f"→ включение отменено через {took:.1f} с — убираю")
                self.tunnel.stop()
                guard_err = "" if was_up else self._release_guard()
                if auto_was:
                    self._restore_active(auto_was, picked)
                if was:
                    self._restore_flags(was)
                if guard_err:
                    self.last_error = guard_err
                    return {"ok": False, "error": guard_err}
                return {"ok": True, "cancelled": True}
            self.last_error = err
            if err:
                self.log(f"!! {err} (за {took:.1f} с)")
                if retries:
                    self._retry_left = retries
                    if boot and temporary_dns:
                        self._boot_pending = "dns"
                # Наполовину поднятое состояние опаснее выключенного: маршруты
                # уже могли встать. Убираем за собой сразу, а не ждём человека.
                self.tunnel.stop()
                guard_err = "" if was_up else self._release_guard()
                if auto_was:
                    self._restore_active(auto_was, picked)
                if was:
                    self._restore_flags(was)
                if guard_err:
                    self.last_error = guard_err
                    return {"ok": False, "error": guard_err}
                return {"ok": False, "error": err}
            self.log(f"→ туннель поднят за {took:.1f} с")
            # Туннель новый: таймауты и паузы перезапуска прошлого сеанса — от
            # старой сети. Иначе два таймаута через мёртвый кабель и один на Wi-Fi
            # перезапускали свежий туннель, а упавший на новой сети ждал DEAD_GAP.
            self._dead_hits = ()
            self._long_hits, self._conn_tid, self._long_said = (), {}, set()
            self._main_tried = frozenset()
            self._side_after, self._side_noted = {}, {}
            self._side_said = set()
            self._back_at = 0.0
            self._back_wait = 0.0
            self._silent_at = 0.0
            self._kicked, self._fallback_at = (), {}
            with self._cmd_lock:
                self._spares_next = {}
            # Личный мог не подняться: проверка выхода на подъёме должна знать
            # это до первого круга сторожа, иначе увидит «утечку».
            self.prober.new_route()
            self.prober.set(out=self.tunnel.out_now())
            for side in self.tunnel.sides:
                if side.alive():
                    self._test_active(side.tid)
            return {"ok": True}
        finally:
            self._probe_now()
            self.busy = ""

    @staticmethod
    def _any_conf(enabled_only=False):
        """Хоть у одного туннеля есть .conf. Испорченный tunnels.json — True:
        причину скажет сборка."""
        try:
            return any(tunnels.list_confs(t["id"], t.get("proto", "wg"))
                       for t in tunnels.load()["tunnels"]
                       if not enabled_only or t.get("enabled", True))
        except ValueError:
            return True

    @staticmethod
    def _physical_route():
        return winnet.route_status()[0]

    def _only(self, tunnel):
        """Включён только tunnel, остальные выключены — одной записью: общая
        кнопка дальше включает этот набор. (прежние флаги {id: enabled}, '') или
        (None, ошибка). Живой VPN — отказ: start его не пересобрал бы, флаги
        легли бы на диск мимо работающего набора."""
        if self.tunnel.uplink is not None:
            return None, "VPN уже включён"
        try:
            data, t = self._load_target(tunnel)
            if not tunnels.active_conf(t):
                return None, f"у «{t['name']}» нет конфига"
        except ValueError as exc:
            return None, str(exc)
        was = {"flags": {x["id"]: x["enabled"] for x in data["tunnels"]},
               "kill_switch_main": data.get("kill_switch_main")}
        main = tunnels.main_on(data) or tunnels.guard_main(data)
        for x in data["tunnels"]:
            x["enabled"] = x is t
        data.pop("kill_switch_main", None)
        if t["mode"] == "list" and data.get("kill_switch") and main is not None:
            data["kill_switch_main"] = main["id"]
        r = self._save_tunnels(data, f"включаю только {t['id']}")
        if not r["ok"]:
            return None, f"флаги туннелей не записать: {r['error']}"
        return was, ""

    def _restore_flags(self, was):
        """Флаги до _only: не поднявшийся VPN не оставляет выключенными остальные."""
        try:
            data = tunnels.load()
        except ValueError as exc:
            self.log(f"!! флаги туннелей не вернуть: {exc}")
            return
        for x in data["tunnels"]:
            if x["id"] in was["flags"]:
                x["enabled"] = was["flags"][x["id"]]
        data.pop("kill_switch_main", None)
        if was.get("kill_switch_main"):
            data["kill_switch_main"] = was["kill_switch_main"]
        r = self._save_tunnels(data, "VPN не поднялся — флаги туннелей как были")
        if not r["ok"]:
            self.log(f"!! флаги туннелей не вернуть: {r['error']}")

    def _restore_active(self, prev, picked):
        tid = prev.tunnel
        try:
            with tunnels.LOCK:
                data = tunnels.load()
                t = tunnels.find(data, tid)
                if (t is None or (t.get("active") or "") != picked
                        or self._active_choices.get(tid) is not prev.token):
                    return
                self._write_active(data, t, prev.previous)
        except (OSError, ValueError) as exc:
            self.log(f"!! прежний профиль не вернуть: {exc}")

    def _write_active(self, data, t, name):
        previous = t.get("active") or ""
        t["active"] = name
        tunnels.save(data)
        choice = object()
        self._active_choices = {**self._active_choices, t["id"]: choice}
        return _ActiveChoice(t["id"], previous, choice)

    def _wake_all(self):
        """Нет включённого туннеля с конфигом — включает все: выключенный
        основной и «по списку», кроме пересекающихся с уже включённым (_clashing), а
        основного нет — им становится первый полный без «пускать» (_promote;
        решение пользователя 10.10.2026). Есть хоть один — флаги как
        сохранены. '' или текст ошибки записи; испорченный файл скажет start."""
        try:
            data = tunnels.load()
        except ValueError:
            return ""
        if any(t["enabled"] and tunnels.list_confs(t["id"], t.get("proto", "wg"))
               for t in data["tunnels"]):
            return ""
        off = [t for t in data["tunnels"] if not t["enabled"]]
        if not off:
            return ""
        main_woken = any(t["mode"] == "all" and t["enabled"] for t in data["tunnels"])
        first_main = next((t for t in off if t["mode"] == "all" and
                           tunnels.list_confs(t["id"], t.get("proto", "wg"))), None)
        for t in off:
            # Пересекающиеся — только первый по файлу: второй — заменой из окна.
            if t["mode"] == "all":
                t["enabled"] = not main_woken and (first_main is None or t is first_main)
                main_woken = main_woken or t["enabled"]
            else:
                t["enabled"] = not self._clashing(data, t)
        woke = [t["id"] for t in off if t["enabled"]]
        if not woke:
            return ""
        up = self._promote(data)
        r = self._save_tunnels(data, "включённых туннелей нет — включаю: "
                                     + ", ".join(woke))
        if not r["ok"]:
            return f"флаги туннелей не записать: {r['error']}"
        self._log_promoted(up)
        return ""

    def _apply(self):
        """Правка конфигов — на живой VPN (решение #14): боковые со сменившимся
        конфигом, вкл/выкл туннеля, списки и смена основного — на лету
        (Tunnel.reload_sides), tun и интернет не падают. Сменилось то, что держит
        основной процесс, — выключение и включение тут же. Выключенный VPN не
        включаем: правка подхватится на включении. Идущую операцию ждёт
        (APPLY_WAIT): правка уже на диске, и после неё собирается заново — подряд
        несколько правок не теряются. Полный перезапуск — под тем же замком:
        иначе вторая правка между stop и start видела выключенный VPN («off»), а
        start сторожа или человека — отказ."""
        if not self.lock.acquire(timeout=APPLY_WAIT):
            return {"ok": False, "error": f"уже идёт: {self.busy or 'операция'}"}
        try:
            return self._apply_locked()
        finally:
            self.lock.release()

    def _apply_locked(self, failover=False):
        """Правка конфигов на поднятый VPN (_apply); замок уже взят.
        Ответ sides — когда sing-box уже принял rule-set (Tunnel._write_sets);
        отказ — полный перезапуск тут же: правка уже наполовину на VPN.
        Удалён последний конфиг — VPN выключается (empty): включать нечего, и это
        не сбой — окно говорит «Добавьте конфиг», а не ошибку NO_CONFS."""
        self._cancel_early_trial()
        if self.tunnel.uplink is None:
            return {"ok": True, "applied": "off"}
        if not self._any_conf(enabled_only=True):
            self._human += 1
            self.log("→ включённых туннелей с конфигом нет — выключаю VPN")
            self._stop_locked()
            return {"ok": True, "applied": "off", "empty": True}
        try:
            with tunnels.LOCK:
                data = tunnels.load()
                killguard.apply(data, winnet.tun_index(paths.TUN_IP))
        except (OSError, ValueError) as exc:
            self.log(f"!! системный kill-switch не обновлён: {exc}")
            return {"ok": False, "error": "Не удалось обновить системную блокировку трафика"}
        plan = self.tunnel.live_plan()
        # Круг сторожа, начатый до правки, увидел бы перезапускаемый
        # процесс лежащим и перезапустил бы его сам.
        self._human += 1
        main = self.tunnel.main_id
        done = self.tunnel.reload_sides(plan) if plan else None
        if done is not None:
            errs = [err for _, err in done if err]
            for side, err in done:
                if err:
                    self.log(f"!! {err}")
                self._forget_side(side)
            # Выход мог смениться и без процессов: основной стал «по списку».
            # Замер выхода — от прежнего: direct без основного горел бы
            # «запасным выходом» нового до конца перепроверки.
            if done or self.tunnel.main_id != main:
                self.prober.set(out=self.tunnel.out_now(), exit_state="unknown",
                                exit_is_peer=False)
                self.prober.remeasure()
            return {"ok": not errs, "applied": "sides",
                    "restarted": [side.tid for side, _ in done],
                    **({"error": "; ".join(errs)} if errs else {})}
        self.log("→ на лету не применить (сменилось то, что держит основной процесс, "
                 "или sing-box не принял правила) — перезапускаю VPN")
        keep_guard = self.tunnel.uplink is not None
        self._stop_locked()
        return {**self._start_locked(failover=failover, keep_guard=keep_guard),
                "applied": "full"}

    def _forget_side(self, side):
        """Таймауты и пауза перезапуска процесса — от старого конфига."""
        self._forget_hits(side.tid)
        self._side_after.pop(side.tid, None)
        self._side_noted.pop(side.tid, None)
        self._side_said.discard(side.tid)
        self._long_said.discard(side.tid)
        self._kicked = tuple(tid for tid in self._kicked if tid != side.tid)
        if side.tid == self.tunnel.main_id:
            self._back_wait = 0.0
        self._fallback_at = {k: v for k, v in self._fallback_at.items() if k != side.tid}

    def _do_stop(self):
        """«Выключить» человека: идущее включение отменяет (_command)."""
        reply = self._command(
            ("stop",),
            lambda: self._stop_locked(release_guard=True, probe=False))
        self._probe_now()
        return reply

    def _stop_locked(self, release_guard=False, probe=True):
        """Снимает туннель; замок уже взят."""
        try:
            self._cancel_early_trial()
            self._retry_left = 0
            self._retry_only = ""
            self._boot_pending = ""
            self._spare_due = 0.0
            self._spare_cmd = 0
            self._manual_until = 0.0
            self.busy = "выключаю"
            self._flush_paths()
            self.tunnel.stop()
            self.prober.new_route()
            if release_guard:
                guard_err = self._release_guard()
                if guard_err:
                    return {"ok": False, "error": guard_err}
                self._forget_scope()
            self.last_error = ""
            return {"ok": True}
        finally:
            if probe:
                self._probe_now()
            self.busy = ""

    def _guard_on(self):
        try:
            return killguard.enabled(tunnels.load())
        except (OSError, ValueError):
            return False

    def _uplink_ready(self, iface):
        if self._guard_on():
            return iface is not None and bool(winnet.iface_addrs(iface))
        return winnet.passes_traffic(iface)

    def _release_guard(self, tries=1, remember=False):
        for attempt in range(tries):
            try:
                killguard.release()
                return ""
            except OSError as exc:
                if attempt + 1 < tries:
                    continue
                self.log(f"!! системный kill-switch не снят: {exc}")
                if remember:
                    self.last_error = "Не удалось снять системную блокировку трафика"
                return "Не удалось снять системную блокировку трафика"
        return ""

    def _forget_scope(self):
        try:
            data = tunnels.load()
            if "kill_switch_main" not in data:
                return
            data.pop("kill_switch_main", None)
            r = self._save_tunnels(data, "защита снята — набор туннелей как есть")
            if not r["ok"]:
                self.log(f"!! защиту не забыть: {r['error']}")
        except (OSError, ValueError) as exc:
            self.log(f"!! защиту не забыть: {exc}")

    def _reset_dns_fallback(self):
        """Снова DoH: сеть сменилась или VPN включают заново.

        Отметка отказа DoH держится на диске, иначе перезапуск службы навсегда
        оставил бы TCP 53 — медленный путь вместо основного.
        """
        try:
            os.remove(paths.DNS_FALLBACK)
        except FileNotFoundError:
            return
        except OSError as exc:
            self.log(f"!! не сбросить DNS-резерв: {exc}")
            return
        self.log("→ DNS снова через DoH")

    def _dns_fallback(self, main):
        """DoH через туннель не отвечает, а выход жив: пересобрать на TCP 53.

        Два отказа подряд уже подтвердила проверка выхода: адрес через туннель
        есть, иначе молчание DNS лечил бы перезапуск, а не смена протокола.
        """
        if buildconfig.public_dns_type() != "https":
            return False
        try:
            paths.ensure_dirs()
            with open(paths.DNS_FALLBACK, "w", encoding="utf-8") as fh:
                fh.write("1\n")
        except OSError as exc:
            self.log(f"!! не отметить отказ DoH: {exc}")
            return False
        self.log(f"!! DoH через «{main.title}» не отвечает, а выход жив — "
                 f"пересобираю DNS на TCP 53")
        self._reconnect()
        try:
            winnet.flush_dns()
        except OSError as exc:
            self.log(f"!! кеш DNS не сброшен: {exc}")
        return True

    # ------------------------------------------------------------ сторож

    def _watch(self):
        """Переподключение, когда сеть под туннелем уже не та или sing-box упал.

        Туннель собирается под конкретную сеть: host-маршруты пиров идут
        через её шлюз, а имя корп-сервера в офисе резолвится во внутренний
        адрес, дома — во внешний. После перехода с кабеля на Wi-Fi или сна
        в другом месте старый сеанс висел полумёртвым, пока его не перезапустят
        руками. Сеть не опрашиваем заново: аплинк уже есть в снимке пробера.
        """
        seen, streak, retry_at = None, 0, 0.0
        # По часам стены: monotonic на Windows сон может не считать.
        # Отсчёт — от конца круга: долгое переподключение сном не считаем.
        last = time.time()
        while not self.prober.stop_event.wait(probe.FAST_EVERY):
            slept = self._note_sleep(last, time.time())
            if slept:
                # Круги до сна к сети после него не относятся: 12 октября в 21:08
                # два круга до сна и один после переподключили в ещё не поднятую сеть.
                seen, streak = None, 0
                self._wake_left = WAKE_CHECKS
            try:
                if slept:
                    self._wake_autostart()
                seen, streak, retry_at = self._watch_once(seen, streak, retry_at)
            except Exception as exc:                       # noqa: BLE001
                # Умри сторож — смену сети снова придётся лечить руками.
                self.log(f"!! сторож сети: {exc}")
            last = time.time()

    def _note_sleep(self, last, now):
        """Отметка в журнале, если между кругами сторожа компьютер спал. True — спал."""
        if now - last <= SLEEP_GAP:
            return False
        since = datetime.datetime.fromtimestamp(last).strftime("%H:%M:%S")
        self.log(f"→ компьютер спал {(now - last) / 60:.1f} мин (с {since})")
        return True

    def _wake_autostart(self):
        """Автоподключение и после сна, а не только при загрузке.

        26 октября в 17:59 VPN выключили перед гибернацией, в 01:07 крышку
        открыли — служба не перезапускалась, и туннель стоял выключенным при
        включённом автоподключении. Для человека открыть ноутбук — то же, что
        включить компьютер: галочка значит «включать». Повторы — как при
        загрузке: после сна сеть тоже поднимается не сразу."""
        if self.tunnel.uplink or self.busy or not self.autostart_enabled():
            return
        self.log("→ автоподключение после сна: включаю")
        self._do_start(retries=RECONNECT_TRIES, wake=True, auto=True)

    def _watch_once(self, seen, streak, retry_at):
        """Один круг сторожа. Принимает и возвращает его состояние:
        какую новую сеть видим, сколько кругов подряд и когда следующий повтор."""
        # Замок без busy — правка конфигов (_apply): трей не сереет, а сторож ждёт.
        if self.busy or self.lock.locked():
            return None, 0, retry_at
        self._round_human = self._human
        due_now = time.monotonic()
        if self._spare_due and due_now >= self._spare_due:
            if due_now < self._manual_until:
                self._spare_due = self._manual_until
            else:
                self._spare_due = 0.0
                self._spare_check(self._spare_cmd)
        st = self.prober.snapshot()
        cur = (st.get("iface"), st.get("gw") or "")
        had = self.tunnel.uplink
        if not had and st.get("out"):
            self.prober.set(out="")

        if self._retry_left:
            if had:                       # туннель уже подняли — повторы не нужны
                self._retry_left = 0
                self._retry_only = ""
                self._boot_pending = ""
            elif time.monotonic() >= retry_at:
                iface, gateway = winnet.default_route()
                ready = bool(gateway) and self._uplink_ready(iface)
                if not ready and not self._retry_only:
                    return None, 0, retry_at
                if not self.lock.acquire(blocking=False):
                    return None, 0, retry_at
                try:
                    if (self._round_human != self._human
                            or self.tunnel.cancel.is_set()
                            or self.prober.stop_event.is_set()):
                        return None, 0, retry_at
                    if self._boot_pending:
                        boot = self._boot_pending == "route"
                        self.log("→ аплинк готов для автоподключения" if boot else
                                 "→ повторяю автоподключение после временного сбоя DNS")
                        self._start_locked(retries=self._retry_left, wake=boot,
                                           auto=boot, keep_guard=self._guard_on(),
                                           fresh=boot, boot=boot)
                        retry_at = (0.0 if self._boot_pending
                                    else time.monotonic() + RECONNECT_GAP)
                        return None, 0, retry_at
                    # Не ниже нуля: «Выключить» между проверкой и уменьшением обнуляет
                    # счётчик, и -1 взводил бы повторы без конца.
                    self._retry_left = max(self._retry_left - 1, 0)
                    if not ready:
                        if not self._retry_left:
                            self._retry_only = ""
                            self.last_error = tunnel.NO_ROUTE
                        return None, 0, time.monotonic() + RECONNECT_GAP
                    self.log(f"→ ещё раз поднимаю туннель: повтор "
                             f"{RECONNECT_TRIES - self._retry_left} из {RECONNECT_TRIES}")
                    retry_at = self._reconnect(
                        retries=0, only=self._retry_only, locked=True)
                    if self.tunnel.uplink is not None:
                        self._retry_only = ""
                    if not self._retry_left and self.tunnel.uplink is None:
                        if self._retry_only:
                            self._retry_only = ""
                        else:
                            retry_at = self._failover_main(locked=True) or retry_at
                            if (not self._retry_left
                                    and self.tunnel.uplink is None
                                    and self._round_human == self._human
                                    and not self.tunnel.cancel.is_set()
                                    and not self.prober.stop_event.is_set()
                                    and self._guard_on()):
                                self._retry_left = 1
                                retry_at = time.monotonic() + RECONNECT_GAP
                finally:
                    self.lock.release()
            return None, 0, retry_at

        if not had:
            self._wake_left, self._uplink_lost = 0, False
            return None, 0, retry_at
        proc = self.tunnel.proc
        if proc is not None and proc.poll() is not None:
            self.log(f"!! sing-box завершился сам (код {proc.returncode}) — "
                     f"поднимаю заново")
            return None, 0, self._reconnect()
        if not cur[1]:
            self._uplink_lost = True
        elif self._uplink_lost:
            self._uplink_lost = False
            if cur == had:
                self.log(f"→ сеть вернулась: интерфейс {cur[0]}, шлюз {cur[1]} — "
                         f"проверяю основной")
                self._wake_left = WAKE_CHECKS
        # Новую сеть после сна переподключает разбор ниже, эту — проверка.
        if self._wake_left and cur[1] and cur == had and self._wake_dead(cur):
            return None, 0, self._reconnect()
        with self.log_lock:
            lines, side_lines = self._read_logs()
            self._count_paths(lines)
            if time.monotonic() >= self._paths_at:
                self._save_paths()
        if cur[1]:
            # Маршрут к пиру — раньше разбора таймаутов: без него пакеты
            # туннеля уходят в tun петлёй, и таймауты не от процесса. На новой
            # сети маршруты поставит переподключение.
            if cur == had:
                self.tunnel.mend_peer_routes()
            # Смену сети после этого всё равно проверяем ниже, счёт её
            # кругов не сбрасываем.
            self._mind_sides(side_lines, lines)
        else:
            # Без шлюза таймауты — от сети, а не от туннеля: не копим, иначе
            # они сработают сразу после её возвращения, и не перезапускаем —
            # без сети туннель не оживёт.
            self._dead_hits, self._long_hits = (), ()
        if not cur[1] or cur == had:
            if seen and streak >= UPLINK_SETTLE:
                self.log(f"→ сеть: интерфейс {seen[0]}, шлюз {seen[1]} пропала, так и "
                         f"не пропустив трафик — остаюсь на прежней")
            elif seen:
                self.log(f"→ сеть моргнула: интерфейс {seen[0]}, шлюз {seen[1]} "
                         f"продержалась {streak} из {UPLINK_SETTLE} кругов — "
                         f"остаюсь на прежней")
            return None, 0, retry_at
        streak = streak + 1 if cur == seen else 1
        if streak < UPLINK_SETTLE:
            if streak == 1:
                self.log(f"→ вижу новую сеть: интерфейс {cur[0]}, шлюз {cur[1]} "
                         f"— жду {UPLINK_SETTLE} кругов, прежде чем переподключать")
            return cur, streak, retry_at
        # 14 октября в 15:17 сторож перешёл на Ethernet без сети (DHCP не отдал DNS,
        # «unreachable net») и уронил VPN, который работал через Wi-Fi. На новую
        # сеть — только когда через неё открывается соединение наружу; пока нет,
        # проверяем каждый круг, прежний аплинк не трогаем.
        if not self._uplink_ready(cur[0]):
            if streak == UPLINK_SETTLE:
                self.log(f"→ сеть: интерфейс {cur[0]}, шлюз {cur[1]} не пропускает "
                         f"трафик — остаюсь на прежней, пока не пропустит")
            return cur, streak, retry_at
        self.log(f"→ сеть сменилась: интерфейс {had[0]}, шлюз {had[1]} → "
                 f"интерфейс {cur[0]}, шлюз {cur[1]} — переподключаю")
        # Новая сеть: DoH мог отказать из-за прежней, пробуем основной путь.
        self._reset_dns_fallback()
        return None, 0, self._reconnect()

    def _wake_dead(self, cur):
        """Проверка основного после сна (WAKE_CHECKS) на прежней сети cur.
        True — не ответил ни разу, пора переподключать."""
        main = self.tunnel.main
        if main is None or self.tunnel.delay(buildconfig.via_tag(main.tid)) is not None:
            self._wake_left = 0
            return False
        # Сама сеть ещё не пропускает трафик — туннель тут ни при чём, ждём её.
        if not winnet.passes_traffic(cur[0]):
            return False
        self._wake_left -= 1
        if self._wake_left:
            return False
        self.log(f"!! после сна «{main.title}» не отвечает — переподключаю")
        return True

    @staticmethod
    def _mains(data):
        return [t for t in data["tunnels"] if t["mode"] == "all"
                and tunnels.list_confs(t["id"], t.get("proto", "wg"))]

    def _failover_main(self, verify=False, locked=False):
        try:
            data = tunnels.load()
        except ValueError:
            return None
        cur = tunnels.main_tunnel(data)
        if cur is None:
            return None
        owned = False
        if not verify and not locked:
            if not self.lock.acquire(blocking=False):
                return None
            owned = True
        if not verify and (self._round_human != self._human
                or self.tunnel.cancel.is_set()
                or self.prober.stop_event.is_set()):
            if owned:
                self.lock.release()
            return None
        try:
            tried = self._main_tried | {cur["id"]}
            self._main_tried = tried
            nxt = None
            for candidate in self._mains(data):
                if candidate["id"] in tried:
                    continue
                if verify:
                    if (self._round_human != self._human or self.tunnel.cancel.is_set()
                            or self.prober.stop_event.is_set()):
                        return None
                    name = self._in_use(data).get(candidate["id"])
                    if not name:
                        continue
                    stamp = self._conf_stamp(candidate["id"], name,
                                             candidate.get("proto", "wg"))
                    result = self._finish_test(candidate, name, alone=True)
                    if (self._round_human != self._human or self.tunnel.cancel.is_set()
                            or self.prober.stop_event.is_set()
                            or data != tunnels.load()
                            or stamp != self._conf_stamp(
                                candidate["id"], name, candidate.get("proto", "wg"))):
                        return None
                    if result["result"] != "up":
                        tried = tried | {candidate["id"]}
                        self._main_tried = tried
                        continue
                nxt = candidate
                break
            if nxt is None:
                return None
            if verify and self._spare_works(cur["id"]):
                self._kicked = tuple(tid for tid in self._kicked if tid != cur["id"])
                self._main_tried = frozenset()
                self.last_error = ""
                self.log(f"→ «{cur['name']}» снова везёт — другой основной не включаю")
                return time.monotonic() + RECONNECT_GAP
            if verify:
                self.log(f"!! «{cur['name']}» не работает после повторов — "
                         f"основным ставлю «{nxt['name']}»")
                retry_at = self._reconnect(only=nxt["id"])
            else:
                self.log(f"!! «{cur['name']}» не работает после повторов — "
                         f"основным ставлю «{nxt['name']}»")
                err = self._only(nxt["id"])[1]
                if err:
                    self.log(f"!! основной не переключить: {err}")
                    return None
                retry_at = self._reconnect(locked=True)
        finally:
            if owned:
                self.lock.release()
        if verify and not self._spare_works(nxt["id"]):
            self._main_tried = tried
        return retry_at

    def _read_logs(self):
        """Новые строки: (основного журнала, журналов обоих туннелей). Порознь:
        трафик туннелей виден в обоих, и в статистику адресов идёт только основной."""
        starts = [self.tunnel.log_start] + [s.log_start for s in self.tunnel.sides]
        # Позиции прошлых запусков больше не нужны.
        self._log_at = {k: v for k, v in self._log_at.items() if k in starts}
        return (self._read_log(starts[0]),
                [(s.tid, self._read_log(s.log_start)) for s in self.tunnel.sides])

    def _read_log(self, start):
        """Новые целые строки журнала sing-box с прошлого круга, только запуска
        start (log_start процесса): старые ошибки прошлого сеанса в том же
        файле не в счёт."""
        if start is None:
            return []
        pos = self._log_at.get(start, start[1])
        try:
            with open(start[0], "rb") as fh:
                fh.seek(pos)
                data = fh.read(LOG_TAIL_BYTES)
        except OSError:
            return []
        # Недописанную строку оставляем до следующего круга; кусок без единого
        # перевода строки во всю длину пропускаем, иначе чтение встанет.
        end = data.rfind(b"\n") + 1
        if not end and len(data) == LOG_TAIL_BYTES:
            end = len(data)
        self._log_at[start] = pos + end
        return data[:end].decode("utf-8", "replace").splitlines()

    def _dead_tunnels(self, sides, lines):
        """{id туннеля: таймауты (время круга, id, адрес)} туннелей, через которые
        за DEAD_WINDOW не открылось DEAD_HITS соединений.
        Паузу DEAD_GAP не смотрит: это решает сторож."""
        now = time.monotonic()
        hits = [h for h in self._dead_hits if now - h[0] < DEAD_WINDOW]
        for tid, chunk in sides:
            for line in chunk:
                m = DEAD_RE.search(line)
                if m:
                    hits.append((now, tid, m.group(1).rpartition(":")[0]))
        self._dead_hits = tuple(hits)
        dead = {}
        for tid in {h[1] for h in hits}:
            mine = [h for h in hits if h[1] == tid]
            if len(mine) >= DEAD_HITS:
                dead[tid] = ("timeout", mine)
        for tid, mine in self._long_dead(sides, lines, now).items():
            dead.setdefault(tid, ("closed", mine))
        return dead

    def _long_dead(self, sides, lines, now):
        tags = {side.tag: side.tid for side in self.tunnel.sides}
        conn = self._conn_tid
        for chunk in [lines] + [chunk for _, chunk in sides]:
            for line in chunk:
                m = CONN_ID_RE.search(line)
                if m:
                    tid = tags.get(buildconfig.ep_of_socks(m.group(2)))
                    if tid:
                        conn[m.group(1)] = (now, tid)
        seen = [h for h in self._long_hits if now - h[0] < LONG_WINDOW]
        for tid, chunk in [("", lines)] + list(sides):
            for line in chunk:
                m = LONG_CLOSED_RE.search(line)
                if not m or _closed_after(m) < LONG_CLOSED:
                    continue
                where = tid or conn.get(m.group(1), (0.0, ""))[1]
                if where:
                    seen.append((now, where, m.group(5).rpartition(":")[0]))
        self._long_hits = tuple(seen)
        self._conn_tid = {k: v for k, v in conn.items() if now - v[0] < CONN_KEEP}
        dead = {}
        for tid in {h[1] for h in seen}:
            mine = [h for h in seen if h[1] == tid]
            if len(mine) >= LONG_HITS:
                dead[tid] = mine
        return dead

    def _forget_hits(self, tid):
        self._dead_hits = tuple(h for h in self._dead_hits if h[1] != tid)
        self._long_hits = tuple(h for h in self._long_hits if h[1] != tid)

    def _mind_sides(self, sides, lines):
        """Упавший или мёртвый туннель — перезапуск только его процесса, не чаще
        DEAD_GAP. Пока основной не везёт, выход наружу напрямую: главное — чтобы
        интернет работал; с kill-switch — в block, мимо туннеля ничего (Tunnel.away).
        Везёт снова — выход обратно через него; не везёт и после перезапуска —
        запасные конфиги туннеля (_fallback)."""
        # Круг идёт секундами. Выключили, включили или правили конфиги за это время —
        # его таймауты и замеры от прежних процессов: 9 октября так сторож после
        # перезапуска назвал свежий процесс «не запущенным» и увёл выход на 17 с напрямую.
        if self._round_human != self._human:
            return
        if time.monotonic() < self._manual_until:
            return
        dead = self._dead_tunnels(sides, lines)
        main = self.tunnel.main
        out, carries = self.tunnel.out_now(), None
        if main and out not in buildconfig.AWAY_TAGS and main.tid in self._kicked:
            out = self._confirm_back(main, out)
        forced_failed = False
        prepared = None
        if main and out in buildconfig.AWAY_TAGS and main.alive():
            force = (main.tid in self._kicked
                     and self._back_forced.get(main.tid) != main.started)
            if force:
                self._back_forced = {**self._back_forced, main.tid: main.started}
                with self._prepare_spare(main, out) as result:
                    out, carries = self._try_back(main, out, RETRY_BACK_BUDGET)
                    if carries is False and result is not None:
                        try:
                            prepared = result.get_nowait()
                        except queue.Empty:
                            pass
                forced_failed = carries is False
            else:
                out, carries = self._try_back(main, out)
        # Перезапуск не помог: вероятнее лежит сервер, а не процесс.
        if (main and out in buildconfig.AWAY_TAGS and main.tid in self._kicked
                and (carries is False or not main.alive())):
            opts = {"prepared": prepared} if prepared is not None else {}
            if self._fallback(main, **opts):
                return
        self.prober.set(out=out)
        silent = (main is not None and main.alive()
                  and self._silent_main(main, out))
        for side in self.tunnel.sides:
            if self._round_human != self._human:
                return
            if forced_failed and side is main:
                continue
            hits = dead.get(side.tid)
            kind, hits = hits if hits else ("", None)
            # Живой основной, через который проверка не дошла: трафика через
            # него нет, и таймаутов в журнале не будет.
            stuck = side is main and (carries is False or silent)
            if side.alive() and not hits and not stuck:
                continue
            check = (hits and not stuck and side.alive()
                     and (kind == "closed"
                          or (side is main and out not in buildconfig.AWAY_TAGS)))
            if check and self.tunnel.delay(buildconfig.via_tag(side.tid)) is not None:
                # Лежит чужой адрес, а не туннель: выход не трогаем.
                self._forget_hits(side.tid)
                if kind == "closed" and side.tid not in self._long_said:
                    self._long_said.add(side.tid)
                    self.log(f"!! через «{side.title}» оборвались долгие соединения, "
                             f"но туннель отвечает — не перезапускаю")
                continue
            self._long_said.discard(side.tid)
            if side is main and out not in buildconfig.AWAY_TAGS:
                # Выход уводим сразу, без паузы: интернет не должен ждать перезапуска.
                away = self.tunnel.away()
                if self.tunnel.set_out(away):
                    out = away
                    self._mark("фактический away",
                               self._silent_at or time.monotonic(), away, src=True)
                    # Назад — не раньше BACK_EVERY: 7 октября одна удачная проверка
                    # через 2 с после увода возвращала трафик в полуживой туннель,
                    # и выход за 40 с метался пять раз.
                    self._back_at = time.monotonic() + BACK_EVERY
                    self._silent_at = 0.0
                    self.prober.set(out=out)
                    self.prober.remeasure()
                else:
                    actual = self.tunnel.out_now()
                    if actual and actual != out:
                        out = actual
                        self.prober.set(out=actual)
                        self.prober.remeasure()
                    self.log("!! не удалось увести выход в безопасный — "
                             "оставляю фактический маршрут")
            if side.tid in self._kicked and self._fallback(side):
                if side is main:
                    return
                continue
            now = time.monotonic()
            after = self._side_after.get(side.tid, 0.0)
            if now < after:
                if self._side_noted.get(side.tid) != after:
                    self._side_noted[side.tid] = after
                    self.log(f"!! туннель «{side.title}» не работает, но с прошлого "
                             f"перезапуска нет {DEAD_GAP:.0f} с, жду")
                continue
            # Таймауты того туннеля разобраны: чем бы ни кончилось, счёт заново.
            self._forget_hits(side.tid)
            why = self._side_down(side, kind, hits)
            if why:
                self._side_after[side.tid] = now + DEAD_GAP
                self._mark("перезапуск начат", now, kind or "процесс")
                self.log(f"!! {why} — перезапускаю процесс «{side.title}»")
                self._restart_side(side)

    def _side_down(self, side, kind, hits):
        """Что с туннелем, для журнала, или '' — туннель «по списку» всё-таки
        отвечает: его DNS ответил хоть чем-то. Таймауты тогда — к адресам, до
        которых этот сервер не достаёт (правила от другой сети), и перезапуск
        их не вылечит: раньше так процесс перезапускался каждые DEAD_GAP."""
        if not side.alive():
            if side.proc is None:
                return f"процесс «{side.title}» не запущен"
            return (f"процесс «{side.title}» завершился сам "
                    f"(код {side.proc.returncode})")
        if not hits:
            return f"через {side.tag} не дошла проверка выхода"
        now = time.monotonic()
        if kind == "closed":
            what = (f"через {side.tag} оборвались долгие соединения: "
                    f"{len(hits)} за {now - hits[0][0]:.0f} с, "
                    f"адреса: {', '.join(sorted({h[2] for h in hits}))}")
        else:
            what = (f"через {side.tag} соединения не открываются: таймаутов "
                    f"{len(hits)} за {now - hits[0][0]:.0f} с, "
                    f"адреса: {', '.join(sorted({h[2] for h in hits}))}")
        if side is not self.tunnel.main:
            said = self.prober.tunnel_answer(side.tid)
            if said:
                if side.tid not in self._side_said:
                    self._side_said.add(side.tid)
                    self.log(f"!! {what} — но «{side.title}» отвечает (DNS {said} за "
                             f"{time.monotonic() - now:.1f} с), не перезапускаю")
                return ""
            self._side_said.discard(side.tid)
        return what

    def _silent_main(self, main, out):
        """Процесс основного жив, выход через него, а probe не видит адреса или
        видит свой: на живом AWG-пире DEAD_RE молчит, и молчание иначе не
        заметить. True — так уже SILENT_GAP секунд, выход пора уводить."""
        going = out not in buildconfig.AWAY_TAGS
        dead = going and self.prober.tun_dns_dead()
        fails = self.prober.tun_dns_fails() if going else 0
        failing = fails >= DNS_FAIL_HITS
        if dead or failing:
            self._confirm_exit()
            if main.tid not in self._dns_said:
                self._dns_said.add(main.tid)
                why = ("молчит DNS" if dead
                       else f"DNS не отвечает {fails} раз подряд")
                self.log(f"!! {why} через «{main.title}» — проверяю выход, "
                         f"без подтверждения не увожу")
            if failing and main.tid not in self._dns_fast_said:
                self._dns_fast_said = self._dns_fast_said | {main.tid}
                self.log(f"!! DNS через «{main.title}» не отвечает {fails} раз "
                         f"подряд — проверяю выход сейчас")
        else:
            self._dns_said.discard(main.tid)
            self._dns_fast_said = self._dns_fast_said - {main.tid}
            self._confirm_ask = 0.0
        st = self.prober.snapshot()
        bad = (going
               and (st.get("check_seq") or 0) > 0
               and (not st.get("exit_ip") or st.get("exit_state") == "leak"))
        if dead or failing:
            if not self._exit_check_done(st):
                return False
            if not bad:
                self._silent_at = 0.0
                self._confirm_ask = 0.0
                if failing:
                    self._dns_fallback(main)
                if main.tid in self._dns_fast_said:
                    self._dns_fast_said = self._dns_fast_said - {main.tid}
                    self.log(f"· «{main.title}»: проверка выхода дошла — "
                             f"отказы DNS не повод уводить рабочий выход")
                return False
        if not bad:
            self._silent_at = 0.0
            return False
        now = time.monotonic()
        if not self._silent_at:
            self._silent_at = now
            return False
        if now - self._silent_at < (SILENT_FAST if (dead or failing) else SILENT_GAP):
            return False
        gen = self.prober.route_gen()
        ms = self.tunnel.delay(buildconfig.via_tag(main.tid))
        if (self._round_human != self._human
                or self.tunnel.cancel.is_set()
                or self.prober.stop_event.is_set()
                or self.prober.route_gen() != gen
                or main is not self.tunnel.main
                or self.tunnel.out_now() != out):
            return False
        if ms is not None:
            self._silent_at = 0.0
            self._dns_fast_said = self._dns_fast_said - {main.tid}
            return False
        why = f"отказов DNS подряд {fails}" if failing else "молчит DNS"
        self.log(f"!! через «{main.title}» нет выхода (проверка не видит адрес "
                 f"{now - self._silent_at:.0f} с, {why}) — "
                 f"увожу выход и перезапускаю")
        return True

    def _exit_check_done(self, st):
        gen = self.prober.route_gen()
        return bool(self._confirm_ask
                    and self._confirm_gen == gen
                    and st.get("check_gen") == gen
                    and (st.get("check_at") or 0) >= self._confirm_ask)

    def _confirm_exit(self):
        now = time.monotonic()
        gen = self.prober.route_gen()
        if self._confirm_ask and gen == self._confirm_gen:
            if self._exit_check_done(self.prober.snapshot()):
                return
            if now - self._confirm_ask < probe.CHECK_WAIT:
                return
        if now < self._confirm_at:
            return
        self._confirm_at = now + probe.TUN_DNS_EVERY
        self._confirm_ask = now
        self._confirm_gen = gen
        threading.Thread(target=self.prober.check_now,
                         kwargs={"wait": 0}, daemon=True).start()

    def _user_path_ok(self, st):
        return (self.prober.net_fresh()
                and st.get("exit_state") == "tunnel"
                and st.get("exit_is_peer"))

    def _confirm_back(self, main, out):
        """Возврат выхода на основной подтверждён только свежей сетевой
        проверкой пользовательского пути: ответ delay(via) говорит о живом
        сервере, но не о том, что через него идёт трафик."""
        st = self.prober.snapshot()
        if self._user_path_ok(st):
            self._kicked = tuple(tid for tid in self._kicked if tid != main.tid)
            self._back_wait = 0.0
            self.log(f"· «{main.title}»: выход через него подтверждён проверкой "
                     f"({st.get('exit_ip')})")
            return out
        now = time.monotonic()
        if not self._back_wait:
            self._back_wait = now + BACK_CONFIRM
            return out
        if now < self._back_wait:
            return out
        self._back_wait = 0.0
        away = self.tunnel.away()
        if not self.tunnel.set_out(away) and self.tunnel.out_now() != away:
            actual = self.tunnel.out_now()
            self.log("!! возврат выхода не подтвердился, а увести в безопасный "
                     "не удалось — оставляю фактический маршрут")
            return actual or out
        self.prober.set(out=away, exit_state="unknown", exit_is_peer=False)
        self.prober.remeasure()
        self._back_at = now + BACK_EVERY
        self.log(f"!! «{main.title}»: выход через него не подтвердился за "
                 f"{BACK_CONFIRM:.0f} с — увожу в безопасный")
        return away

    def _try_back(self, main, out, budget=0.0):
        """Выход out мимо основного (AWAY_TAGS), процесс основного main жив:
        если задержка через него дошла — вернуть выход на него. (выход, везёт ли):
        None — не проверяли, рано по BACK_EVERY. Задержка идёт прямо через
        via-<id>, не через out: и из block видно, ожил ли основной."""
        began = now = time.monotonic()
        gen = self.prober.route_gen()
        if budget:
            deadline = now + budget
        else:
            if now < self._back_at:
                return out, None
            self._back_at = now + BACK_EVERY
            deadline = now
        opts = {"deadline": deadline} if budget else {}
        tag = buildconfig.via_tag(main.tid)
        if budget:
            self.log(f"→ проверяю прежний путь после перезапуска: до "
                     f"{budget:.0f} с")
        while True:
            timeout_ms = 3000
            if budget:
                timeout_ms = max(
                    100, min(3000, int(max(deadline - now, 0.5) * 1000)))
            ms = self.tunnel.delay(tag, timeout_ms=timeout_ms, **opts)
            if ms is not None:
                now = time.monotonic()
                if budget and now < self._back_at:
                    if deadline < self._back_at:
                        self._mark("возврат отложен", began,
                                   f"бюджет {budget:.0f} с")
                        return out, None
                    waited = time.monotonic()
                    if self.tunnel.cancel.wait(self._back_at - now):
                        return out, None
                    self._mark("ожидание возврата", waited,
                               f"{time.monotonic() - waited:.1f} с")
                    continue
                if (self._round_human != self._human
                        or self.tunnel.cancel.is_set()
                        or self.prober.stop_event.is_set()
                        or self.prober.route_gen() != gen
                        or main is not self.tunnel.main
                        or self.tunnel.out_now(**opts) != out):
                    self._mark("возврат отменён", began,
                               "команда, маршрут или выход изменились")
                    return out, None
                self._cancel_early_trial()
                if (self._round_human != self._human or self.tunnel.cancel.is_set()
                        or self.prober.stop_event.is_set() or self.prober.route_gen() != gen):
                    return out, None
                if not self.tunnel.set_out(tag, **opts):
                    actual = self.tunnel.out_now(**opts)
                    if budget and not actual:
                        self._mark("возврат не подтверждён", began, "выход неизвестен")
                        return out, None
                    if actual != tag:
                        if actual != out:
                            self.prober.set(out=actual, exit_state="unknown",
                                            exit_is_peer=False)
                        self.log("!! не удалось вернуть выход на основной — "
                                 "оставляю защиту")
                        self._mark("возврат не удался", began, actual)
                        return actual, False
                self.prober.set(out=tag, exit_state="unknown", exit_is_peer=False)
                self.log(f"→ «{main.title}» отвечает (проверка за {ms} мс) — "
                         f"выход снова через него, жду проверку")
                self._mark("возврат выполнен", began, f"{ms} мс")
                self.prober.remeasure()
                self._back_wait = time.monotonic() + BACK_CONFIRM
                return tag, None
            if (self._round_human != self._human or self.tunnel.cancel.is_set()
                    or self.prober.stop_event.is_set() or self.prober.route_gen() != gen):
                return out, None
            now = time.monotonic()
            if now >= deadline:
                if budget:
                    self.log(f"!! прежний путь после перезапуска не ответил за "
                             f"{budget:.0f} с — перебираю резервы")
                self._mark("возврат не подтверждён", began,
                           f"бюджет {budget:.0f} с" if budget else "проверка")
                return out, False
            if self.tunnel.cancel.wait(min(probe.SETTLE_PAUSE, deadline - now)):
                return out, None

    def _cancel_early_trial(self):
        trial = self._early_trial
        if trial is not None:
            trial.close()

    @contextlib.contextmanager
    def _prepare_spare(self, side, out):
        now = time.monotonic()
        if now < self._manual_until or now < self._fallback_at.get(side.tid, 0.0):
            yield None
            return
        t, names = self._spares(side.tid)
        names = self._spare_order(side.tid, names)
        if not t or not names or not self._last_up_here(t, names[0]):
            yield None
            return
        gen, uplink = self.prober.route_gen(), self.tunnel.uplink
        command, human, started = self._cmd, self._human, side.started
        lease = tunnel.TrialLease()
        result = queue.SimpleQueue()
        name, proto = names[0], t.get("proto", "wg")
        stamp = self._conf_stamp(side.tid, name, proto)

        def current():
            return (self._cmd == command and self._human == human
                    and self._round_human == human and self.prober.route_gen() == gen
                    and not self.prober.stop_event.is_set()
                    and not self.tunnel.cancel.is_set()
                    and self.tunnel.uplink == uplink and self.tunnel.main is side
                    and side.started == started and side.alive())

        def prepare():
            try:
                if not current() or lease.cancel.is_set():
                    return
                if proto != "vless":
                    conf = _read_conf(side.tid, name)
                    if conf is not None:
                        self.tunnel.trial_endpoint(buildconfig.ep_tag(side.tid), conf)
                    return
                data = subscriptions.load()
                profile = subscriptions.find_profile(data, name)
                if profile is None or self._side_with_profile(profile) or not current():
                    return
                auto = {p["id"]: p["fingerprint"] for p in self._auto_profiles(t, data)} or None
                if (auto is not None and name not in auto
                        or stamp != self._conf_stamp(side.tid, name, proto)):
                    return
                with self.tunnel.trial_vless(side.tid, profile, early=lease) as (link, error):
                    if error or lease.cancel.is_set() or not current():
                        return
                    checked, _ = probe.trial_check(link, True, "", "")
                if checked != "up" or lease.cancel.is_set() or not current():
                    return

                def matches(expected, candidate, version, policy, observed_out):
                    return (expected == t and candidate == name and version == stamp
                            and policy == auto and observed_out == out and current())

                result.put(matches)
                self._mark("ранняя проверка резерва", now, "отвечает")
            except SystemExit as exc:
                self.log(f"!! подготовка резерва: {exc}")
            except Exception:
                self.log(f"!! подготовка резерва: {traceback.format_exc()}")

        if not self.lock.acquire(blocking=False):
            yield None
            return
        try:
            registered = current()
            if registered:
                self._early_trial = lease
        finally:
            self.lock.release()
        if not registered:
            yield None
            return
        try:
            threading.Thread(target=prepare, daemon=True).start()
            yield result
        finally:
            lease.close()
            self._early_trial = None

    def _fallback(self, side, prepared=None):
        """Туннель side не везёт и после перезапуска сторожем — остальные
        его конфиги по порядку (_spares) проверяются временным sing-box, первый
        ответивший становится активным (_take_spare). True — переключились, круг
        дальше не нужен. Ни один не ответил — у основного выход остаётся
        Tunnel.away() (block с kill-switch, иначе напрямую), сторож перезапускает
        его как раньше. Круг проверок долгий (до секунд на конфиг) — не чаще
        DEAD_GAP на туннель. Назад на прежний конфиг сам не возвращается: это
        решает человек."""
        now = time.monotonic()
        if now < self._manual_until:
            return False
        if now < self._fallback_at.get(side.tid, 0.0):
            return False
        self._fallback_at = {**self._fallback_at, side.tid: now + DEAD_GAP}
        t, names = self._spares(side.tid)
        if t is None:
            return False
        recovered = False
        observed_out = ""

        def cancelled():
            nonlocal recovered, observed_out
            if (self._round_human != self._human or self.prober.stop_event.is_set()
                    or self.tunnel.cancel.is_set()):
                return True
            observed_out = self.tunnel.out_now()
            if (side is self.tunnel.main and side.alive()
                    and observed_out in buildconfig.AWAY_TAGS):
                observed_out, _ = self._try_back(side, observed_out)
                recovered = observed_out not in buildconfig.AWAY_TAGS
            return recovered

        def matches(expected, name, stamp, policy):
            return prepared(expected, name, stamp, policy, observed_out)

        if cancelled():
            return recovered
        if names:
            self.log(f"!! «{side.title}» не везёт и после перезапуска — пробую запасные "
                     f"конфиги: {', '.join(names)}")
            opts = {"prepared": matches} if prepared is not None else {}
            result = self._try_spares_marked(
                side.tid, self._take_spare, cancelled, len(names), **opts)
        else:
            result = {"ok": False,
                      "error": f"Нет запасных конфигов туннеля «{t['name']}»"}
        if result["ok"]:
            self.last_error = ""
            return True
        if result.get("cancelled"):
            return recovered
        away = (f" — выход остаётся {self.tunnel.away()}"
                if side is self.tunnel.main else "")
        self.log(f"!! запасные конфиги «{side.title}» не отвечают{away}")
        self.last_error = result["error"]
        if side is self.tunnel.main:
            return self._failover_main(verify=True) is not None
        return False

    def _try_spares_marked(self, tid, take, cancelled, count, prepared=None):
        began = time.monotonic()
        self._mark("перебор начат", began, f"кандидатов {count}", src=True)
        opts = {"prepared": prepared} if prepared is not None else {}
        result = self._try_spares(tid, take, cancelled, **opts)
        if result["ok"]:
            self._mark("резерв применён", began)
        elif result.get("cancelled"):
            self._mark("перебор отменён", began)
        else:
            self._mark("перебор исчерпан", began)
        return result

    def _spare_order(self, tid, names):
        last = self._spares_next.get(tid)
        if last in names:
            at = names.index(last)
            return names[at + 1:] + names[:at + 1]
        return names

    def _try_spares(self, tid, take, cancelled, prepared=None):
        try:
            with tunnels.LOCK, subscriptions.LOCK:
                data = tunnels.load()
                sub_data = subscriptions.load()
        except (OSError, ValueError):
            return {"ok": False, "cancelled": True}
        t, names = self._spares(tid, data, sub_data)
        if t is None:
            return {"ok": False, "cancelled": True}
        proto = t.get("proto", "wg")
        expected = dict(t)
        tests = self._tests_of(tid, names, proto)
        try:
            profiles = (self._auto_profiles(t, sub_data)
                        if t.get("proto") == "vless" else [])
        except (OSError, ValueError):
            profiles = []
        auto = {p["id"]: p["fingerprint"] for p in profiles} or None
        limit_tries = AUTO_TRIES if auto is not None else FAILOVER_TRIES
        limit_budget = AUTO_BUDGET if auto is not None else FAILOVER_BUDGET
        deadline = time.monotonic() + limit_budget
        tries = 0
        last_checked = None
        names = self._spare_order(tid, names)

        def policy_changed():
            if auto is None:
                return False
            now = self._auto_snapshot(tid)
            return now is None or now[1] != auto

        def remember_progress():
            with self._cmd_lock:
                if last_checked is not None:
                    self._spares_next = {**self._spares_next, tid: last_checked}

        def limit_error():
            remember_progress()
            return {"ok": False,
                    "error": (f"Автоподбор «{t['name']}» не уложился в лимит проверок"
                              if auto is not None else
                              f"Перебор «{t['name']}» не уложился в лимит проверок")}

        for name in names:
            if cancelled() or policy_changed():
                return {"ok": False, "cancelled": True}
            if tries >= limit_tries or time.monotonic() >= deadline:
                return limit_error()
            current, _ = self._spares(tid)
            if current != expected:
                return {"ok": False, "cancelled": True}
            stamp = self._conf_stamp(tid, name, proto)
            result = tests.get(name, {}).get("result")
            opts = {"auto": auto} if auto is not None else {}
            applied = None
            if (result != "up" and name == names[0] and prepared is not None
                    and prepared(expected, name, stamp, auto)):
                applied = take(current, name, prepared=prepared, **opts)
            if applied is None or applied.get("stale_preparation"):
                if result != "up":
                    tries += 1
                    last_checked = name
                    result = self._finish_test(t, name, alone=True)["result"]
                current, _ = self._spares(tid)
                if (cancelled() or current != expected
                        or stamp != self._conf_stamp(tid, name, proto)
                        or policy_changed()):
                    return {"ok": False, "cancelled": True}
                if auto is not None and time.monotonic() >= deadline:
                    remember_progress()
                    return {"ok": False, "cancelled": True}
                applied = take(current, name, **opts) if result == "up" else None
            if applied is not None:
                if applied["ok"] or not applied.get("retry"):
                    if applied["ok"]:
                        with self._cmd_lock:
                            self._spares_next = {
                                k: v for k, v in self._spares_next.items()
                                if k != tid}
                    return applied
            current, _ = self._spares(tid)
            if current == {**expected, "active": name}:
                expected = dict(current)
            elif current != expected:
                return {"ok": False, "cancelled": True}
        return {"ok": False,
                "error": f"Ни один конфиг туннеля «{t['name']}» не работает"}

    def _spares(self, tid, data=None, sub_data=None):
        """(туннель tid из tunnels.json, его конфиги кроме активного) или (None, []).
        По порядку списка, начиная со следующего за активным и по кругу: следующий
        увод с запасного пробует дальше по списку, а не те же с начала."""
        try:
            t = Core._target(data if data is not None else tunnels.load(), tid)
        except (OSError, ValueError):
            return None, []
        names = tunnels.list_confs(t["id"], t.get("proto", "wg"))
        if t.get("proto") == "vless":
            try:
                auto = self._auto_profiles(t, sub_data)
            except (OSError, ValueError):
                auto = []
            if auto:
                keep = {p["id"] for p in auto}
                names = [n for n in names if n in keep]
        at = names.index(t["active"]) if t["active"] in names else -1
        names = names[at + 1:] + names[:max(at, 0)]
        tests = self._tests_of(tid, names, t.get("proto", "wg"))
        rank = {"up": 0, "down": 2, "error": 2}
        return t, sorted(names, key=lambda name: rank.get(
            tests.get(name, {}).get("result"), 1))

    def _spare_works(self, tid, *, reuse_confirmation=False):
        began = time.monotonic()
        side = next((s for s in self.tunnel.sides if s.tid == tid), None)
        if side is None or not side.alive():
            return False
        if self.tunnel.cancel.is_set() or self.prober.stop_event.is_set():
            return False
        if side is self.tunnel.main:
            tag = buildconfig.via_tag(tid)
            command = self._cmd
            started = side.started
            deadline = time.monotonic() + SPARE_VERIFY_BUDGET

            def cancelled():
                return (self.tunnel.cancel.is_set() or self.prober.stop_event.is_set()
                        or command != self._cmd or side.started != started)

            while side.alive():
                now = time.monotonic()
                if now >= deadline:
                    self.log(f"!! проверка резерва не уложилась в "
                             f"{SPARE_VERIFY_BUDGET:.0f} с — беру следующий")
                    return False
                left = started + probe.SIDE_SETTLE - now
                timeout_ms = max(100, min(
                    3000, int(max(min(left, deadline - now), 0.5) * 1000)))
                ms = self.tunnel.delay(tag, timeout_ms=timeout_ms,
                                       deadline=deadline)
                if cancelled():
                    return False
                now = time.monotonic()
                if now >= deadline:
                    self.log(f"!! проверка резерва не уложилась в "
                             f"{SPARE_VERIFY_BUDGET:.0f} с — беру следующий")
                    return False
                if ms is not None:
                    gen = self.prober.route_gen()
                    out = self.tunnel.out_now(deadline=deadline)
                    if out != tag and not self.tunnel.set_out(tag, deadline=deadline):
                        self.log("!! не удалось перевести выход на резерв — "
                                 "оставляю защиту")
                        return False
                    if reuse_confirmation and out == tag:
                        st = self.prober.snapshot()
                        if (st.get("out") == tag and st.get("check_gen") == gen
                                and (st.get("check_at") or 0) >= started
                                and self._user_path_ok(st) and self.prober.route_gen() == gen
                                and side is self.tunnel.main and side.alive()
                                and not cancelled() and time.monotonic() < deadline):
                            return True
                    self.prober.set(out=tag, exit_state="unknown",
                                    exit_is_peer=False)
                    self.prober.remeasure()
                    while True:
                        now = time.monotonic()
                        if now >= deadline:
                            self.log(f"!! резерв ответил, но трафик через него "
                                     f"не подтвердился за "
                                     f"{SPARE_VERIFY_BUDGET:.0f} с — беру "
                                     f"следующий")
                            return False
                        st = self.prober.snapshot()
                        if cancelled():
                            return False
                        if self._user_path_ok(st):
                            if time.monotonic() >= deadline:
                                self.log(f"!! резерв подтвердился после "
                                         f"{SPARE_VERIFY_BUDGET:.0f} с — не принимаю")
                                return False
                            self._mark("выход подтверждён", began, f"{ms} мс")
                            return True
                        if self.tunnel.cancel.wait(
                                min(probe.SETTLE_PAUSE, deadline - now)):
                            return False
                left = started + probe.SIDE_SETTLE - now
                if left <= 0:
                    return False
                if now >= deadline:
                    self.log(f"!! проверка резерва не уложилась в "
                             f"{SPARE_VERIFY_BUDGET:.0f} с — беру следующий")
                    return False
                if self.tunnel.cancel.wait(
                        min(left, probe.SETTLE_PAUSE, deadline - now)):
                    return False
            return False
        return self.prober.check_one(tid, self.tunnel.delay)[0] in ("up", "none")

    def _take_spare(self, t, name, locked=False, auto=None, prepared=None):
        """Ответивший запасной name — активным и на живой VPN как правка человека
        (_apply_locked), затем выход снова через основной (_try_back без паузы).
        Под замком без ожидания, как перезапуск сторожа: занято или человек уже
        решил сам — ничего не меняем. True — правка применена."""
        if not locked and not self.lock.acquire(blocking=False):
            return {"ok": False, "cancelled": True}
        began = time.monotonic()
        try:
            if (self.prober.stop_event.is_set() or self.tunnel.cancel.is_set()
                    or (not locked and self._round_human != self._human)):
                return {"ok": False, "cancelled": True}
            proto = t.get("proto", "wg")
            stamp = self._conf_stamp(t["id"], name, proto)
            previous = None
            r = {"ok": False, "cancelled": True}
            try:
                with tunnels.LOCK, subscriptions.LOCK:
                    data = tunnels.load()
                    nt = tunnels.find(data, t["id"])
                    fresh = {}
                    if nt is not None and (auto is not None or prepared is not None):
                        sub_data = subscriptions.load()
                        fresh = {p["id"]: p["fingerprint"]
                                 for p in self._auto_profiles(nt, sub_data)}
                    if prepared is not None and not prepared(
                            nt, name, self._conf_stamp(t["id"], name, proto), fresh or None):
                        return {"ok": False, "stale_preparation": True}
                    if (nt is not None
                            and (nt.get("active") or "") == (t.get("active") or "")
                            and (auto is None or (fresh == auto and name in fresh))
                            and name in tunnels.list_confs(nt["id"], proto)):
                        previous = self._write_active(data, nt, name)
                        r = {"ok": True, "tunnel": nt["id"], "active": name}
            except (OSError, ValueError):
                r = {"ok": False, "cancelled": True}
            if not r["ok"]:
                if r.get("cancelled"):
                    return r
                self.log(f"!! запасной {name}.conf не сделать активным: {r['error']}")
                return r
            self.log(f"→ «{t['name']}»: запасной {name}.conf отвечает — делаю его "
                     f"активным вместо {t['active']}.conf")
            human, command = self._human, self._cmd
            error, busy = self.last_error, self.busy
            confirmed = False
            try:
                try:
                    r = (self._apply_locked(failover=False)
                         if self.tunnel.uplink is not None
                         else self._start_locked(failover=False))
                finally:
                    self.last_error, self.busy = error, busy
                    if self._cmd == command and self._human == human + 1:
                        self._round_human = self._human
                if not r["ok"]:
                    self.log(f"!! запасной {name}.conf не применить: {r.get('error', '')}")
                    return {**r, "retry": r.get("applied") == "sides"}
                works = self._spare_works(t["id"])
                current, _ = self._spares(t["id"])
                if (self._cmd != command or self.tunnel.cancel.is_set()
                        or self.prober.stop_event.is_set()
                        or current != {**t, "active": name}
                        or stamp != self._conf_stamp(t["id"], name, proto)):
                    return {"ok": False, "cancelled": True}
                if not works:
                    return {"ok": False, "retry": True}
                confirmed = True
                self._mark("селектор сменён", began, "резерв отвечает")
                self.prober.set(out=self.tunnel.out_now())
                self.prober.remeasure()
                return {"ok": True}
            finally:
                if auto is not None and not confirmed:
                    self._restore_active(previous, name)
        finally:
            if not locked:
                self.lock.release()

    def _spare_check(self, command):
        if time.monotonic() < self._manual_until:
            return
        self._round_human = self._human
        main = getattr(self.tunnel, "main", None)
        if main is None or getattr(self.tunnel, "uplink", None) is None:
            return
        if (command != self._cmd or self.tunnel.cancel.is_set()
                or self.prober.stop_event.is_set()):
            return
        keep, names = self._spares(main.tid)
        if keep is None or not names or self._spare_works(main.tid, reuse_confirmation=True):
            return
        result = self._try_spares_marked(
            main.tid, self._take_spare,
            lambda: (command != self._cmd or self.tunnel.cancel.is_set()
                     or self.prober.stop_event.is_set()),
            len(names))
        if result.get("cancelled"):
            self.log("→ перебор запасных прерван — туннель оставляю")
        elif not result["ok"]:
            self.log(f"!! перебор запасных: {result['error']}")

    def _restart_side(self, side):
        """Перезапуск процесса одного туннеля — под замком start/stop: «Выключить»
        посреди него оставило бы процесс, который уже никто не снимет."""
        if not self.lock.acquire(blocking=False):
            return
        try:
            if (self.tunnel.uplink is None or self.prober.stop_event.is_set()
                    or self._round_human != self._human):
                return
            began = time.monotonic()
            self.busy = f"перезапускаю туннель «{side.title}»"
            err = self.tunnel.restart_side(side)
            self._mark("перезапуск завершён", began, err or "ok", src=True)
            self.prober.new_route()
            if side.tid not in self._kicked:
                self._kicked = self._kicked + (side.tid,)
            if err:
                self.log(f"!! {err}")
            elif side is not self.tunnel.main:
                self.prober.remeasure()
        finally:
            self.busy = ""
            self.lock.release()

    def _side_started(self, tid):
        """Когда запущен живой процесс туннеля tid (time.monotonic), 0.0 — не
        запущен: по нему пробер ждёт свежий процесс (probe.SIDE_SETTLE)."""
        side = next((s for s in self.tunnel.sides if s.tid == tid), None)
        return side.started if side is not None and side.alive() else 0.0

    def _side_link(self, tid):
        """Связь входа живого процесса туннеля tid — его текущего слота, None —
        не запущен: через неё пробер спрашивает DNS туннеля."""
        side = next((s for s in self.tunnel.sides if s.tid == tid), None)
        if side is None or not side.alive():
            return None
        return self.tunnel.link_of(side)

    # ------------------------------------------------------ куда что ходит

    def _count_paths(self, lines):
        """Соединения из строк журнала — в счётчик по тегу и адресу (домену, если
        его уже видели в DNS-ответе)."""
        asked = {}                # номер DNS-запроса → спрошенное имя
        for line in lines:
            m = DNS_RE.search(line)
            if m:
                name = asked.setdefault(m.group(1), m.group(2))
                if m.group(3) in ("A", "AAAA"):
                    if len(self._ip_names) >= PATHS_NAMES:
                        self._ip_names.clear()
                    self._ip_names[m.group(4)] = name
                continue
            m = CONN_RE.search(line)
            if m:
                tag, (host, _, port) = m.group(1), m.group(2).rpartition(":")
                if port == "53":
                    continue
                host = host.strip("[]")
            else:
                m = PREMATCH_RE.search(line)
                if not m:
                    continue
                host, tag = m.group(1), m.group(2)
            dest = self._ip_names.get(host, host)
            # Туннели живут в своих процессах: в журнале основного их трафик
            # идёт через socks-выходы. В статистику — под тегом самого туннеля.
            tag = buildconfig.ep_of_socks(tag)
            self._paths.setdefault(tag, collections.Counter())[dest] += 1

    def _save_paths(self):
        """Счётчик с прошлой записи — прибавить к PATHS_FILE: статистика копится
        между запусками службы, иначе редкие, но нужные адреса не дожили бы до
        разбора. В файле по тегу — адреса по убыванию числа соединений."""
        self._paths_at = time.monotonic() + PATHS_EVERY
        if not self._paths:
            return
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        try:
            with open(PATHS_FILE, encoding="utf-8") as fh:
                saved = json.load(fh)
        except (OSError, ValueError):
            saved = {}
        if not isinstance(saved, dict) or not isinstance(saved.get("tags"), dict):
            saved = {"since": now, "tags": {}}
        try:
            for tag, fresh in self._paths.items():
                total = collections.Counter(saved["tags"].get(tag) or {})
                total.update(fresh)
                saved["tags"][tag] = dict(total.most_common(PATHS_KEEP))
        except (TypeError, AttributeError):
            # В файле не числа (правили руками) — счёт заново, а не ошибка каждый раз.
            saved = {"since": now, "tags": {
                tag: dict(fresh.most_common(PATHS_KEEP))
                for tag, fresh in self._paths.items()}}
        saved["updated"] = now
        try:
            paths.ensure_dirs()
            tmp = PATHS_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(saved, fh, ensure_ascii=False, indent=1)
            os.replace(tmp, PATHS_FILE)
        except OSError as exc:
            self.log(f"!! статистика адресов не записана: {exc}")
            return
        self._paths = {}

    def _flush_paths(self):
        """Перед остановкой туннеля: дочитать журнал и записать статистику —
        Tunnel.stop сбрасывает log_start, и хвост потом уже не прочесть.
        Не бросает: статистика не должна мешать выключить VPN."""
        try:
            with self.log_lock:
                self._count_paths(self._read_log(self.tunnel.log_start))
                self._save_paths()
        except Exception as exc:                           # noqa: BLE001
            self.log(f"!! статистика адресов: {exc}")

    def _reconnect(self, retries=RECONNECT_TRIES, only="", locked=False):
        """Туннель заново на текущей сети; не поднялся — взводит retries
        повторов. Возвращает, когда пробовать в следующий раз."""
        if locked:
            result = self._start_locked(reconnect=True, retries=retries, only=only)
        else:
            result = self._do_start(reconnect=True, retries=retries, only=only)
        if result.get("ok"):
            self.prober.remeasure()
        return time.monotonic() + RECONNECT_GAP

    def _probe_now(self):
        """Снимок сети сразу по окончании start/stop, пока busy ещё стоит.

        up в статусе берётся из снимка Prober, а тот обновляется раз в
        FAST_EVERY. Без этого трей и окно после «включаю»/«выключаю» ещё до
        двух секунд видели прежнее состояние: жёлтый, серый, потом зелёный.
        """
        try:
            self.prober.probe_fast()
            # Цикл — сразу: поднятый туннель ждёт от него сетевую проверку.
            self.prober.wake()
        except Exception:                                  # noqa: BLE001
            pass                                           # догонит цикл Prober

    # -------------------------------------------------------------- конфиги

    @staticmethod
    def _tunnels():
        """tunnels.json для чтения. Испорченный — пустой: статус не должен
        падать, причину скажет «Включить». Пишущим командам нужен
        tunnels.load: пустой поверх испорченного стёр бы туннели."""
        try:
            return tunnels.load()
        except ValueError:
            return tunnels.empty()

    @staticmethod
    def _proto_of(data, tid):
        t = tunnels.find(data, tid) if data and tid else None
        return t.get("proto", "wg") if t else "wg"

    def _migrate(self):
        """Старая установка — в туннели, один раз после обновления: плоский
        conf\\ (до 0.3) — по папкам типов, папки типов и site.env (до 0.4) — в
        tunnels.json. Именно в таком порядке: второй шаг берёт то, что разложил первый."""
        try:
            moved = buildconfig.migrate_flat()
        except OSError as exc:
            self.log(f"!! не перенести конфиги по папкам: {exc}")
            return
        for name, kind in moved:
            self.log(f"→ {name}.conf перенесён в conf\\{kind}")
        # Собранные конфиги прошлой версии в открытом state\\ — сразу, не
        # дожидаясь включения: в них ключи.
        buildconfig.drop_legacy()
        try:
            tunnels.migrate(log=self.log)
        except (OSError, ValueError) as exc:
            self.log(f"!! не перенести настройки в tunnels.json: {exc}")

    @staticmethod
    def _target(data, tunnel="", kind=""):
        """Туннель команды в data: по id, затем по имени без учёта регистра
        (`tunnelvpn use Работа nl-1`); без tunnel — по старому типу corp|personal.
        Иначе ValueError с причиной."""
        if tunnel:
            key = str(tunnel)
            t = tunnels.find(data, key) or next(
                (x for x in data["tunnels"]
                 if x["name"].casefold() == key.casefold()), None)
            if t is None:
                raise ValueError(f"нет туннеля {key!r}")
            return t
        if kind not in tunnels.LEGACY:
            raise ValueError(f"неизвестный тип конфига: {kind!r}")
        t = tunnels.by_kind(data["tunnels"], kind)
        if t is None:
            raise ValueError(f"нет туннеля для конфига типа {kind}")
        return t

    @staticmethod
    def _load_target(tunnel="", kind=""):
        """(tunnels.json, туннель) для правки или ValueError с причиной."""
        data = tunnels.load()
        return data, Core._target(data, tunnel, kind)

    @staticmethod
    def _new_tid(data):
        """Свободный id нового туннеля (t1, t2…): имя человека — кириллица,
        а id — имя папки и часть тегов sing-box."""
        ids = {t["id"] for t in data["tunnels"]}
        n = 1
        # Папка без туннеля — конфиги после оборванного удаления: их не подбираем.
        while f"t{n}" in ids or os.path.exists(tunnels.conf_dir(f"t{n}")):
            n += 1
        return f"t{n}"

    @staticmethod
    def _write_conf(tid, name, text):
        """Кладёт конфиг в папку туннеля через временный файл: оборванная
        запись не оставит полконфига."""
        paths.ensure_dirs()
        os.makedirs(tunnels.conf_dir(tid), exist_ok=True)
        path = tunnels.conf_path(tid, name)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)

    @staticmethod
    def _keep_active(t, before, name):
        """Конфиг name лёг в t запасным: выбранный остаётся. Без выбора
        единственный прежний и был активным (tunnels.active_conf) — фиксируем
        его, иначе сборка упёрлась бы в «конфигов несколько»."""
        t["active"] = t["active"] or (before[0] if len(before) == 1 else name)

    def _list_confs(self, data):
        """[(туннель, разобранный выбранный конфиг)] туннелей «по списку»;
        без выбранного или нечитаемого — пропущены."""
        in_use = self._in_use(data)
        out = [(t, _read_conf(t["id"], in_use[t["id"]]))
               for t in data["tunnels"] if t["mode"] == "list" and in_use[t["id"]]]
        return [(t, c) for t, c in out if c]

    @staticmethod
    def _proto_main(data, proto):
        same = [t for t in data["tunnels"]
                if t["mode"] == "all" and t.get("proto", "wg") == proto]
        return next((t for t in same if t.get("enabled", True)), same[0] if same else None)

    def _place(self, conf, data):
        """Куда «Добавить конфиг…» без туннеля кладёт conf, по его AllowedIPs:

        ("all", t|None) — 0.0.0.0/0: запасным в основной (None — его нет, новый);
        ("replace", t) — тот же частный DNS, что у конфига туннеля «по списку»:
        новый доступ туда же, заменяем молча; ("ask", t) — сети пересекаются, а
        DNS не общий: решает человек; ("list", None) — новый туннель «по списку».
        Сравнивается с выбранным конфигом каждого туннеля. Иначе ValueError.
        """
        if buildconfig.is_full(conf):
            return "all", self._proto_main(data, "wg")
        nets = [ipaddress.ip_network(n) for n in buildconfig.allowed_nets(conf)]
        if not nets:
            raise ValueError("в AllowedIPs конфига ни 0.0.0.0/0, ни подсетей — "
                             "не понять, что через него пускать")
        others = self._list_confs(data)
        # Общий DNS — признак сильнее пересечения сетей: смотрим его у всех.
        for t, other in others:
            if _same_dns(conf, other):
                return "replace", t
        for t, other in others:
            if any(a.overlaps(ipaddress.ip_network(b)) for a in nets
                   for b in buildconfig.allowed_nets(other)):
                return "ask", t
        return "list", None

    @staticmethod
    def _amnezia_target(data, token):
        for t in data["tunnels"]:
            if t.get("proto") == "vless":
                continue
            for name, owned in t.get("amnezia", {}).items():
                if owned == token and name in tunnels.list_confs(t["id"]):
                    return t, name
        return None

    def _add_config(self, name, text, kind="", tunnel="", place="", source_token=""):
        """Кладёт конфиг в туннель.

        С tunnel или kind — в этот туннель, добавленный выбирается; place
        "replace" (и старый пункт «рабочий») — вместо его конфигов, туннель
        берёт имя файла, правила остаются; у основного — только вместо
        выбранного, запасные остаются, и новый обязан быть полным; так же с
        одним tunnel, если у конфига общий частный DNS с выбранным в туннеле. place "new" —
        новый туннель «по списку». Без них место выбирает _place; при ask ничего не пишется, а
        ответ несёт ask: окно спрашивает и повторяет команду с replace или new.

        Файл ложится под именем файла человека, очищенным от недопустимых
        знаков (buildconfig.safe_name), а не отклонённым из-за них.
        """
        # BOM от Блокнота: с ним «[Interface]» в первой строке не узнаётся.
        text = (text or "").lstrip("\ufeff")
        bad = buildconfig.check_conf_text(text)
        if bad:
            return {"ok": False, "error": bad}
        name = buildconfig.safe_name(name)
        try:
            data = tunnels.load()
            previous = self._amnezia_target(data, source_token) if source_token else None
            if previous:
                t, name = previous
                if t["mode"] == "all" and not buildconfig.is_full(buildconfig.parse_text(text)):
                    raise ValueError("новый конфиг Amnezia не подходит основному туннелю")
                where = "to"
            elif source_token and buildconfig.is_full(buildconfig.parse_text(text)):
                t = self._proto_main(data, "wg")
                where = "to" if t else "all"
            elif place == "new":
                where, t = (("all", self._proto_main(data, "wg"))
                            if buildconfig.is_full(buildconfig.parse_text(text))
                            else ("list", None))
            elif tunnel or kind or place == "replace":
                # replace без туннеля — отказ _target, а не авто: заменять — значит где-то.
                t = self._target(data, tunnel, kind)
                if t.get("proto") == "vless":
                    raise ValueError(f"«{t['name']}» — VLESS-туннель: .conf в него "
                                     f"не добавляется")
                # У старого «рабочего» конфиг один, как до туннелей.
                replace = place == "replace" or (kind == "corp" and not tunnel)
                if tunnel and not place and not kind:
                    # Трей: новый доступ в ту же сеть — вместо прежнего, как авто в окне.
                    conf = buildconfig.parse_text(text)
                    replace = any(u is t and _same_dns(conf, other)
                                  for u, other in self._list_confs(data))
                where = "replace" if replace else "to"
            else:
                where, t = self._place(buildconfig.parse_text(text), data)
            if source_token and not previous:
                if where == "replace":
                    where = "to"
                elif where == "ask":
                    where, t = "list", None
            if source_token and t is not None and not previous:
                taken = set(tunnels.list_confs(t["id"]))
                original, number = name, 2
                while name in taken:
                    suffix = f" {number}"
                    name = buildconfig.safe_name(
                        original[:tunnels.NAME_MAX - len(suffix)].rstrip() + suffix)
                    number += 1
            gone = None
            if where == "replace" and t["mode"] == "all":
                # Основной: уходит только выбранный конфиг, запасные остаются; новый
                # обязан быть полным — иначе «всё остальное» некуда пускать.
                if not buildconfig.is_full(buildconfig.parse_text(text)):
                    raise ValueError(f"«{t['name']}» — основной: в AllowedIPs нового конфига "
                                     f"нет 0.0.0.0/0, через него нельзя пускать всё остальное")
                gone = self._in_use(data)[t["id"]]
                if not gone:
                    raise ValueError(f"в «{t['name']}» не выбран конфиг — "
                                     f"выберите, какой заменить")
                if name != gone and name in tunnels.list_confs(t["id"]):
                    raise ValueError(f"в «{t['name']}» уже есть запасной конфиг {name}.conf: "
                                     f"переименуйте файл или удалите запасной")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if where == "ask":
            return {"ok": False,
                    "ask": {"id": t["id"], "name": t["name"],
                            "conf": self._in_use(data)[t["id"]]},
                    "error": f"похоже на «{t['name']}»: заменить его конфиг "
                             f"или добавить отдельным туннелем?"}
        new = t is None
        if new:
            # До записи файла: иначе отказ tunnels.save оставил бы конфиг без туннеля.
            if len(data["tunnels"]) >= tunnels.MAX_TUNNELS:
                return {"ok": False, "error": f"туннелей уже {tunnels.MAX_TUNNELS}, "
                                               f"больше нельзя"}
            t = {"id": self._new_tid(data), "name": name,
                 "mode": "all" if where == "all" else "list",
                 "active": "", "enabled": False, "include": [], "exclude": []}
            data["tunnels"].append(t)
            if where == "all":
                main = tunnels.main_tunnel(data)
                if main is not t and main is not None:
                    for key in ("include", "exclude", "include_apps", "exclude_apps"):
                        t[key] = list(main.get(key) or [])
        before = tunnels.list_confs(t["id"])
        try:
            self._write_conf(t["id"], name, text)
        except OSError as exc:
            return {"ok": False, "error": f"конфиг не записать: {exc}"}
        self.log(f"→ в туннель «{t['name']}» ({t['id']}) добавлен конфиг {name}.conf")
        linked = t.get("amnezia", {})
        linked.pop(name, None)
        if where == "replace":
            for old in ([gone] if gone else before):
                linked.pop(old, None)
        if source_token:
            linked[name] = source_token
        if linked:
            t["amnezia"] = linked
        else:
            t.pop("amnezia", None)
        if where == "all":
            self._keep_active(t, before, name)
        elif where == "replace":
            t["active"] = name
        else:
            self._keep_active(t, before, name)
        if not before:
            t["enabled"] = False
        if where == "replace":
            # В окне туннель зовётся своим конфигом (решение #12).
            t["name"] = name
        try:
            data = tunnels.save(data)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": f"конфиг лёг, но не выбран: {exc}"}
        if where == "replace":
            # После записи: сбой оставит прежние файлы, а не туннель без конфига.
            for old in ([gone] if gone else before):
                if old == name:
                    continue
                try:
                    os.remove(tunnels.conf_path(t["id"], old))
                    self.log(f"→ удалён прежний конфиг {old}.conf")
                except OSError as exc:
                    self.log(f"→ не удалить {old}.conf: {exc}")
        return {"ok": True, "name": name, "tunnel": t["id"], "place": where}

    def _write_config(self, name, text, kind="", tunnel="", place=""):
        reply = self._add_config(name, text, kind, tunnel, place)
        if reply.get("ok"):
            self._test_conf(reply["tunnel"], reply["name"], wait=False,
                            swap=self._swap_from(reply["tunnel"], reply["name"]))
        return reply

    def _attach_profile(self, data, profile, tunnel="", place=""):
        if tunnel:
            t = self._target(data, tunnel)
            if t.get("proto", "wg") != "vless":
                raise ValueError(f"«{t['name']}» — не туннель с подписками")
            return t
        if place != "new":
            t = self._proto_main(data, "vless")
            if t is not None:
                return t
        if len(data["tunnels"]) >= tunnels.MAX_TUNNELS:
            raise ValueError(f"туннелей уже {tunnels.MAX_TUNNELS}, больше нельзя")
        main = tunnels.main_tunnel(data)
        t = {"id": self._new_tid(data), "name": profile["name"],
             "mode": "list" if place == "new" and main is not None else "all",
             "proto": "vless", "active": "", "include": [], "exclude": [],
             "exclude_apps": [], "enabled": False}
        data["tunnels"].append(t)
        if main is not None and t["mode"] == "all":
            for key in ("include", "exclude", "include_apps", "exclude_apps"):
                t[key] = list(main.get(key) or [])
        return t

    def _job_start(self, kind, total, work):
        with self._jobs_lock:
            self._job_seq += 1
            jid = str(self._job_seq)
            self._jobs[jid] = {"id": jid, "kind": kind, "mode": "", "state": "running",
                               "total": total, "done": 0, "added": 0,
                               "failed": 0, "problems": [], "error": "",
                               "phase": "", "country": "", "attempted": 0,
                               "tunnel": "", "name": ""}
            self._job_now = dict(self._jobs[jid])
            self._jobs_done[jid] = threading.Event()
            finished = [k for k in self._jobs
                        if k != jid and self._jobs[k]["state"] != "running"]
            for old in finished[:max(0, len(self._jobs) - JOBS_KEPT)]:
                del self._jobs[old]
                self._jobs_done.pop(old, None)
            worker = self._job_worker
            if worker is None or not worker.is_alive():
                self._job_worker = threading.Thread(target=self._job_pump, daemon=True)
                self._job_worker.start()
        self._job_queue.put((jid, work))
        return jid

    def _job_pump(self):
        while True:
            jid, work = self._job_queue.get()
            try:
                work(jid)
            except Exception as exc:
                self.log(f"!! фоновая задача {jid}: {exc}")
                self._job_finish(jid, "error", error=str(exc))
            finally:
                self._job_queue.task_done()

    def _job_progress(self, jid, **fields):
        with self._jobs_lock:
            job = self._jobs.get(jid)
            if job is None:
                return None
            job.update(fields)
            self._job_now = dict(job, problems=list(job["problems"]))
            return dict(job, problems=list(job["problems"]))

    def _job_finish(self, jid, state="done", **fields):
        snapshot = self._job_progress(jid, state=state, **fields)
        if snapshot is None:
            return None
        with self._jobs_lock:
            self._job_last = snapshot
            if (self._job_now or {}).get("id") == jid:
                self._job_now = None
            done = self._jobs_done.pop(jid, None)
        if done is not None:
            done.set()
        return snapshot

    def _job_wait(self, jid, timeout=10.0):
        with self._jobs_lock:
            done = self._jobs_done.get(jid)
        if done is None:
            return self._job_snapshot(jid)
        done.wait(timeout)
        return self._job_snapshot(jid)

    def _job_snapshot(self, jid):
        with self._jobs_lock:
            job = self._jobs.get(jid)
            return dict(job, problems=list(job["problems"])) if job else {}

    def _check_added(self, jid, tid, items):
        problems = []
        failed = 0
        step = tunnel.PROXY_CHECK_WORKERS
        for start in range(0, len(items), step):
            batch = items[start:start + step]
            alive, error = set(), ""
            try:
                alive = {proxy.fingerprint(p)
                         for p in self.tunnel.check_proxies([p for _, p in batch])}
            except (OSError, ValueError) as exc:
                error = str(exc)
            with tunnels.LOCK:
                for record, profile in batch:
                    if not error and proxy.fingerprint(profile) in alive:
                        continue
                    failed += 1
                    reason = error or "прокси не прошёл HTTPS-проверку"
                    result = self._remove_profile(record["id"], tunnel=tid, drop_tunnel=True)
                    if not result["ok"]:
                        reason = f"{reason}; профиль остался: {result['error']}"
                    problems.append({"name": record["name"], "reason": reason})
            self._job_progress(jid, done=min(start + step, len(items)),
                               failed=failed, problems=list(problems), error=error)
        self._job_finish(jid, state="done", added=len(items) - failed, failed=failed,
                         problems=problems)

    def _add_link(self, link, tunnel="", place=""):
        try:
            key = subscriptions.vpn_key(link)
            if key is not None:
                return self._add_amnezia(key, tunnel, place)
            parsed = subscriptions.parse_import(link)
            with tunnels.LOCK:
                known = {p["fingerprint"] for p in subscriptions.load()["profiles"]}
                profiles, added = subscriptions.store_profiles(parsed["profiles"])
                if not profiles:
                    raise ValueError("ни одной разборной ссылки в тексте нет")
                profile = profiles[0]
                data = tunnels.load()
                t = self._attach_profile(data, profile, tunnel, place)
                if not t["active"]:
                    t["enabled"] = False
                t["active"] = t["active"] or profile["id"]
                tunnels.save(data)
                items = [(r, p) for r, p in zip(profiles, parsed["profiles"])
                         if p["proto"] in forwardproxy.PROTOS
                         and proxy.fingerprint(p) not in known]
                tid, name = t["id"], t["name"]
        except (OSError, ValueError) as exc:
            self.log(f"!! ссылки VPN не добавлены: {exc}")
            return {"ok": False, "error": str(exc)}
        job = (self._job_start("add", len(items),
                               lambda jid: self._check_added(jid, tid, items))
               if items else "")
        self.log(f"→ добавлены ссылки VPN: {added} новых, "
                 f"{len(profiles)} в наборе туннеля «{name}»"
                 + (", проверка прокси в фоне" if job else ""))
        return {"ok": True, "profile": profile["id"], "tunnel": tid,
                "place": place or "to", "added": added, "profiles": len(profiles),
                "job": job, "checking": bool(job),
                "invalid": parsed["invalid"], "duplicates": parsed["duplicates"]}

    @staticmethod
    def _amnezia_token(key):
        fields = [key["api_key"], key["user_country_code"],
                  key["service_protocol"]]
        return hashlib.sha256(
            json.dumps(fields, ensure_ascii=False).encode("utf-8")).hexdigest()

    def _add_amnezia(self, key, tunnel="", place=""):
        token = self._amnezia_token(key)
        with self._amnezia_lock:
            held = self._amnezia_ask.get(token)
        if held and place not in ("replace", "new"):
            return {"ok": True, "job": held["job"], "checking": True,
                    "added": 0, "mode": "amnezia_single"}
        if held and place in ("replace", "new"):
            with tunnels.LOCK:
                reply = self._add_config(held["name"], held["conf"], "",
                                         held["tunnel"] if place == "replace" else "",
                                         place, source_token=token)
            if not reply.get("ok"):
                self.log(f"!! конфиг Amnezia Premium не добавлен: "
                         f"{reply.get('error')}")
                return reply
            with self._amnezia_lock:
                self._amnezia_ask.pop(token, None)
            self._job_finish(held["job"], added=1, tunnel=reply["tunnel"],
                             name=reply["name"], ask=None)
            self.log(f"→ Amnezia Premium: рабочий конфиг «{reply['name']}» "
                     f"положен без новой выдачи")
            return {**reply, "added": 1, "mode": "amnezia_single"}
        with self._amnezia_lock:
            jid = self._amnezia_jobs.get(token, "")
            if jid and self._jobs.get(jid, {}).get("state") == "running":
                self.log("→ Amnezia Premium: поиск уже идёт")
                reply = {"ok": True, "job": jid, "checking": True, "added": 0,
                         "mode": "amnezia_single"}
                if tunnel:
                    reply["tunnel"] = tunnel
                return reply
            self._amnezia_jobs.pop(token, None)

            def work(j):
                try:
                    self._search_amnezia(j, key, tunnel, place, token)
                finally:
                    with self._amnezia_lock:
                        if self._amnezia_jobs.get(token) == j:
                            del self._amnezia_jobs[token]

            jid = self._job_start("add", 1, work)
            self._amnezia_jobs[token] = jid
        self._job_progress(jid, mode="amnezia_single")
        self.log("→ Amnezia Premium: ищу первый рабочий конфиг, ключ не отзывается")
        reply = {"ok": True, "job": jid, "checking": True, "added": 0,
                 "mode": "amnezia_single"}
        if tunnel:
            reply["tunnel"] = tunnel
        return reply

    def _amnezia_candidates(self, key, result):
        for profile in result["profiles"]:
            yield result["country"], profile
        for code in result["countries"]:
            try:
                fetched, _ = gateway._fetch(key["api_key"],
                                            key["user_country_code"],
                                            key["service_protocol"], code,
                                            gateway.DEFAULT_TIMEOUT)
            except (TimeoutError, ConnectionError) as exc:
                self.log(f"!! конфиги Amnezia Premium не получены: {code} — {exc}")
                continue
            for profile in fetched:
                yield code, profile

    def _amnezia_check(self, profile):
        t = {"id": AMNEZIA_TRIAL, "name": profile["name"], "mode": "list",
             "proto": "", "include": []}
        return self._check_conf(t, buildconfig.parse_text(profile["conf"]),
                                f"→ проверка «{profile['name']}»: ", True,
                                local_errors=True)

    def _search_amnezia(self, jid, key, tunnel="", place="", token=""):
        if not os.path.isfile(paths.SINGBOX):
            self._job_finish(jid, state="error",
                             error="нет sing-box — переустановите приложение")
            return
        try:
            result = gateway.probe(key["api_key"], key["user_country_code"],
                                   key["service_protocol"])
        except (OSError, ValueError) as exc:
            self.log(f"!! конфиги Amnezia Premium не получены: {exc}")
            self._job_finish(jid, state="error", error=str(exc))
            return
        self._job_progress(jid, phase="выдача", country=result["country"],
                           total=len(result["profiles"]) +
                           len(result["countries"]))
        problems = []
        attempted = 0
        try:
            candidates = self._amnezia_candidates(key, result)
            for code, profile in candidates:
                attempted += 1
                self._job_progress(jid, attempted=attempted, done=attempted,
                                   phase="проверка", country=profile["name"],
                                   failed=len(problems), problems=list(problems))
                verdict, answer = self._amnezia_check(profile)
                if verdict == "local_error":
                    self._job_finish(jid, state="error", done=attempted,
                                     error=answer or "локальная проверка не удалась")
                    return
                if verdict != "up":
                    problems.append({"name": profile["name"],
                                     "reason": answer or "не связался"})
                    self.log(f"!! конфиг Amnezia Premium «{profile['name']}» "
                             f"не связался: {answer}")
                    continue
                with tunnels.LOCK:
                    reply = self._add_config(profile["name"], profile["conf"], "",
                                             tunnel, place, source_token=token)
                if not reply.get("ok"):
                    if reply.get("ask") and token:
                        with self._amnezia_lock:
                            self._amnezia_ask[token] = {"name": profile["name"],
                                                        "conf": profile["conf"],
                                                        "tunnel": reply["ask"]["id"],
                                                        "job": jid}
                        self._job_finish(jid, state="awaiting_place", done=attempted,
                                         ask={**reply["ask"], "file": profile["name"]})
                        return
                    self.log(f"!! конфиг Amnezia Premium не добавлен: "
                             f"{reply.get('error')}")
                    self._job_finish(jid, state="error", done=attempted,
                                     error=reply.get("error", "конфиг не добавлен"))
                    return
                stamp = self._conf_stamp(reply["tunnel"], reply["name"])
                self._note_test((reply["tunnel"], reply["name"]), stamp=stamp,
                                checking=False, queued=False, result=verdict,
                                answer=answer, at=time.time())
                self.log(f"→ Amnezia Premium: найден рабочий конфиг "
                         f"«{reply['name']}» ({code}), дальше не ищу")
                self._job_finish(jid, done=attempted, added=1,
                                 tunnel=reply["tunnel"], name=reply["name"],
                                 country=code)
                return
        except (OSError, ValueError) as exc:
            self.log(f"!! поиск Amnezia Premium остановлен: {exc}")
            self._job_finish(jid, state="error", done=attempted, error=str(exc))
            return
        self._job_finish(jid, state="error", done=attempted,
                         failed=len(problems), problems=list(problems),
                         error="рабочих конфигов Amnezia Premium не найдено")

    def _add_subscription(self, url, name="", allow_private=False, kind="auto"):
        try:
            sub = subscriptions.add(url, name, allow_private, kind)
            profiles = subscriptions.list_profiles(sub["id"])
            tid = pid = ""
            if profiles and "added" not in sub:
                with tunnels.LOCK:
                    data = tunnels.load()
                    t = self._attach_profile(data, profiles[0])
                    if not t["active"]:
                        t["enabled"] = False
                    t["active"] = t["active"] or profiles[0]["id"]
                    tunnels.save(data)
                tid, pid = t["id"], profiles[0]["id"]
        except (OSError, ValueError) as exc:
            self.log(f"!! подписка не добавлена: {exc}")
            return {"ok": False, "error": str(exc)}
        if "added" in sub:
            self.log(f"→ подписка «{sub['name']}» ({sub['id']}) дополнена: "
                     f"новых профилей {sub['added']}")
        else:
            self.log(f"→ добавлена подписка «{sub['name']}» ({sub['id']}): "
                     f"профилей {len(profiles)}")
        reply = {"ok": True, "subscription": sub["id"],
                 "profiles": len(profiles), "tunnel": tid, "profile": pid}
        if "added" in sub:
            reply["added"] = sub["added"]
        return reply

    def _preview(self, link="", url="", name="", allow_private=False, kind="auto"):
        try:
            if link:
                key = subscriptions.vpn_key(link)
                if key is not None:
                    with tunnels.LOCK:
                        data = tunnels.load()
                        match = self._amnezia_target(data, self._amnezia_token(key))
                        existing = bool(match)
                        active = bool(match and match[0]["enabled"]
                                      and self._in_use(data)[match[0]["id"]] == match[1])
                    return {"ok": True, "type": "link", "mode": "amnezia_single",
                            "name": key["name"], "profiles": 1,
                            "invalid": 0, "duplicates": 0,
                            "existing": existing, "active": active}
                parsed = subscriptions.parse_import(link)
                profiles = parsed["profiles"]
                profile = profiles[0]
                fields = proxy.fields(profile)
                return {"ok": True, "type": "link", "name": profile["name"],
                        "host": fields["server"], "port": fields["server_port"],
                        "profiles": len(profiles), "invalid": parsed["invalid"],
                        "duplicates": parsed["duplicates"]}
            if not url:
                raise ValueError("нужна ссылка vless://, hysteria2:// или HTTPS-адрес подписки")
            sub = subscriptions.preview(url, name, allow_private, kind)
        except (OSError, ValueError) as exc:
            self.log(f"!! проверка ссылки не удалась: {exc}")
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "type": sub["kind"], "name": sub["name"],
                "host": sub["host"], "port": sub["port"],
                "profiles": sub["profiles"]}

    def _update_subscription(self, sid):
        try:
            data = tunnels.load()
            keep = [t["active"] for t in data["tunnels"]
                    if t.get("proto") == "vless" and t["active"]]
            r = subscriptions.refresh(sid, keep)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        self.log(f"→ подписка {sid} обновлена: +{r['added']}, "
                 f"изменено {r['updated']}, пропало {r['missing']}")
        return {"ok": True, **r}

    def _set_subscription_auto(self, sid, on):
        try:
            if on and not [p for p in subscriptions.list_profiles(sid)
                           if not p.get("missing")
                           and p.get("proto") in proxy.PROTOS]:
                return {"ok": False, "auto": False,
                        "error": "в подписке нет профилей для автоподбора"}
            sub = subscriptions.set_auto(sid, on)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        self.log(f"→ подписка «{sub['name']}»: авто-выбор "
                 f"{'включён' if on else 'выключен'}")
        return {"ok": True, "auto": on}

    def _auto_profiles(self, t, data=None):
        active = t.get("active") or ""
        if not active:
            return []
        data = data if data is not None else subscriptions.load()
        profile = subscriptions.find_profile(data, active)
        sid = (profile.get("source") or {}).get("subscription", "") if profile else ""
        sub = subscriptions.find(data, sid) if sid else None
        if sub is None or sub.get("auto") is not True:
            return []
        return [p for p in data["profiles"]
                if p["source"] == {"subscription": sid}
                and not p.get("missing") and p.get("proto") in proxy.PROTOS]

    def _auto_snapshot(self, tid):
        try:
            data = tunnels.load()
            sub_data = subscriptions.load()
        except (OSError, ValueError):
            return None
        t = tunnels.find(data, tid) if tid else tunnels.main_tunnel(data)
        if t is None or t.get("proto") != "vless":
            return None
        try:
            profiles = self._auto_profiles(t, sub_data)
        except (OSError, ValueError):
            return None
        if not profiles:
            return None
        return t, {p["id"]: p["fingerprint"] for p in profiles}

    def _auto_select(self, tid=""):
        snap = self._auto_snapshot(tid)
        if snap is None:
            return "", "", None
        t, marks = snap
        active = t.get("active") or ""
        human = self._human
        deadline = time.monotonic() + AUTO_BUDGET

        def stale():
            return (self._human != human or self.tunnel.cancel.is_set()
                    or self.prober.stop_event.is_set()
                    or time.monotonic() >= deadline)

        def probe(name):
            return self._finish_test(t, name, alone=True)["result"] == "up"

        def commit(name):
            try:
                with tunnels.LOCK, subscriptions.LOCK:
                    now = tunnels.load()
                    sub_now = subscriptions.load()
                    nt = tunnels.find(now, t["id"])
                    if (nt is None or nt.get("proto") != "vless"
                            or (nt.get("active") or "") != active):
                        return None
                    fresh = {p["id"]: p["fingerprint"]
                             for p in self._auto_profiles(nt, sub_now)}
                    if fresh != marks or name not in fresh or stale():
                        return None
                    return self._write_active(now, nt, name)
            except (OSError, ValueError):
                return None

        timed_out = "", "время автоподбора вышло", None
        if active and self._last_up_here(t, active):
            return active, "", None
        if active:
            works = probe(active)
            if stale():
                return timed_out
            if works:
                return active, "", None
        for name in [pid for pid in marks if pid != active][:AUTO_CANDIDATES]:
            if stale():
                return timed_out
            works = probe(name)
            if stale():
                return timed_out
            if not works:
                continue
            active_works = active and probe(active)
            if stale():
                return timed_out
            if active_works:
                return active, "", None
            previous = commit(name)
            if previous is None:
                return timed_out if stale() else ("", "результат автоподбора устарел", None)
            return name, "", previous
        return "", "рабочих профилей не нашлось", None

    def _list_subscriptions(self):
        try:
            subs = subscriptions.list_subscriptions()
            profiles = subscriptions.list_profiles()
            data = tunnels.load()
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        in_use = self._in_use(data)
        vless = [{"id": t["id"], "name": t["name"], "active": in_use[t["id"]]}
                 for t in data["tunnels"] if t.get("proto") == "vless"]
        return {"ok": True, "subscriptions": subs, "profiles": profiles,
                "tunnels": vless}

    def _export_links(self, scope, item_id, tunnel="", name=""):
        try:
            if scope in ("config", "tunnel"):
                links = exports.links(scope, tunnel, name)
            else:
                links = subscriptions.links(scope, item_id)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "text": "\n".join(links), "profiles": len(links)}

    def _export_configs(self, scope, tunnel="", name=""):
        try:
            entries, lines, manifest = exports.snapshot(scope, tunnel, name)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "entries": entries, "links": lines,
                "manifest": manifest}

    def _drop_profiles(self):
        data = tunnels.load()
        changed = False
        for t in data["tunnels"]:
            if t.get("proto") != "vless":
                continue
            have = tunnels.list_confs(t["id"], "vless")
            if t["active"] and t["active"] not in have:
                t["active"] = have[0] if have else ""
                changed = True
        if changed:
            tunnels.save(data)

    def _remove_subscription(self, sid):
        try:
            if not subscriptions.delete(sid):
                raise ValueError(f"нет подписки {sid}")
            self._drop_profiles()
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        self.log(f"→ удалена подписка {sid}")
        return {"ok": True, "id": sid}

    def _dedupe_subscriptions(self):
        try:
            result = subscriptions.dedupe()
            self._drop_profiles()
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        for sid in result["removed"]:
            self.log(f"→ удалена подписка {sid} (дубль)")
        return {"ok": True, **result}

    def _remove_profile(self, pid, tunnel="", drop_tunnel=False):
        """Удаляет профиль; main — как у _remove_config: активный основной по
        нему судит окно, спрашивать ли человека о полном переподключении."""
        try:
            data = tunnels.load()
            main = tunnels.main_tunnel(data)
            touch = False
            if (main is not None and main.get("enabled", True)
                    and main.get("proto", "wg") == "vless"):
                chosen = main.get("active") or ""
                if not chosen:
                    only = subscriptions.list_profiles()
                    chosen = only[0]["id"] if len(only) == 1 else ""
                touch = bool(chosen) and chosen == pid
            subscriptions.remove_profile(pid)
            self._drop_profiles()
            if drop_tunnel and tunnel and not subscriptions.list_profiles():
                data, t = self._load_target(tunnel)
                if t.get("proto") == "vless":
                    result = self._remove_tunnel(tunnel)
                    if not result["ok"]:
                        return result
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        self.log(f"→ удалён профиль {pid}")
        return {"ok": True, "id": pid, "main": touch}

    def _set_allow_private(self, sid, on):
        try:
            sub = subscriptions.set_allow_private(sid, on)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        self.log(f"→ подписка {sid}: allow_private={'да' if on else 'нет'}")
        return {"ok": True, "subscription": sub["id"],
                "allow_private": sub["allow_private"]}

    def _read_config(self, name, kind="", tunnel=""):
        """Отдаёт конфиг целиком, вместе с ключами.

        Каталог conf\\ закрыт от обычного пользователя, поэтому прочитать файл
        может только служба. Права проверяет ipc.Server: команды нет ни в
        READ_OPS, ни в USER_OPS, значит нужен администратор.
        """
        try:
            t = self._target(self._tunnels(), tunnel, kind)
            if t.get("proto") == "vless":
                profile = subscriptions.find_profile(subscriptions.load(), name)
                if profile is None:
                    raise ValueError(f"нет профиля {name} в туннеле «{t['name']}»")
                return {"ok": True, "text": proxy.canonical(profile)}
            path = tunnels.conf_path(t["id"], name)
            with open(path, encoding="utf-8", errors="replace") as fh:
                return {"ok": True, "text": fh.read()}
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}

    def _save_config(self, name, kind="", tunnel="", text=""):
        """Перезаписывает уже лежащий конфиг: правка в Блокноте без прав.

        Новых файлов не создаёт — этим занят add-config; имя и туннель
        проверяются по тому, что служба сама отдала в статусе.
        """
        text = (text or "").lstrip("\ufeff")
        bad = buildconfig.check_conf_text(text)
        if bad:
            return {"ok": False, "error": bad}
        try:
            t = self._target(self._tunnels(), tunnel, kind)
            if t.get("proto") == "vless":
                raise ValueError("VLESS-профиль меняется повторной вставкой ссылки")
            if name not in tunnels.list_confs(t["id"]):
                return {"ok": False, "error": f"нет конфига «{name}»"}
            self._write_conf(t["id"], name, text)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        self.log(f"→ конфиг {name}.conf в «{t['name']}» перезаписан")
        return {"ok": True}

    def _remove_configs(self, tunnel="", kind="", drop_tunnel=False):
        try:
            data, t = self._load_target(tunnel, kind)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        if t.get("proto") == "vless":
            return {"ok": False, "error": "у VLESS-туннеля нет .conf — удалите "
                                          "профиль (remove-profile)"}
        names = tunnels.list_confs(t["id"], t.get("proto", "wg"))
        if not names:
            return {"ok": False, "error": f"в туннеле «{t['name']}» нет конфигов"}
        main, gone, errors = False, 0, []
        for i, name in enumerate(names):
            r = self._remove_config(name, "", t["id"],
                                    drop_tunnel and i == len(names) - 1)
            if not r.get("ok"):
                errors.append(f"{name}.conf: {r.get('error', '')}")
                continue
            gone += 1
            main = main or bool(r.get("main"))
        if not gone:
            return {"ok": False, "error": "; ".join(errors)}
        return {"ok": True, "main": main, "removed": gone}

    def _remove_config(self, name, kind="", tunnel="", drop_tunnel=False):
        """Удаляет конфиг; drop_tunnel — и сам туннель, если конфигов в нём
        не осталось. Без него пустой туннель хранит правила до нового конфига.
        main в ответе — затронут активный основной: его правку окно применяет
        с вопросом, остальные — молча, секунды простоя допустимы."""
        try:
            data, t = self._load_target(tunnel, kind)
            if t.get("proto") == "vless":
                raise ValueError("у VLESS-туннеля нет .conf — удалите профиль "
                                 "(remove-profile)")
            os.remove(tunnels.conf_path(t["id"], name))
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        main = tunnels.main_tunnel(data)
        touch = main is not None and main.get("enabled", True) and t is main
        linked = t.get("amnezia", {})
        if linked.pop(name, None) is not None:
            if not linked:
                t.pop("amnezia", None)
            if not (drop_tunnel and not tunnels.list_confs(t["id"])) and t["active"] != name:
                try:
                    tunnels.save(data)
                except (OSError, ValueError) as exc:
                    return {"ok": False, "error": f"конфиг удалён, но привязку не записать: {exc}"}
        self.log(f"→ из туннеля «{t['name']}» удалён конфиг {name}.conf")
        with self._tests_lock:
            self._conf_checks.pop((t["id"], name), None)
            self._test_busy.discard((t["id"], name))
            queued = self._test_queues.get(t["id"])
            if queued:
                rest = [job for job in queued if job[1] != name]
                queued.clear()
                queued.extend(rest)
        if drop_tunnel and not tunnels.list_confs(t["id"]):
            data["tunnels"].remove(t)
            up = self._promote(data) if t["mode"] == "all" else None
            try:
                data = tunnels.save(data)
            except (OSError, ValueError) as exc:
                return {"ok": False, "error": f"конфиг удалён, но туннель остался: {exc}"}
            self.log(f"→ удалён туннель {t['id']}")
            self._log_promoted(up)
            self._drop_tunnel(t["id"])
        elif t["active"] == name:
            # Активный указывал бы на удалённый файл, и следующее «Включить»
            # падало бы с «нет конфига». Берём другой, а без него — пусто:
            # сборка тогда пропустит пустой туннель.
            rest = tunnels.list_confs(t["id"])
            t["active"] = rest[0] if rest else ""
            try:
                data = tunnels.save(data)
            except (OSError, ValueError) as exc:
                return {"ok": False, "error": f"конфиг удалён, но выбор не записать: {exc}"}
        return {"ok": True, "main": touch}

    def _move_config(self, tunnel, name, to, drop_tunnel=False):
        """Полный конфиг (0.0.0.0/0) — между основным туннелем и своим «по списку».

        to "new" — из основного в новый туннель «по списку» («только YouTube
        через NL»); to "all" — из «по списку» в основной запасным (нет
        основного — новым основным). Конфиг без 0.0.0.0/0 в основной не идёт:
        его сервер отбросил бы чужой трафик. drop_tunnel — как у remove-config.
        """
        try:
            if to not in ("new", "all"):
                raise ValueError(f"переносить можно в new или all, а не {to!r}")
            data, src = self._load_target(tunnel)
            if src.get("proto") == "vless":
                raise ValueError("профиль VLESS переносится только между "
                                 "VLESS-туннелями — перенос .conf не подходит")
            path = tunnels.conf_path(src["id"], name)
            need = "all" if to == "new" else "list"
            if src["mode"] != need:
                raise ValueError(f"«{src['name']}» — не туннель "
                                 + ("«весь остальной трафик»" if need == "all"
                                    else "«по списку»"))
            conf = _read_conf(src["id"], name)
            if conf is None:
                raise ValueError(f"нет конфига {name}.conf в туннеле «{src['name']}»")
            if not buildconfig.is_full(conf):
                raise ValueError(f"у {name}.conf в AllowedIPs нет 0.0.0.0/0: переносится "
                                 f"только конфиг на весь трафик")
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        rest = [c for c in tunnels.list_confs(src["id"]) if c != name]
        drop = drop_tunnel and not rest
        proto = src.get("proto", "wg")
        dst = self._proto_main(data, proto) if to == "all" else None
        if dst is not None and name in tunnels.list_confs(dst["id"], proto):
            return {"ok": False, "error": f"в «{dst['name']}» уже есть {name}.conf"}
        if dst is None and len(data["tunnels"]) - drop >= tunnels.MAX_TUNNELS:
            return {"ok": False, "error": f"туннелей уже {tunnels.MAX_TUNNELS}, больше нельзя"}
        if drop:
            data["tunnels"].remove(src)
        elif src["active"] == name:
            src["active"] = rest[0] if rest else ""
        if dst is None:
            main = tunnels.main_tunnel(data)
            dst = {"id": self._new_tid(data), "name": name,
                   "mode": "list" if to == "new" else "all", "proto": proto,
                   "active": "", "include": [], "exclude": [],
                   "enabled": main is None or to == "new"}
            if to == "all" and main is not None:
                for key in ("include", "exclude", "include_apps", "exclude_apps"):
                    dst[key] = list(main.get(key) or [])
            data["tunnels"].append(dst)
        linked = src.get("amnezia", {})
        token = linked.pop(name, None)
        if token:
            if not linked:
                src.pop("amnezia", None)
            dst.setdefault("amnezia", {})[name] = token
        self._keep_active(dst, tunnels.list_confs(dst["id"]), name)
        # Ушёл последний конфиг основного вместе с ним. Сам перенесённый в dst
        # не повышается: его и вынесли из основного «по списку».
        up = self._promote(data, skip=dst) if drop and src["mode"] == "all" else None
        moved = tunnels.conf_path(dst["id"], name)
        try:
            os.makedirs(tunnels.conf_dir(dst["id"]), exist_ok=True)
            os.replace(path, moved)
        except OSError as exc:
            return {"ok": False, "error": f"конфиг не перенести: {exc}"}
        try:
            tunnels.save(data)
        except (OSError, ValueError) as exc:
            # Файл — обратно: tunnels.json прежний и ждёт его на старом месте.
            try:
                os.replace(moved, path)
            except OSError:
                pass
            return {"ok": False, "error": str(exc)}
        self.log(f"→ конфиг {name}.conf из «{src['name']}» перенесён в «{dst['name']}» "
                 f"({dst['id']})")
        if drop:
            self.log(f"→ удалён туннель {src['id']}")
            self._log_promoted(up)
            self._drop_tunnel(src["id"])
        return {"ok": True, "tunnel": dst["id"], "name": name}

    def _switch_active(self, name, tid):
        queued = time.monotonic()
        if not self.lock.acquire(timeout=APPLY_WAIT):
            self._mark("ожидание смены конфига", queued, "занято")
            return {"ok": False, "error": f"уже идёт: {self.busy or 'операция'}"}
        began = time.monotonic()
        self._mark("ожидание смены конфига", queued)
        applied = False
        try:
            with tunnels.LOCK:
                selected = self._set_active(name, tunnel=tid, with_previous=True)
            if not selected["ok"]:
                return selected
            previous = selected.pop("previous")
            try:
                reply = self._apply_locked()
                applied = reply["ok"] and not reply.get("cancelled")
                if not applied:
                    return reply
                if reply.get("applied") == "full" or tid in reply.get("restarted", ()):
                    reply["route_gen"] = self.prober.route_gen()
                return {**selected, **reply}
            finally:
                if not applied:
                    self._restore_active(previous, name)
        finally:
            self.lock.release()
            self._mark("смена конфига", began, "готово" if applied else "не применено")

    def _set_active(self, name, tunnel="", kind="", *, with_previous=False):
        """Делает name активным конфигом туннеля; '' — снять выбор."""
        try:
            data, t = self._load_target(tunnel, kind)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        proto = t.get("proto", "wg")
        if name and name not in tunnels.list_confs(t["id"], proto):
            return {"ok": False,
                    "error": (f"нет профиля {name} в туннеле «{t['name']}»"
                              if proto == "vless"
                              else f"нет конфига {name}.conf в туннеле «{t['name']}»")}
        try:
            previous = self._write_active(data, t, name)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        reply = {"ok": True, "tunnel": t["id"], "active": name}
        if with_previous:
            reply["previous"] = previous
        return reply

    def _set_enabled(self, tunnel, on, replace=False):
        """Включает или выключает туннель: у выключенного нет процесса
        и rule-set пустой, конфиги и правила остаются. Выключенный основной
        остаётся основным, весь остальной трафик идёт напрямую. На живой VPN
        переносит apply отправителя, как после set-active и правки правил.

        Записи включаемого «по списку» уже забирает включённый (_clashing) — отказ с clash
        [{id, name}]: окно предлагает замену и повторяет с replace: мешающие
        выключаются в той же записи, и reload_sides опустошает их rule-set вместе с
        заполнением нового."""
        if not isinstance(on, bool):
            return {"ok": False, "error": "on должен быть true или false"}
        try:
            data, t = self._load_target(tunnel)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if t["enabled"] == on:
            return {"ok": True, "tunnel": t["id"], "enabled": on}
        if on and t["mode"] == "all":
            main = tunnels.main_tunnel(data)
            if main is not None and main is not t and main.get("enabled", True):
                main["enabled"] = False
        # Основной забирает оставшееся после «по списку»: его 0.0.0.0/0 им не мешает.
        off = self._clashing(data, t) if on and t["mode"] == "list" else []
        if off and not replace:
            names = ", ".join(f"«{o['name']}»" for o in off)
            return {"ok": False, "clash": [{"id": o["id"], "name": o["name"]} for o in off],
                    "error": f"«{t['name']}» забирает те же адреса, что {names}: "
                             f"вместе их не включить"}
        for o in off:
            o["enabled"] = False
        t["enabled"] = on
        r = self._save_tunnels(data, f"туннель {t['id']} "
                                     f"{'включён' if on else 'выключен'}"
                                     + (f" вместо {', '.join(o['id'] for o in off)}"
                                        if off else ""))
        return {**r, "tunnel": t["id"], "enabled": on} if r["ok"] else r

    def _set_profile(self, name):
        """Профиль — активный конфиг основного туннеля (`tunnelvpn profile`)."""
        r = self._set_active(name, kind="personal")
        return {"ok": True, "profile": name} if r["ok"] else r

    # ------------------------------------------------------------- туннели

    @staticmethod
    def _rules(text):
        """Поле списка правил → (записи, непонятые) или ValueError."""
        if not isinstance(text, str):
            raise ValueError("список правил должен быть текстом")
        entries, rejected = routelist.parse(text)
        if len(entries) > MAX_RULES:
            raise ValueError(f"в списке {len(entries)} записей, "
                             f"больше {MAX_RULES} нельзя")
        return entries, rejected

    @staticmethod
    def _apps(text):
        """Поле программ — пути по одному на строку → (пути, непонятые) или
        ValueError."""
        if not isinstance(text, str):
            raise ValueError("список программ должен быть текстом")
        entries, rejected = routelist.parse_apps(text)
        if len(entries) > routelist.MAX_APPS:
            raise ValueError(f"в списке {len(entries)} программ, "
                             f"больше {routelist.MAX_APPS} нельзя")
        return entries, rejected

    def _save_tunnels(self, data, done):
        """Пишет tunnels.json; done — строка в журнал службы."""
        try:
            tunnels.save(data)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}
        self.log(f"→ {done}")
        return {"ok": True}

    def _get_tunnels(self):
        """tunnels.json со списками правил и конфигами каждого туннеля.

        Только администратору: в списках адреса и домены рабочей сети. Испорченный
        файл — ошибка, а не пустой: редактор поверх пустого затёр бы туннели.

        full — у выбранного конфига 0.0.0.0/0. switchable — у листа есть
        вкладки «Исключать / Только выбранные»: основной, отмеченный вкладкой
        (pinned) или полный конфиг, у которого своего основного нет. Тогда
        вкладки видны и в режиме «по списку».
        """
        try:
            data = tunnels.load()
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        in_use = self._in_use(data)
        mains = {t.get("proto", "wg") for t in data["tunnels"]
                 if t["mode"] == "all" and t.get("enabled", True)}
        for t in data["tunnels"]:
            proto = t.get("proto", "wg")
            t["confs"] = tunnels.list_confs(t["id"], proto)
            t["full"] = _conf_full(t["id"], in_use[t["id"]], proto)
            t["switchable"] = (t["mode"] == "all" or bool(t.get("pinned"))
                               or (t["full"] and proto not in mains))
        return {"ok": True, **data}

    def _add_tunnel(self, name, mode):
        """Новый туннель в конце списка. id выдаёт служба (t1, t2…): имя
        человека — кириллица, а id — имя папки и часть тегов sing-box."""
        try:
            data = tunnels.load()
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        tid = self._new_tid(data)
        data["tunnels"].append({"id": tid, "name": name, "mode": mode,
                                "active": "", "include": [], "exclude": []})
        r = self._save_tunnels(data, f"добавлен туннель {tid}")
        return {**r, "id": tid} if r["ok"] else r

    def _set_tunnel(self, tunnel, payload):
        """Меняет у туннеля то, что пришло: name, mode, include, exclude,
        include_apps, exclude_apps.

        Списки — текстом поля, как его ввёл человек (routelist.parse,
        программы — routelist.parse_apps).
        Понятое сохраняется, непонятое возвращается в rejected: окно его
        покажет, молча ничего не пропадает.

        mode all — «всё остальное через этот туннель»: прежний основной
        становится «по списку», как переключатель; list у основного — всё
        остальное напрямую. Запись, которую уже забирает другой туннель «по
        списку», — отказ с problems [{field, text}]: окно ставит их под поля.
        keep_enabled — смена режима с вкладки листа выключенный туннель не
        включает; пункт меню ⋮ «Всё остальное через этот» — включает.

        «Пускать» стёрто у полного конфига «по списку»: 0.0.0.0/0 в списке не
        берётся (allowed_nets), и такой туннель не вёз бы ничего. Основного нет —
        становится им (в ответе mode); есть — конфиг уходит к нему запасным, а
        туннель — вместе с ним (в ответе moved). Списки «Мимо VPN» и «Программы
        мимо VPN» остаются в файле: в «по списку» они не действуют и вернутся,
        если туннель снова станет основным.
        """
        try:
            p = self._plan_tunnel(tunnel, payload)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        data, t, main, problems = p["data"], p["t"], p["main"], p["problems"]
        if not problems and p["spare"]:
            r = self._to_spare(data, t, main)
            if r["ok"]:
                return r
            problems = [{"field": "include", "text": r["error"]}]
        if problems:
            return {"ok": False, "problems": problems,
                    "error": "; ".join(x["text"] for x in problems)}
        r = self._save_tunnels(data, f"изменён туннель {t['id']}"
                               + (" — без «пускать» стал основным" if p["promoted"] else ""))
        # Сохранённые списки — окну: поля показывают записи в том виде, как
        # их понял routelist, рядом с непонятыми; mode — туннель мог стать основным.
        return ({**r, "rejected": p["rejected"], "include": t["include"],
                 "exclude": t["exclude"], "include_apps": t["include_apps"],
                 "exclude_apps": t["exclude_apps"],
                 "mode": t["mode"], "enabled": t["enabled"]} if r["ok"] else r)

    def _plan_tunnel(self, tunnel, payload):
        """Правка set-tunnel без записи: свежий tunnels.json с ней и что из неё
        выйдет — {data, t, main, rejected, promoted, spare, problems}. promoted —
        без «пускать» станет основным, spare — уйдёт запасным к main. Отказ
        разбора (нет туннеля, больше MAX_RULES, нет 0.0.0.0/0 для all) — ValueError."""
        data, t = self._load_target(tunnel)
        rejected = {}
        for key in ("include", "exclude"):
            if key in payload:
                t[key], rejected[key] = self._rules(payload[key])
        if "exclude_apps" in payload:
            t["exclude_apps"], rejected["exclude_apps"] = self._apps(payload["exclude_apps"])
        if "include_apps" in payload:
            t["include_apps"], rejected["include_apps"] = self._apps(payload["include_apps"])
        changed = [t]
        if payload.get("mode") == "all" and t["mode"] != "all":
            # «Весь остальной через этот» — чтобы вез, а не стал выключенным
            # основным. Вкладка листа выключенный туннель не включает: тогда
            # и живой основной не трогаем, режим возьмут на включении.
            if not payload.get("keep_enabled"):
                t["enabled"] = True
            changed += self._make_main(data, t)
        for key in ("name", "mode"):
            if key in payload:
                t[key] = payload[key]
        # Вкладка листа: выбранный режим важнее эвристики «пустой полный
        # конфиг не везёт ничего». «Только выбранные» с пустыми списками —
        # легальное состояние, туннель не уходит запасным и не становится
        # основным сам.
        if payload.get("mode") == "list":
            t["pinned"] = True
        elif payload.get("mode") == "all":
            t.pop("pinned", None)
        main = tunnels.main_tunnel(data)
        idle = (("include" in payload or "include_apps" in payload)
                and self._idle_full(data, t))
        if idle and main is None:
            t["mode"] = "all"
            t["enabled"] = True
        spare = idle and main is not None
        problems = self._clash_of(data, changed)
        if spare:
            problems += self._spare_blocks(t, main, rejected)
        return {"data": data, "t": t, "main": main, "rejected": rejected,
                "promoted": idle and main is None, "spare": spare, "problems": problems}

    def _check_rules(self, tunnel, payload):
        """check-rules: что set-tunnel сказал бы о списках, ничего не записывая, —
        лист окна проверяет дубли с другими туннелями на лету. fate — куда
        туннель уйдёт без «пускать»: {to: main} или {to: spare, main: имя}."""
        lists = {k: payload[k]
                 for k in ("include", "exclude", "include_apps", "exclude_apps")
                 if k in payload}
        try:
            p = self._plan_tunnel(tunnel, lists)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        dst = self._proto_main(p["data"], p["t"].get("proto", "wg"))
        fate = ({"to": "main"} if p["promoted"]
                else {"to": "spare",
                      "main": dst["name"] if dst is not None
                      else self._in_use(p["data"])[p["t"]["id"]]}
                if p["spare"] else {})
        return {"ok": True, "include": p["t"]["include"], "exclude": p["t"]["exclude"],
                "include_apps": p["t"]["include_apps"],
                "rejected": p["rejected"], "problems": p["problems"], "fate": fate}

    @staticmethod
    def _spare_blocks(t, main, rejected):
        """Почему полный конфиг t без «пускать» не уходит запасным к main —
        [{field, text}] для листа окна. Непонятое в полях тоже держит: с
        удалённым туннелем оно пропало бы молча."""
        out = [{"field": k, "text": f"Не распознано: {', '.join(bad)} → подробности под полем"}
               for k, bad in rejected.items() if bad]
        texts = []
        if len(tunnels.list_confs(t["id"], t.get("proto", "wg"))) > 1:
            texts.append(f"у «{t['name']}» несколько конфигов — запасным к "
                       f"«{main['name']}» уходит только единственный: уберите лишние "
                       f"или впишите, что пускать через него")
        return out + [{"field": "include", "text": x} for x in texts]

    def _to_spare(self, data, t, main):
        """Единственный конфиг t — запасным к основному main, туннель t уходит
        (как move-config to all с drop_tunnel). Ответ — moved для окна."""
        name = self._in_use(data)[t["id"]]
        r = self._move_config(t["id"], name, "all", drop_tunnel=True)
        if not r["ok"]:
            return r
        dst = tunnels.find(tunnels.load(), r["tunnel"])
        return {"ok": True, "moved": {"tunnel": r["tunnel"], "name": name,
                                      "main": dst["name"] if dst is not None else main["name"]}}

    def _idle_full(self, data, t):
        """Полный конфиг «по списку» с пустыми «пускать» и программами через
        VPN: такой не везёт ничего. Режим, выбранный вкладкой, это не
        отменяет: там пустые списки — решение человека."""
        return (t["mode"] == "list" and not t.get("pinned")
                and not t["include"] and not t["include_apps"]
                and _conf_full(t["id"], self._in_use(data)[t["id"]],
                               t.get("proto", "wg")))

    def _promote(self, data, skip=None):
        """Основной ушёл (удалён или перенесён) — им становится первый по
        tunnels.json полный конфиг «по списку» без «пускать», кроме skip:
        иначе он так и не вёз бы ничего. Остальные такие — как есть. Вызывать
        до tunnels.save, только если основной был и ушёл этой командой: «Всё
        остальное напрямую» (основной в list) — выбор человека, его не отменяем.
        Исключение — _wake_all: «Включить», когда не включено ничего.
        Выключенный основной — всё ещё основной: его место не занимаем. Новый
        основной или None — в журнал его пишет вызвавший, после записи файла."""
        if tunnels.main_tunnel(data) is not None:
            return None
        for t in data["tunnels"]:
            # Выключенный — тоже выбор человека: основным его не включаем.
            if t is not skip and t["enabled"] and self._idle_full(data, t):
                t["mode"] = "all"
                return t
        return None

    def _log_promoted(self, t):
        if t is not None:
            self.log(f"→ основного нет: «{t['name']}» без «пускать» стал основным")

    def _make_main(self, data, t):
        """Готовит t к режиму all: конфиг должен забирать весь трафик, иначе
        его сервер отбросил бы чужой. Прежний основной → list с вкладками
        (pinned); он и возвращается — его записи тоже проверяются на дубль.
        Выключенный t основной не трогает: вкладка листа только запоминает
        режим, а прежний основной меняется при включении (_set_enabled)."""
        if not _conf_full(t["id"], self._in_use(data)[t["id"]],
                          t.get("proto", "wg")):
            raise ValueError(f"у «{t['name']}» нет конфига с 0.0.0.0/0 в AllowedIPs — "
                             f"весь остальной трафик его сервер отбросил бы")
        if not t.get("enabled", True):
            return []
        main = tunnels.main_tunnel(data)
        if main is None or not main.get("enabled", True):
            return []
        main["mode"] = "list"
        # Вкладки прежнего основного остаются: его настройки помнятся по id,
        # и вернуться в «Исключать» можно тем же сегментом.
        main["pinned"] = True
        return [main]

    def _clash_of(self, data, changed):
        """Все дубли записей «пускать» между туннелями «по списку», где
        хоть один из changed, — [{field: "include", text, entry}] для листа окна
        (entry — спорная запись: есть в листе — окно найдёт её строку); [] — дублей нет. Старые дубли других пар правку не держат: их порядок в
        файле не менялся. Изменённые — первыми: одна и та же запись у двух
        туннелей — одна причина, словами листа изменённого («уже в «Лаб»»)."""
        confs = {t["id"]: c for t, c in self._list_confs(data)}
        in_use = self._in_use(data)
        ids = {t["id"] for t in changed}
        # Выключенный ничего не забирает: «Офис» и «Офис-2» с одной сетью
        # лежат рядом, включён один; второй — заменой (_set_enabled).
        lists = sorted((t for t in data["tunnels"] if t["mode"] == "list" and t["enabled"]),
                       key=lambda t: t["id"] not in ids)
        seen, found = set(), []
        for t in lists:
            for other in lists:
                if other is t or not {t["id"], other["id"]} & ids:
                    continue
                # Неизменённый t — только против AllowedIPs изменённого: «пускать»
                # пары уже сверены с его стороны, а вторая причина на то же
                # пересечение (x.a.ru и a.ru) звала бы убрать чужую запись.
                if t["id"] not in ids:
                    other = {**other, "include": []}
                for entry, why in _clash(t, other, confs.get(other["id"]),
                                         in_use[other["id"]]):
                    key = (frozenset((t["id"], other["id"])), entry)
                    if key not in seen:
                        seen.add(key)
                        found.append((entry, why))
        return [{"field": "include", "text": w, "entry": e} for e, w in found]

    def _clashing(self, data, t):
        """Включённые туннели «по списку», чьи записи пересекаются с
        записями t — «пускать» и сетями конфига с обеих сторон: включённый вместе
        с ними t отдал бы общее тому, что выше в файле. В отличие от _clash_of, сети
        конфига t тоже сверяются: новый туннель из «отдельным туннелем» ведёт
        только ими."""
        confs = {u["id"]: c for u, c in self._list_confs(data)}
        in_use = self._in_use(data)
        conf = confs.get(t["id"])
        own = {**t, "include": t["include"]
               + (buildconfig.allowed_nets(conf, v6=True) if conf else [])}
        return [o for o in data["tunnels"]
                if o is not t and o["mode"] == "list" and o["enabled"]
                and _clash(own, o, confs.get(o["id"]), in_use[o["id"]])]

    def _remove_tunnel(self, tunnel):
        """Убирает туннель вместе с папкой его конфигов."""
        try:
            data, t = self._load_target(tunnel)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        data["tunnels"].remove(t)
        up = self._promote(data) if t["mode"] == "all" else None
        r = self._save_tunnels(data, f"удалён туннель {t['id']}")
        if r["ok"]:
            self._log_promoted(up)
            self._drop_tunnel(t["id"])
        return r

    def _drop_tunnel(self, tid):
        """Что осталось от удалённого туннеля, — после записи tunnels.json:
        итог проверки (Prober.forget_check) и папка конфигов. Сбой оставит
        папку без туннеля, а не туннель без конфигов. Такую папку _new_tid
        обходит."""
        self.prober.forget_check(tid)
        with tunnels.LOCK:
            self._active_choices = {k: v for k, v in self._active_choices.items() if k != tid}
        try:
            shutil.rmtree(tunnels.conf_dir(tid))
        except FileNotFoundError:
            pass
        except OSError as exc:
            self.log(f"!! не удалить конфиги туннеля {tid}: {exc}")

    def _set_log_level(self, level):
        try:
            data = tunnels.load()
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        data["log_level"] = level
        return self._save_tunnels(data, f"уровень журнала sing-box: {level}")

    def _set_kill_switch(self, on):
        if not isinstance(on, bool):
            return {"ok": False, "error": "kill-switch: ожидаю true или false"}
        try:
            data = tunnels.load()
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        data["kill_switch"] = on
        proc = self.tunnel.proc
        if on and proc is not None and proc.poll() is None:
            try:
                killguard.apply(data, winnet.tun_index(paths.TUN_IP))
            except OSError as exc:
                self.log(f"!! системный kill-switch не изменён: {exc}")
                return {"ok": False, "error": "Не удалось изменить системную блокировку трафика"}
        reply = self._save_tunnels(data, f"kill-switch {'включён' if on else 'выключен'}")
        if reply["ok"] and not on:
            try:
                killguard.apply(data, winnet.tun_index(paths.TUN_IP))
            except OSError as exc:
                self.log(f"!! системный kill-switch не снят: {exc}")
                return {"ok": False, "error": "Не удалось снять системную блокировку трафика"}
        proc = self.tunnel.proc
        if not reply["ok"] or proc is None or proc.poll() is not None:
            return reply
        out, away = self.tunnel.out_now(), self.tunnel.away()
        if out in buildconfig.AWAY_TAGS and out != away:
            if self.tunnel.set_out(away):
                self.prober.set(out=away)
                self.prober.remeasure()
            else:
                actual = self.tunnel.out_now()
                if actual != out:
                    self.prober.set(out=actual)
                self.log("!! kill-switch: выход не переключён — "
                         "оставляю защиту")
        return reply

    def _tail_log(self, lines):
        """Последние строки журналов по времени: sing-box — основного,
        туннелей и их проверок (trial), — и службы. Их показывает окно;
        строки туннеля помечены его именем. Туннели — те, что подняли при
        включении, а до него — из tunnels.json.

        sing-box — последние lines, служба — свои SERVICE_TAIL сверх них, в виде
        строки sing-box: уровень WARN у «!!», id «[служба]», метка — туннель,
        о котором строка (_line_mark). Иначе фильтры окна по туннелю и уровню
        видели бы одни соединения, а не то, что решила служба."""
        names = {t["id"]: t["name"] for t in self._tunnels()["tunnels"]}
        sides = {s.tid: s.title for s in self.tunnel.sides} or names
        names = {**names, **sides}
        out = []
        for prefix, mark in (("vpn", ""),
                             *((tunnel.log_prefix(tid), f"[{name}] ")
                               for tid, name in sides.items()),
                             *((f"{tunnel.TRIAL_PREFIX}-{tid}", f"[{name}] ")
                               for tid, name in names.items())):
            stamp = ""
            files = paths.log_files(prefix)
            for line in _tail_file(files[-1]) if files else ():
                m = STAMP_RE.search(line[:40])
                # Строка без штампа (трассировка, обрывок) — за предыдущей своего журнала.
                stamp = m.group(1) if m else stamp
                out.append((stamp, mark + line))
        out.sort(key=lambda item: item[0])        # устойчиво: порядок журнала цел
        out = out[-lines:] + _service_lines(names)
        out.sort(key=lambda item: item[0])
        return [line for _, line in out]


def _service_lines(names):
    """[(штамп, строка)] — хвост журнала службы в виде строк sing-box для окна.
    Строка с отступом — продолжение предыдущей («   вручную: …», сводка сборки):
    её уровень, а метка — своя или предыдущей."""
    tz = datetime.datetime.now().astimezone().strftime("%z")
    out, level, mark = [], "INFO", ""
    for line in _tail_file(SERVICE_LOG)[-SERVICE_TAIL:]:
        m = SERVICE_LINE_RE.fullmatch(line)
        if not m or not m.group(2).strip():
            continue
        stamp, text = m.groups()
        if text[0].isspace():
            mark = _line_mark(text, names) or mark
        else:
            level = "WARN" if text.startswith("!!") else "INFO"
            mark = _line_mark(text, names)
        body = text.strip().removeprefix("→ ").removeprefix("!! ")
        out.append((stamp, f"{mark}{tz} {stamp} {level} [служба] {body}"))
    return out


def _line_mark(text, names):
    """Метка «[имя] » туннеля, о котором строка службы: его «имя», id словом
    или в теге (wg-<id>, tunnel-<id>). Названы два туннеля или ни одного —
    строка общая, без метки. names — {id: имя}."""
    hit = {tid for tid, name in names.items()
           if f"«{name}»" in text
           or re.search(rf"(?<![\w.-])(?:wg-|tunnel-|trial-)?{re.escape(tid)}(?![\w-])", text)}
    return f"[{names[hit.pop()]}] " if len(hit) == 1 else ""


def _tail_file(path):
    """Хвост файла path строками.

    Читаем только хвост файла: за долгую сессию журнал вырастает
    до мегабайт, а окно спрашивает его раз в две секунды — целиком это
    было бы чтение и разбор всего файла на каждый опрос.
    """
    try:
        with open(path, "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - LOG_TAIL_BYTES))
            data = fh.read()
    except OSError:
        return []
    out = data.decode("utf-8", errors="replace").splitlines()
    if size > LOG_TAIL_BYTES:
        out = out[1:]          # первая строка хвоста обрезана посередине
    return out


# ------------------------------------------------------- обвязка Windows

def _service_class():
    """Класс службы собираем лениво: pywin32 нужен только здесь."""
    # Класс кладём в модуль под его именем: win32serviceutil строит строку
    # класса через pickle.whichmodule, а с Python 3.14 тот проверяет, что
    # tunnelvpn.service.TunnelVPNService существует, и иначе падают все команды
    # service install/remove/start/stop.
    global TunnelVPNService
    import win32event
    import win32service
    import win32serviceutil

    class TunnelVPNService(win32serviceutil.ServiceFramework):
        _svc_name_ = paths.SERVICE_NAME
        _svc_display_name_ = paths.SERVICE_DISPLAY
        _svc_description_ = ("Два туннеля WireGuard одновременно: рабочий и "
                             "личный. Держит маршруты и убирает их за собой.")

        # В собранном виде службу запускает не python.exe со скриптом, а наш
        # собственный exe. Диспетчеру служб нужно сказать об этом явно, иначе
        # он пропишет в реестр путь к несуществующему pythonservice.exe и
        # служба не стартует вовсе — с невнятной ошибкой 1053.
        if getattr(sys, "frozen", False):
            _exe_name_ = sys.executable
            _exe_args_ = "service run"

        def __init__(self, args):
            super().__init__(args)
            self.wait_stop = win32event.CreateEvent(None, 0, 0, None)
            self.core = Core()

        def SvcStop(self):
            # Останов может занять секунды: уборка маршрутов ходит в
            # PowerShell. Предупреждаем диспетчер, иначе он решит, что служба
            # зависла, и убьёт её посреди уборки.
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING,
                                     waitHint=60000)
            try:
                self.core.shutdown()
            finally:
                win32event.SetEvent(self.wait_stop)

        def SvcDoRun(self):
            # В журнал событий Windows не пишем: источником сообщений там
            # прописан _internal\win32\servicemanager.pyd, и служба журнала,
            # показав запись, держит его загруженным до перезагрузки — после
            # удаления программы в Program Files оставалась папка с ним.
            # Запуск и так виден в нашем логе (Core.start).
            self.core.start()
            win32event.WaitForSingleObject(self.wait_stop, win32event.INFINITE)

    return TunnelVPNService


def run_in_console():
    """Тот же Core, но в консоли — для отладки без установки службы."""
    import time
    core = Core()
    core.start()
    print(f"TunnelVPN {paths.version()}: служба работает в консоли, Ctrl+C — выход")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        core.shutdown()


def run_dispatcher():
    """Точка входа, которую зовёт диспетчер служб у собранного exe.

    Из исходников этот путь не используется: там службу запускает
    pythonservice.exe, и win32serviceutil разбирается сам.
    """
    import servicemanager
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(_service_class())
    servicemanager.StartServiceCtrlDispatcher()


def handle_command_line():
    """install / remove / start / stop / restart через win32serviceutil.
    Код ошибки Windows, 0 — вышло: по нему установщик видит, что службы нет."""
    import win32serviceutil
    return win32serviceutil.HandleCommandLine(_service_class())
