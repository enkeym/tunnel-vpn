"""Значок в трее: включить, выключить, туннели с кружком статуса, открыть окно.

Остальное — конфиги, вкл/выкл туннелей, правила, настройки — только в
окне: меню трея держим коротким, а управление — в одном месте. Клик по туннелю
открывает окно у его карточки.

Туннелем владеет служба, трей шлёт ей команды через именованный канал.
Установленный трей работает от администратора, и окно наследует его права:
конфиги с ключами служба принимает только от администратора, и так UAC
спрашивается один раз при запуске, а не на каждое добавление конфига.
Права он поднимает сам (run), а не манифестом: ярлык к уже работающему трею открывает окно без UAC.

Значок рисуется кодом (icon.tray), а не берётся из файла: состояний
шесть, и каждое рисуется сразу в размер трея при нынешнем масштабе экрана.
Тёмная обводка держит его и на светлой, и на тёмной панели задач.
"""

import functools
import os
import sys
import tempfile
import threading
import time

from . import instance, ipc, paths, portable, settings, sysproxy, tunnels, update, window
from .icon import TRAY, rgba
from .icon import tray as tray_image
from .settings import TRAY_TASK

# Включение у службы идёт ~1,2 с: при опросе раз в три секунды жёлтый
# «включаю» почти не попадал в опрос, если включали из окна.
POLL_EVERY = 1.0
# Сколько выход ждёт, пока служба закончит начатый start и примет stop.
QUIT_WAIT = 40.0
# Служба молчит по каналу дольше HEAL_AFTER — трей перезапускает её сам, не
# чаще раза в HEAL_EVERY. Раньше окно звало перезагрузить компьютер: процесс
# службы жив, и диспетчер служб сам её не перезапустит. Не меньше: служба
# объявляет себя работающей раньше, чем открывает канал (Core.start → _migrate).
HEAL_AFTER = 15.0
HEAL_EVERY = 120.0
# Журнал трея (в LOGS): что он сделал со службой сам. Больше — начинается заново.
TRAY_LOG_BYTES = 256 * 1024
# Сколько живое окно имеет на то, чтобы принять сигнал и стать видимым.
# Не стало — процесс завис, его снимаем и запускаем новое окно.
WINDOW_SHOW_WAIT = 5.0
# Окно, чей WebView2 умер (window.WEBVIEW_DIED*), заменяем, только если оно прожило
# столько: WebView2, падающий сразу после старта, иначе крутил бы перезапуски.
WEBVIEW_DIED_GAP = 60.0
# Сколько второй запуск ждёт, пока первый трей начнёт слушать «покажи окно».
OPEN_SIGNAL_WAIT = 2.0
# Сколько ярлык ждёт трей, запущенный задачей автозапуска (settings.TRAY_TASK):
# планировщик и импорт pystray — несколько секунд.
TASK_OPEN_WAIT = 15.0
# Проверка новой версии: первая — не сразу после входа, дальше раз в 12 часов.
# Найденная — пункт меню, без уведомлений Windows по таймеру.
UPDATE_FIRST = 60.0
UPDATE_EVERY = 12 * 3600.0

# Пределы полей NOTIFYICONDATA с завершающим нулём. pystray их не обрезает:
# строка длиннее — ValueError, и падает тот поток, который менял подпись.
# Раньше это был поток опроса: длинная ошибка в статусе (путь к логу)
# убивала его, и значок навсегда застывал в последнем цвете.
TIP_MAX = 127
INFO_MAX = 255

# Цвета состояний — те же, что у значка (icon.TRAY) и статусов окна.
COLORS = {state: rgba(color) for state, (color, _mark) in TRAY.items()}

# Длиннее имя туннеля в меню обрезаем: меню растягивается по самому длинному
# пункту, и имя в сотню знаков сделало бы его шириной в пол-экрана.
NAME_MAX = 28

# Свои сообщения окну значка pystray. Всё, что трогает HMENU, идёт через них
# в поток значка: там же открывается меню, и перестройка не может попасть
# между открытием и закрытием — update_menu() удалил бы показанное меню.
WM_APP = 0x8000
WM_SYNC_MENU = WM_APP + 1
WM_CHECKED = WM_APP + 2
# Двойной левый клик по значку. Оболочка шлёт его в WM_NOTIFY сама, а
# pystray не разбирает: у него только WM_LBUTTONUP и WM_RBUTTONUP. Окно
# открывает уже первый клик (WM_LBUTTONUP), двойной его только гасим.
WM_LBUTTONDBLCLK = 0x0203
# Меню по центру над значком (у pystray — правым краем по курсору).
TPM_CENTERALIGN = 0x0004


def _icon_image(state):
    """Значок состояния в размер трея. Pillow приходит вместе с pystray."""
    return tray_image(state, _tray_size())


def _tray_size():
    """Сторона значка в трее: 16 при 100 %, 20 при 125 %, 24 при 150 %.
    Правду она говорит после _dpi_aware, до него всегда 16."""
    import win32api
    return win32api.GetSystemMetrics(49) or 16             # SM_CXSMICON


def _main_on(st):
    """Работающий основной из статуса — в режиме all и не выключенный, иначе
    None. Выключенный основной остаётся основным, но не везёт ничего: всё
    остальное идёт напрямую, как без основного, — это не запасной выход."""
    main = tunnels.by_kind(st.get("tunnels") or [], "personal")
    return main if main and main.get("enabled") is not False else None


def _carries(t):
    return t.get("carries") is not False


def _stray(st):
    if not st.get("up") or _main_on(st):
        return False
    on = [t for t in st.get("tunnels") or [] if t.get("enabled") is not False]
    return bool(on) and not any(_carries(t) for t in on)


def _away(st):
    """Куда ушёл выход мимо работающего основного: 'block' (kill-switch),
    'direct' (запасной) или ''. out служба переключает раньше, чем проверка
    выхода перемерит exit_state, — out решает первым."""
    if not _main_on(st):
        return ""
    out = st.get("out")
    if out in ("block", "direct"):
        return out
    return {"blocked": "block", "direct": "direct"}.get(st.get("exit_state"), "")


def _silent(st):
    """Туннели «по списку», что не ответили на проверку, — как silent в
    ui/js/model.js:model. Идущая проверка делает прошлый ответ устаревшим."""
    if not st.get("up"):
        return []
    return [t for t in st.get("tunnels") or []
            if t.get("mode") == "list" and t.get("enabled") is not False
            and t.get("check") == "error" and not t.get("checking")]


def _silent_text(silent):
    """Что сказать о молчащих «по списку»: подпись и уведомление. Имя — как
    tname в окне: выбранный конфиг, без него — туннель."""
    names = ", ".join(f"«{_conf_name(t) or t['name']}»" for t in silent)
    verb = "не отвечает" if len(silent) == 1 else "не отвечают"
    return f"{names} {verb} · остальное работает"


_TRAY_LINK = {
    "off": "off", "error": "error", "waiting": "busy",
    "leak": "leak", "blocked": "blocked", "fallback": "fallback",
    "list": "up", "tunnel": "up", "idle": "fallback",
    "checking": "side", "main_down": "side",
}


def _tray_state(st):
    """Состояние значка (ключ icon.TRAY) по статусу службы. Порядок — как
    у заголовка окна: утечка IPv6 раньше запасного выхода, а на запасном
    выходе адрес провайдера ожидаем, это не утечка. Повтор подъёма (retrying)
    — ожидание, не ошибка; молчащий «по списку» — после запасного и утечки."""
    link = (st.get("link") or {}).get("kind")
    if link in ("blocked", "leak"):
        return _TRAY_LINK[link]
    if st.get("busy"):
        return "busy"
    if link in _TRAY_LINK:
        return _TRAY_LINK[link]
    if not st.get("up"):
        if st.get("retrying"):
            return "busy"
        return "error" if st.get("last_error") else "off"
    if st.get("v6_leak"):
        return "leak"
    away = _away(st)
    if away == "block":
        return "blocked"
    if away == "direct":
        return "fallback"
    if st.get("exit_state") == "leak":
        return "leak"
    if _stray(st):
        return "fallback"
    if _silent(st):
        return "side"
    return "up"


class Tray:
    def __init__(self):
        self.icon = None
        self.state = "off"
        self.status = {}
        self._last_menu_sig = None
        self._window_proc = None
        # Открытие окна зовут меню, второй запуск ярлыка и прогрев —
        # каждый из своего потока; без замка два разом запустили бы два окна.
        self._window_lock = threading.Lock()
        # Команды трея, на которые служба ещё не ответила. Пока они есть,
        # значок жёлтый сразу, а не с первым опросом, заставшим службу занятой.
        self._pending = 0
        self._state_lock = threading.Lock()
        # Меню и кружки — только в потоке значка (см. WM_SYNC_MENU).
        self._menu_open = False
        # id туннелей, чей ответ на проверку при открытии меню ещё не пришёл.
        self._checking = frozenset()
        self._check_gen = 0
        # id туннелей на момент открытия меню: номер бита в lParam WM_CHECKED.
        self._check_ids = ()
        # Пункты туннелей по id и id в порядке меню. Оба меняет только
        # _sync_menu (пункты — через _tunnel_entries): _paint_dots ищет пункт по
        # identity в list(self.icon.menu), и список между перестройками обязан
        # совпадать с показанным HMENU.
        self._tunnel_items = {}
        self._menu_ids = ()
        # Обновление из окна идёт (update.pending): значок жёлтый до самого
        # закрытия трея установщиком.
        self.installing = False
        # Версия новее нынешней по последней проверке; пункт меню и версия в
        # показанном HMENU — как _menu_ids, меняет только _sync_menu.
        self.offer = None
        self._offer_item = None
        self._menu_offer = None
        self.stop_event = threading.Event()
        # С какого опроса служба молчит (monotonic), когда трей последний раз
        # её перезапускал и идёт ли перезапуск сейчас (_maybe_heal).
        self._silent_since = None
        self._healed_at = None
        self._healing = False
        # id «по списку», о чьём молчании уже сказали (_note_silent): уведомление
        # — одно на переход в «не отвечает», а не на каждый опрос.
        self._told_silent = frozenset()
        self._proxy_target = ""

    # ------------------------------------------------------------- статус

    def poll(self):
        while not self.stop_event.is_set():
            try:
                self._poll_once()
            except Exception:                              # noqa: BLE001
                # Поток опроса один, и умереть ему нельзя: без него значок
                # перестаёт отражать состояние, а меню — включать и выключать.
                pass
            self.stop_event.wait(POLL_EVERY)

    def _poll_once(self):
        # Опрос идёт и из своего потока, и из потоков команд по их окончании.
        with self._state_lock:
            self._poll_locked()

    def _poll_locked(self):
        self.installing = _installing()
        try:
            self.status = ipc.call("status").get("status", {})
            self._silent_since = None
            new = ("busy" if self._pending or self.installing
                   else _tray_state(self.status))
        except ipc.NotRunning as exc:
            self.status = {}
            self._maybe_heal(exc)
            # Установщик остановил службу — это ход обновления, не сбой.
            new = "busy" if self.installing or self._healing else "error"
        target = (self.status.get("proxy", "")
                  if self.status.get("net_mode") == "proxy" else "")
        if target != self._proxy_target:
            sysproxy.notify()
            self._proxy_target = target
        self._note_silent()
        if new != self.state:
            self.state = new
            self._refresh_icon()
        else:
            # Подпись меняется и без смены цвета: профиль, адрес выхода.
            self._refresh_title()
        # pystray на Windows собирает меню один раз, в update_menu(), и потом
        # показывает готовое. Перестраивать только при смене цвета мало: меню
        # строилось до первого ответа службы, первый опрос давал тот же цвет
        # «выключен», и пункты, зависящие от статуса, так и оставались серыми.
        if self._menu_sig() != self._last_menu_sig:
            self._post(WM_SYNC_MENU)

    def _note_silent(self):
        """Разовое уведомление при переходе «по списку» в «не отвечает». Значок
        жёлтый, пока туннель молчит (_tray_state), а всплывающее сообщение —
        снова только после ответа. На время проверки прошлый итог держится:
        перепроверка с тем же отказом — не новый переход."""
        st = self.status
        silent = _silent(st)
        checking = {t["id"] for t in st.get("tunnels") or []
                    if st.get("up") and t.get("checking")}
        fresh = [t for t in silent if t["id"] not in self._told_silent]
        self._told_silent = (frozenset(t["id"] for t in silent)
                             | (self._told_silent & checking))
        if fresh:
            self._notify(_silent_text(fresh))

    def _maybe_heal(self, exc):
        """Служба молчит HEAL_AFTER подряд — перезапуск в своём потоке.

        Не трогаем: обновление (службу остановил установщик), портативную
        версию (службы нет, канал держит сам трей), выход и службу, которую
        выключили руками («Отключена»). Сама команда — settings.restart_service.
        """
        now = time.monotonic()
        if self._silent_since is None:
            self._silent_since = now
        if (self._healing or self.installing or self.stop_event.is_set()
                or now - self._silent_since < HEAL_AFTER
                or (self._healed_at is not None and now - self._healed_at < HEAL_EVERY)
                or portable.is_portable()):
            return
        svc = settings.service_state()
        if not svc or not svc["installed"] or svc["start"] == "disabled":
            return
        self._healing = True
        self._healed_at = now
        threading.Thread(target=self._heal, args=(exc, svc), daemon=True).start()

    def _heal(self, exc, svc):
        state = "работает" if svc["running"] else "остановлена"
        # Код Windows: 2 — канала нет, 5 — нет доступа, 109/232 — служба оборвала
        # соединение. По нему в следующий раз видно, что сломалось.
        code = getattr(exc.__cause__, "winerror", None)
        why = f"{exc}, код {code}" if code is not None else str(exc)
        _log(f"служба молчит {HEAL_AFTER:.0f} с ({why}), в диспетчере служб — {state}: "
             f"перезапускаю")
        try:
            _log("→ " + settings.restart_service())
        except Exception as err:                           # noqa: BLE001
            _log(f"!! перезапуск не вышел: {err}")
        finally:
            self._healing = False
            self._silent_since = None

    def _menu_sig(self):
        """То, от чего зависят подписи и доступность пунктов меню."""
        st = self.status
        labels = _labels(st, self._checking)
        return (bool(st), bool(st.get("up")), bool(st.get("busy")),
                self.installing, self._shown_offer(),
                tuple((t["id"], labels[t["id"]]) for t in st.get("tunnels") or []))

    def _shown_offer(self):
        """Версия для пункта «Доступно обновление»; пока она же ставится —
        пункта нет."""
        return None if self.installing else self.offer

    def _post(self, msg, wparam=0, lparam=0):
        """Сообщение окну значка. Окна ещё нет — опрос повторит."""
        hwnd = getattr(self.icon, "_hwnd", None)
        if not hwnd:
            return
        import win32gui
        try:
            win32gui.PostMessage(hwnd, msg, wparam, lparam)
        except Exception:                                  # noqa: BLE001
            pass                                           # окно уже закрыто

    def _sync_menu(self, _wparam=0, _lparam=0):
        """Перестройка меню по статусу. Только в потоке значка.

        Открытое меню пересоздать нельзя: TrackPopupMenuEx держит его HMENU.
        Тот же набор туннелей — подписи и доступность правятся на месте (VPN
        поднялся при открытом меню — пункты оживают сразу); иной — после
        закрытия меню, оно само позовёт эту функцию ещё раз."""
        if self.icon is None:
            return
        sig = self._menu_sig()
        if sig == self._last_menu_sig:
            return
        # Порядок tunnels.json, как в окне: на маршрут он не влияет (решение #16).
        ids = tuple(t["id"] for t in self.status.get("tunnels") or [])
        offer = self._shown_offer()
        if self._menu_open:
            if (ids, offer) == (self._menu_ids, self._menu_offer) and self._patch_menu():
                self._last_menu_sig = sig
            return
        self._last_menu_sig = sig
        self._menu_ids = ids
        self._menu_offer = offer
        self.icon.update_menu()

    def _patch_menu(self):
        """Подписи и доступность пунктов открытого HMENU по статусу.
        False — меню нет, править нечего."""
        import pystray

        handle = self.icon._menu_handle
        if not handle:
            return False
        for pos, item in enumerate(self.icon.menu):
            if item is not pystray.Menu.SEPARATOR:
                _set_item_state(handle[0], pos, item.text, item.enabled)
        self._paint_dots()
        _redraw_menus(self.icon._hwnd)
        return True

    def _refresh_icon(self):
        if self.icon is None:
            return
        self.icon.icon = _icon_image(self.state)
        self._refresh_title()
        # Меню перестраивает _poll_once по _menu_sig — здесь не нужно.

    def _refresh_title(self):
        if self.icon is None:
            return
        self.icon.title = _clip(self._title(), TIP_MAX)

    def _title(self):
        st = self.status
        if self.installing:
            return "Обновляю TunnelVPN…"
        if not st:
            return ("TunnelVPN — служба не отвечает, перезапускаю её…" if self._healing
                    else "TunnelVPN — служба не отвечает")
        if st.get("busy"):
            return f"TunnelVPN — {st['busy']}…"
        if not st.get("up"):
            err = st.get("last_error")
            if st.get("retrying"):
                return "TunnelVPN — жду сеть, повторю сам" + (f" ({err})" if err else "")
            return "TunnelVPN — выключен" + (f" ({err})" if err else "")
        main = _main_on(st)
        name = main["name"] if main else "основной"
        who = st.get("profile") or name
        exit_ip = st.get("exit_ip") or "—"
        if st.get("v6_leak"):
            return f"TunnelVPN — УТЕЧКА IPv6: {st['v6_leak']}"
        state = _tray_state(st)
        if state == "blocked":
            return f"TunnelVPN — «{name}» не работает, kill-switch закрыл интернет"
        if state == "fallback":
            if main:
                return f"TunnelVPN — запасной выход напрямую: «{name}» не работает"
            return "TunnelVPN — VPN включён, но трафик идёт напрямую"
        if st.get("exit_state") == "leak":
            return f"TunnelVPN — УТЕЧКА, виден адрес провайдера ({exit_ip})"
        if state == "side":
            return "TunnelVPN — " + _silent_text(_silent(st))
        if not main:
            return "TunnelVPN — работает · всё остальное напрямую"
        return f"TunnelVPN — работает · {who} · выход {exit_ip}"

    # -------------------------------------------------------------- меню

    def _menu(self):
        """Меню меняется через функции в полях, а список пунктов —
        функцией в pystray.Menu: её pystray зовёт при каждой перестройке.

        Это не стилистика: pystray перечитывает text/enabled/checked при каждом
        показе меню, только если там callable. Со статичными строками
        update_menu() не поменял бы ни подписи, ни галочки — пункт так и остался
        бы «Включить» на поднятом туннеле. Пункты создаются один раз:
        _paint_dots ищет их место в HMENU по identity.
        """
        import pystray

        # Установщик вот-вот остановит службу: команды ей ни к чему.
        head = (
            pystray.MenuItem(
                lambda _i: "Выключить" if self.status.get("up") else "Включить",
                self.on_toggle,
                # Без default=True: левый клик по значку не должен включать и
                # выключать VPN — промахнуться слишком легко. Только из меню.
                enabled=lambda _i: bool(self.status) and not self.status.get("busy")
                and not self.installing),
            pystray.MenuItem(
                "Перезапустить", self.on_restart,
                enabled=lambda _i: bool(self.status.get("up"))
                and not self.status.get("busy") and not self.installing),
            pystray.Menu.SEPARATOR,
        )
        # Подпись — из _menu_offer, а не offer: пункт есть в HMENU, только
        # пока _sync_menu его туда поставил.
        self._offer_item = pystray.MenuItem(
            lambda _i: f"Доступно обновление {self._menu_offer}", self.on_about)
        # «Открыть панель управления…» нет: окно открывает левый клик по значку.
        tail = (
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Закрыть", self.on_quit),
        )
        return pystray.Menu(
            lambda: (*self._offer_entries(pystray), *head,
                     *self._tunnel_entries(pystray), *tail))

    def _offer_entries(self, pystray):
        """«Доступно обновление X» первым пунктом — когда проверка его нашла."""
        if not self._menu_offer:
            return ()
        return (self._offer_item, pystray.Menu.SEPARATOR)

    def _tunnel_entries(self, pystray):
        """Пункты туннелей в порядке _menu_ids: кружок статуса, имя и
        короткое состояние. Только статус: клик открывает окно у карточки
        туннеля — конфиги и вкл/выкл только там.

        Кружок ставит _paint_dots, а не pystray: картинок у пунктов pystray
        не умеет. Пункт удалённого туннеля забываем.
        """
        items = {tid: self._tunnel_items.get(tid) or pystray.MenuItem(
            self._label_of(tid), self._focus_of(tid)) for tid in self._menu_ids}
        self._tunnel_items = items
        return tuple(items.values())

    def _label_of(self, tid):
        """Подпись пункта туннеля tid — из текущего статуса."""
        return lambda _i: _labels(self.status, self._checking).get(tid, "")

    def _focus_of(self, tid):
        """Действие пункта без аргументов: pystray считает co_argcount, и
        lambda tid=tid он вызвал бы с значком вместо id."""
        return lambda: self.on_window(tid)

    def on_about(self):
        """Окно на «Настройки → О программе»: там скачать и поставить."""
        self.on_window(window.FOCUS_ABOUT)

    # ------------------------------------------------------- обновления

    def _watch_updates(self):
        """Новая версия на GitHub — пункт меню. Ответ сети без релизов
        (state error) пункт не трогает: прошлый ответ ещё верен. Меню
        перестроит опрос: offer входит в _menu_sig."""
        wait = UPDATE_FIRST
        while not self.stop_event.wait(wait):
            wait = UPDATE_EVERY
            try:
                r = settings.check_update(paths.version())
            except Exception:                              # noqa: BLE001
                continue               # поток один: без него пункт не появится
            if r.get("state") == "update":
                self.offer = r["latest"]
            elif r.get("state") == "latest":
                self.offer = None

    # ------------------------------------------------------ кружки в меню

    def _hook_menu(self):
        """Проверка туннелей при каждом открытии меню; левый клик — окно.

        pystray открывает меню в обработчике WM_NOTIFY на правый клик, и
        TrackPopupMenuEx не возвращается, пока меню открыто. Оборачиваем этот
        обработчик: до показа — свежие подписи и рыжие кружки, проверка в
        отдельном потоке; её ответ приходит сообщением WM_CHECKED, которое
        модальный цикл меню доставляет, пока меню на экране.
        """
        from pystray._util import win32

        handlers = self.icon._message_handlers
        orig = handlers[win32.WM_NOTIFY]

        def on_notify(wparam, lparam):
            if lparam == win32.WM_LBUTTONUP:
                self.on_window()
                return 0
            if lparam == WM_LBUTTONDBLCLK:
                return 0       # окно уже открыл первый клик
            if lparam != win32.WM_RBUTTONUP:
                return orig(wparam, lparam)
            self._check_gen += 1
            self._check_ids = tuple(t["id"] for t in self.status.get("tunnels") or [])
            self._checking = (frozenset(self._check_ids)
                              if self.status.get("up") else frozenset())
            try:
                self._sync_menu()
                self._paint_dots()
            except Exception:                              # noqa: BLE001
                pass                       # без кружков, но меню откроется
            threading.Thread(target=self._check_work,
                             args=(self._check_gen, self._check_ids),
                             daemon=True).start()
            self._menu_open = True
            try:
                return self._popup_menu() or 0
            finally:
                self._menu_open = False
                self._sync_menu()

        handlers[win32.WM_NOTIFY] = on_notify
        handlers[WM_SYNC_MENU] = self._sync_menu
        handlers[WM_CHECKED] = self._on_checked

    def _popup_menu(self):
        """Показ меню, как у pystray, но по центру значка и от края рабочей области.

        Курсор лежит на значке, то есть на панели задач; меню раскрывается
        вверх от этой точки, и пока открыто «Пуск» (панель задач тогда выше
        меню в порядке окон), нижние пункты уходили под панель. Точку
        прижимаем к рабочей области монитора: меню встаёт над панелью.
        """
        import ctypes
        from ctypes import wintypes

        from pystray._util import win32

        user32 = ctypes.windll.user32
        user32.MonitorFromPoint.argtypes = [wintypes.POINT, wintypes.DWORD]
        user32.MonitorFromPoint.restype = wintypes.HANDLE
        user32.GetMonitorInfoW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]

        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                        ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]

        icon = self.icon
        if not icon._menu_handle:
            return 0
        win32.SetForegroundWindow(icon._hwnd)
        point = wintypes.POINT()
        win32.GetCursorPos(ctypes.byref(point))
        info = MONITORINFO(cbSize=ctypes.sizeof(MONITORINFO))
        monitor = user32.MonitorFromPoint(point, 2)      # MONITOR_DEFAULTTONEAREST
        if monitor and user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
            work = info.rcWork
            point.x = min(max(point.x, work.left), work.right)
            point.y = min(max(point.y, work.top), work.bottom)
        hmenu, descriptors = icon._menu_handle
        index = win32.TrackPopupMenuEx(
            hmenu,
            TPM_CENTERALIGN | win32.TPM_BOTTOMALIGN | win32.TPM_RETURNCMD,
            point.x, point.y, icon._menu_hwnd, None)
        if index > 0:
            descriptors[index - 1](icon)
        return 0

    def _check_work(self, gen, ids):
        """Проверка при открытии меню. Кружок туннеля перекрашивается, как
        только проверен он сам: молчащий рабочий не держит рыжим личный.
        ids — id туннелей на момент открытия: по ним считаются биты lParam."""
        def on_side(st, pending):
            with self._state_lock:
                self.status = st
            self._post(WM_CHECKED, gen, _side_bits(pending, ids))

        try:
            reply = ipc.check_by_side(on_side)
        except Exception:                                  # noqa: BLE001
            reply = {}             # рыжий всё равно надо погасить — ниже
        if reply.get("status"):
            with self._state_lock:
                self.status = reply["status"]
        self._post(WM_CHECKED, gen, 0)

    def _on_checked(self, wparam, lparam):
        # Ответ прошлого открытия меню не гасит рыжий у текущего.
        if wparam != self._check_gen:
            return
        # Только убавляем: поздний ответ туннеля не вернёт рыжий готовому.
        self._checking &= _sides_of(lparam, self._check_ids)
        if self._menu_open:
            # «проверяю…» в подписи сменяется итогом вместе с кружком.
            self._patch_menu()

    def _paint_dots(self):
        """Кружки в пунктах туннелей текущего HMENU. Поток значка."""
        handle = self.icon._menu_handle
        if not handle:
            return
        items = list(self.icon.menu)
        colors = _conf_colors(self.status, self._checking)
        for tid, item in self._tunnel_items.items():
            if item in items:
                _set_item_bitmap(handle[0], items.index(item),
                                 _dot_bitmap(colors[tid]) if tid in colors else None)

    # -------------------------------------------------------------- команды

    def _do(self, op, **payload):
        """Команда в службу в отдельном потоке.

        start честно работает до тридцати секунд, а обработчик меню в pystray
        выполняется в потоке значка: подождать прямо здесь значит подвесить
        сам значок вместе со всем меню.
        """
        def work():
            try:
                reply = ipc.call(op, **payload)
                if not reply.get("ok"):
                    self._notify(reply.get("error") or "не вышло")
            except ipc.NotRunning as exc:
                self._notify(str(exc))
        self._busy_while(work)

    def _busy_while(self, work):
        """work в отдельном потоке, значок жёлтый, пока она идёт.

        По окончании опрашиваем службу сразу: зелёный или красный должен
        появиться, как только служба ответила, а не через период опроса.
        """
        with self._state_lock:
            self._pending += 1
            self.state = "busy"
            self._refresh_icon()

        def run():
            try:
                work()
            finally:
                with self._state_lock:
                    self._pending -= 1
                try:
                    self._poll_once()
                except Exception:                          # noqa: BLE001
                    pass                                   # догонит поток опроса
        threading.Thread(target=run, daemon=True).start()

    def on_toggle(self):
        if self.status.get("up"):
            self._do("stop")
        else:
            self._do("start", profile="")

    def on_restart(self):
        def work():
            try:
                ipc.call("stop")
                reply = ipc.call("start", profile="")
                if not reply.get("ok"):
                    self._notify(reply.get("error") or "не вышло")
            except ipc.NotRunning as exc:
                self._notify(str(exc))
        self._busy_while(work)

    # ---------------------------------------------------------------- окно

    def on_window(self, focus=None):
        """Окно — в отдельном процессе.

        И pywebview, и pystray хотят собственный цикл сообщений в главном
        потоке; в одном процессе они друг друга блокируют. Отдельный процесс
        обходится дешевле, чем попытка их подружить.

        Окно одно: живое (в том числе прогретое и спрятанное) получает сигнал
        «покажись», новое запускается, только если прежнего нет или оно не
        показалось за WINDOW_SHOW_WAIT. Раньше каждый клик запускал новое, а
        запоминалось только последнее — «Закрыть» снимал его, а первое
        оставалось висеть. Ожидание — в своём потоке: зовут нас и из
        обработчика меню, а он идёт в потоке значка.

        focus — id туннеля, к чьей карточке окно прокрутит (клик по туннелю
        в меню).
        """
        threading.Thread(target=self._open_window, args=(focus,), daemon=True).start()

    def _open_window(self, focus=None):
        with self._window_lock:
            if self.stop_event.is_set():
                return
            _set_focus(focus)
            proc = self._window_proc
            if proc is not None and proc.poll() is None:
                # Фокус есть у трея (по нему щёлкнули), а окно — другой процесс.
                # Любому, а не proc.pid: у портативной (onefile) окно в дочернем.
                instance.allow_foreground()
                if (instance.signal(instance.WINDOW_SHOW, wait=WINDOW_SHOW_WAIT)
                        and _wait_visible(proc.pid, WINDOW_SHOW_WAIT)):
                    return
                # Живой процесс, не показавший окна, завис: без замены панель
                # больше не открылась бы.
                proc.terminate()
            # Новое окно показывается не сразу, а на готовности страницы
            # (window.Api.reveal) — право на передний план нужно и ему.
            instance.allow_foreground()
            self._launch_window(hidden=False)

    def _warm(self):
        """Прогрев: спрятанное окно заранее, чтобы первый показ был мгновенным."""
        with self._window_lock:
            proc = self._window_proc
            if self.stop_event.is_set() or (proc is not None and proc.poll() is None):
                return
            self._launch_window(hidden=True)

    def _launch_window(self, hidden, retry=True):
        """Новый процесс окна. Только под _window_lock."""
        import subprocess
        import sys

        if getattr(sys, "frozen", False):
            # sys.executable здесь — сам трей (TunnelVPN-Tray.exe). У портативной
            # версии это же имя exe одно на всё, и у него есть ветка "window" —
            # ею и пользуемся. У установленной версии трей и окно — разные
            # exe, и окно живёт в соседнем tunnelvpn.exe.
            if portable.is_portable():
                cmd = [sys.executable, "window"]
            else:
                sibling = os.path.join(os.path.dirname(sys.executable), "tunnelvpn.exe")
                if not os.path.isfile(sibling):
                    # Раньше здесь тихо запускали сам трей ещё раз — снаружи
                    # это выглядело как «нажал Окно, а появился второй значок».
                    # Явное сообщение лучше молчаливого дубля: причина обычно —
                    # антивирус, унёсший tunnelvpn.exe в карантин при установке.
                    self._notify("не найден tunnelvpn.exe рядом с программой — "
                                 "переустановите приложение или проверьте карантин "
                                 "антивируса")
                    return
                cmd = [sibling, "window"]
        else:
            cmd = [sys.executable, "-m", "tunnelvpn.cli", "window"]
        cmd += ["--resident"] + (["--hidden"] if hidden else [])
        # Окно трея резидентное: крестик его прячет, и умерший трей оставлял
        # бы его сиротой — следующий трей открывал второе. Свой pid, а не
        # родитель окна: у портативной окно — дочерний процесс бутлоадера.
        cmd += ["--tray-pid", str(os.getpid())]

        # Раньше вывод окна уходил в никуда: при падении (например, из-за
        # неверного пути к index.html) причину нельзя было увидеть нигде.
        try:
            paths.ensure_dirs()
            log = open(os.path.join(paths.LOGS, "window-launch.log"),
                      "a", encoding="utf-8", errors="replace")
        except OSError:
            log = subprocess.DEVNULL
        proc = subprocess.Popen(
            cmd, stdout=log, stderr=log,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self._window_proc = proc
        threading.Thread(target=self._watch_window, args=(proc, hidden, retry),
                         daemon=True).start()

    def _watch_window(self, proc, hidden, retry):
        """Окно, чей WebView2 не поднялся, выходит с window.READY_LOST.

        Показываемое запускаем ещё раз — один раз: сбой бывает разовым, а
        повторяющийся перезапуском не лечится. Прогретое не трогаем: новое
        окно запустит первый же показ.

        Окно, чей WebView2 умер после готовности страницы (window.WEBVIEW_DIED*),
        заменяем таким же: спрятанное — новым прогревом, иначе первый показ
        снова был бы холодным. Не чаще WEBVIEW_DIED_GAP.

        Окно, вышедшее на смене масштаба (window.DPI_CHANGED*), заменяем так же, но
        без паузы: выходит оно только на событие смены экрана, само не крутится.
        """
        started = time.monotonic()
        code = proc.wait()
        if code == window.READY_LOST and not hidden and retry:
            hidden, retry = False, False
        elif (code in (window.WEBVIEW_DIED, window.WEBVIEW_DIED_SHOWN)
              and time.monotonic() - started >= WEBVIEW_DIED_GAP):
            hidden, retry = code == window.WEBVIEW_DIED, True
        elif code in (window.DPI_CHANGED, window.DPI_CHANGED_SHOWN):
            hidden, retry = code == window.DPI_CHANGED, True
        else:
            return
        with self._window_lock:
            if self._window_proc is proc and not self.stop_event.is_set():
                self._launch_window(hidden=hidden, retry=retry)

    def on_quit(self):
        """Выключает VPN и закрывает значок — в обеих версиях.

        Раньше в установленной версии туннель после «Выход» оставался поднятым:
        им владеет служба. Снаружи это выглядело как «закрыл программу, а она
        работает», и выключить VPN без значка было нечем, кроме диспетчера
        задач. Теперь выход значит выход.

        stop шлём и при «выключен»: туннель мог подниматься (busy) или остаться
        полуживым после ошибки, а stop на чистой системе безвреден. Значок
        прячем сразу — уборка маршрутов идёт секунды, и всё это время меню
        было бы живым, но бесполезным.
        """
        self.stop_event.set()
        if self.icon is not None:
            self.icon.visible = False
        # Ожидание — в рабочем потоке: обработчик меню идёт в потоке
        # сообщений значка, и до QUIT_WAIT секунд процесс висел бы с мёртвым
        # циклом сообщений. icon.stop() — по концу уборки: после него run()
        # завершает процесс через os._exit, и недоделанный stop оборвался бы.
        threading.Thread(target=self._quit_work, daemon=True).start()

    def _quit_work(self):
        # Пока идёт start (до тридцати секунд), служба на stop отвечает «уже
        # идёт» — ждём конца операции и повторяем, иначе выход оставил бы
        # туннель поднятым ровно в тот момент, когда его включали.
        # Любой другой отказ повтором не лечится — выходим сразу.
        deadline = time.monotonic() + QUIT_WAIT
        try:
            while (not ipc.call("stop").get("ok")
                   and ipc.call("status").get("status", {}).get("busy")
                   and time.monotonic() < deadline):
                time.sleep(1)
        except ipc.NotRunning:
            # Службы нет — опускать нечего. В портативной версии уборку
            # всё равно доделает portable.run() через core.shutdown().
            pass
        finally:
            # Окно — отдельный процесс; без трея ему некому быть, и оно
            # висело бы в диспетчере задач после «Закрыть». В finally: сбой
            # вызова не должен оставить процесс без значка и без выхода.
            # Под замком: окно, запущенное минуту назад из другого потока,
            # тоже должно закрыться, а новое после stop_event не запустится.
            with self._window_lock:
                proc = self._window_proc
                if proc is not None and proc.poll() is None:
                    proc.terminate()
            if self.icon is not None:
                self.icon.stop()

    def _notify(self, text):
        if self.icon is None:
            return
        try:
            self.icon.notify(_clip(text, INFO_MAX), "TunnelVPN")
        except Exception:
            # Уведомления есть не во всех сборках Windows; молчать тут можно —
            # ошибка всё равно видна в подписи значка и в окне.
            pass

    # -------------------------------------------------------------- запуск

    def run(self, background=False):
        import pystray

        _dpi_aware()
        _dark_menus()

        class Icon(pystray.Icon):
            def _assert_icon_handle(self):
                if not self._icon_handle:
                    self._icon_handle = _load_icon(self.icon)

        self.icon = Icon(
            "tunnelvpn", _icon_image("off"), f"TunnelVPN {paths.version()}",
            menu=self._menu())
        self._hook_menu()
        self._start_window(background)
        self.icon.run(setup=self._setup)

    def _start_window(self, background):
        """Ярлык — окно сразу; вход в систему (--background) — только значок,
        а окно сразу же прогревается спрятанным. Раньше прогрев ждал десять
        секунд, и окно, открытое в них, вставало чёрным до отрисовки
        страницы. Повторный запуск ярлыка приходит сигналом TRAY_OPEN
        (см. already_running).

        После обновления из окна трей запускают с --background (setup или
        ждущий PowerShell), а метка update.MARK_FILE ещё лежит: окно сразу —
        итог обновления показывает оно."""
        try:
            # Сигналит ярлык, запущенный без прав, — событие открыто и ему.
            instance.listen(instance.TRAY_OPEN, self.on_window,
                            sddl=instance.USER_SIGNAL_SDDL)
        except OSError:
            pass                   # окно откроется из меню, не с ярлыка
        if background and update.pending() is None:
            self._warm()
        else:
            self.on_window()

    def _setup(self, icon):
        """Опрос — только после показа значка. pystray ставит видимость не
        разом: собирает картинку, показывает, и лишь потом visible=True.
        Опрос, сменивший цвет в этом окне, терял картинку: значок оставался
        серым при работающем VPN, а следующие опросы цвет уже не меняли."""
        icon.visible = True
        threading.Thread(target=self.poll, daemon=True).start()
        threading.Thread(target=self._watch_updates, daemon=True).start()


def _log(line):
    """Строка в журнал трея tray.log. Сбой записи — не повод ронять опрос."""
    path = os.path.join(paths.LOGS, "tray.log")
    try:
        paths.ensure_dirs()
        fresh = os.path.exists(path) and os.path.getsize(path) >= TRAY_LOG_BYTES
        with open(path, "w" if fresh else "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}\n")
    except OSError:
        pass


def _installing():
    """Setup обновления из окна ещё работает: он остановит службу и закроет
    трей, до того — «Обновляю TunnelVPN…» (update.pending)."""
    p = update.pending()
    return bool(p) and p["state"] == "installing"


def _clip(text, limit):
    text = str(text or "")
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _conf_name(t):
    """Имя конфига туннеля t для меню, None — показывать нечего.

    Выбранный, а без выбора единственный, как берёт его сборка
    (tunnels.active_conf). Из нескольких без выбора не показываем ни один:
    выбирают их в окне.
    """
    confs = t.get("confs") or []
    active = t.get("active") or (confs[0] if len(confs) == 1 else "")
    if active not in confs:
        return None
    return (t.get("names") or {}).get(active, active)


def _labels(st, checking):
    """{id туннеля: подпись пункта} — «имя · состояние». Имя туннеля, а не
    конфига: клик ведёт к карточке туннеля. checking — как у _conf_colors."""
    return {t["id"]: f"{_clip(t.get('name') or t['id'], NAME_MAX)} · "
                     f"{_state_word(t, st, checking)}"
            for t in st.get("tunnels") or []}


def _state_word(t, st, checking):
    """Короткое состояние туннеля t — теми же словами, что карточка окна
    (cards.js:cardState), но без подробностей: меню узкое, подробно — в окне.
    Порядок веток — как у _conf_colors: кружок и слово не спорят."""
    if not t.get("confs"):
        return "нет конфига"
    if not _conf_name(t):
        return "не выбран конфиг"
    if t.get("enabled") is False:
        return "выключен"
    if not st.get("up"):
        return "не работал в прошлый раз" if t.get("last") == "error" else "ждёт включения VPN"
    if st.get("busy"):
        return f"{st['busy']}…"
    if t["id"] in checking or t.get("checking"):
        return "проверяю…"
    check = t.get("check")
    if t.get("mode") == "all" and check == "up" and st.get("out") == "direct":
        return "не работает · интернет напрямую"
    if t.get("mode") == "all" and st.get("out") == "block":
        return "не работает · интернет закрыт"
    if t.get("mode") == "list" and not _carries(t):
        return "пускать нечего · трафик мимо"
    return {"up": "работает", "error": "не отвечает", "rules": "домен не открывается",
            "none": "нечем проверить"}.get(check, "не проверен")


def _set_focus(tid):
    """Карточка для окна (window.Api._focus): id в paths.FOCUS_FILE, а без
    него файла нет — иначе оставшийся от непоказавшегося окна файл увёл бы
    к той карточке и обычный левый клик. Не вышло — окно просто не прокрутит."""
    try:
        if tid:
            paths.ensure_dirs()
            with open(paths.FOCUS_FILE, "w", encoding="utf-8") as fh:
                fh.write(tid)
        else:
            os.remove(paths.FOCUS_FILE)
    except OSError:
        pass


def _side_bits(pending, ids):
    """Набор id туннелей — в число для lParam сообщения окну значка: бит
    i — ids[i]. Туннелей не больше tunnels.MAX_TUNNELS, в lParam помещаются."""
    return sum(1 << i for i, tid in enumerate(ids) if tid in pending)


def _sides_of(bits, ids):
    return frozenset(tid for i, tid in enumerate(ids) if bits >> i & 1)


def _conf_colors(st, checking):
    """{id туннеля: ключ COLORS} для кружков.

    VPN выключен — серые, а красный тот, что в прошлую проверку не работал
    (last): как плашки окна. Зелёный «раньше работал» читался как
    «работает сейчас», хотя сервер мог умереть с тех пор.
    checking — id, чей ответ трей ещё ждёт: они рыжие, как и те, что
    служба проверяет сама. Каждый по себе: молчащий рабочий не красит рыжим
    работающий личный. Итог — check службы; у основного красный и на
    запасном выходе напрямую, случившемся после проверки, и за kill-switch. «По списку» без
    DNS и домена в «пускать» ответить нечему — серый честнее красного.
    Сервер отвечает, а домен из «пускать» нет (rules) — рыжий, как жёлтая
    плитка окна: не мёртвый, но и не «всё хорошо». Выключенный «по списку» не
    поднят и не проверяется — серый всегда, даже с прошлым «не работал».
    """
    items = st.get("tunnels") or []
    out = {t["id"]: "off" for t in items if t.get("enabled") is False}
    items = [t for t in items if t["id"] not in out]
    if not st.get("up"):
        return {**out, **{t["id"]: "error" if t.get("last") == "error" else "off"
                          for t in items}}
    if st.get("busy"):
        return {**out, **{t["id"]: "busy" for t in items}}
    for t in items:
        check = t.get("check")
        if t["id"] in checking or t.get("checking"):
            out[t["id"]] = "busy"
        elif t.get("mode") == "all" and (st.get("out") == "block"
                                          or (check == "up" and st.get("out") == "direct")):
            out[t["id"]] = "error"
        elif check == "rules" or (t.get("mode") == "list"
                                   and not _carries(t)):
            out[t["id"]] = "busy"
        else:
            out[t["id"]] = check if check in ("up", "error") else "off"
    return out


@functools.lru_cache(maxsize=None)
def _win_api():
    """Свои прототипы user32/gdi32: у pystray они общие, их не трогаем."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32")
    gdi32 = ctypes.WinDLL("gdi32")
    set_info = user32.SetMenuItemInfoW
    set_info.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.BOOL,
                         ctypes.c_void_p]
    set_info.restype = wintypes.BOOL
    create_dib = gdi32.CreateDIBSection
    create_dib.argtypes = [wintypes.HDC, ctypes.c_void_p, wintypes.UINT,
                           ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE,
                           wintypes.DWORD]
    create_dib.restype = wintypes.HBITMAP
    return set_info, create_dib


@functools.lru_cache(maxsize=None)
def _dot_bitmap(state):
    """HBITMAP кружка для пункта меню; кэш по цвету, удалять незачем.

    32 бита с альфой, premultiplied, строки сверху вниз — только такую
    картинку меню Windows рисует с прозрачным краем. Рисуем вчетверо крупнее
    и уменьшаем: кружок в 16 точек без сглаживания выходит рваным.
    """
    import ctypes
    from ctypes import wintypes

    import win32api
    from PIL import Image, ImageDraw

    size = win32api.GetSystemMetrics(71)            # SM_CXMENUCHECK
    big = size * 4
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    pad = big // 5
    ImageDraw.Draw(img).ellipse((pad, pad, big - pad, big - pad),
                                fill=COLORS[state])
    rgba = img.resize((size, size), Image.LANCZOS).tobytes()
    bgra = bytearray(len(rgba))
    for i in range(0, len(rgba), 4):
        r, g, b, a = rgba[i:i + 4]
        bgra[i:i + 4] = (b * a // 255, g * a // 255, r * a // 255, a)

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                    ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                    ("biBitCount", wintypes.WORD),
                    ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD),
                    ("biXPelsPerMeter", wintypes.LONG),
                    ("biYPelsPerMeter", wintypes.LONG),
                    ("biClrUsed", wintypes.DWORD),
                    ("biClrImportant", wintypes.DWORD)]

    hdr = BITMAPINFOHEADER(biSize=ctypes.sizeof(BITMAPINFOHEADER),
                           biWidth=size, biHeight=-size, biPlanes=1,
                           biBitCount=32, biCompression=0)   # BI_RGB
    bits = ctypes.c_void_p()
    hbmp = _win_api()[1](None, ctypes.byref(hdr), 0,       # DIB_RGB_COLORS
                         ctypes.byref(bits), None, 0)
    if not hbmp:
        return None
    ctypes.memmove(bits, bytes(bgra), len(bgra))
    return hbmp


def _set_item_bitmap(hmenu, pos, hbmp):
    """Картинка пункта слева от текста; None — убрать."""
    import ctypes
    from pystray._util import win32

    info = win32.MENUITEMINFO(cbSize=ctypes.sizeof(win32.MENUITEMINFO),
                              fMask=win32.MIIM_BITMAP, hbmpItem=hbmp)
    _win_api()[0](hmenu, pos, True, ctypes.byref(info))


def _set_item_state(hmenu, pos, text, enabled):
    """Подпись и доступность пункта; картинку слева не трогает."""
    import ctypes
    from pystray._util import win32

    info = win32.MENUITEMINFO(cbSize=ctypes.sizeof(win32.MENUITEMINFO),
                              fMask=win32.MIIM_STRING | win32.MIIM_STATE,
                              dwTypeData=text,
                              fState=0 if enabled else win32.MFS_DISABLED)
    _win_api()[0](hmenu, pos, True, ctypes.byref(info))


def _redraw_menus(hwnd):
    """Перерисовать открытые меню потока значка: Windows сама не узнаёт,
    что картинка пункта сменилась. Окно меню — класс #32768."""
    import win32gui
    import win32process

    tid, _pid = win32process.GetWindowThreadProcessId(hwnd)

    def each(child, _extra):
        if win32gui.GetClassName(child) == "#32768":
            win32gui.InvalidateRect(child, None, True)
        return True

    try:
        win32gui.EnumThreadWindows(tid, each, None)
    except Exception:                                      # noqa: BLE001
        pass                                               # меню уже закрыли


def _dpi_aware():
    """Трей в точках экрана, а не в 96 dpi. Иначе Windows отдаёт метрики
    100 % и сама растягивает картинки: значок в 16 точек при 150 % выходил мылом,
    как и кружки меню. По системе, а не по мониторам: значок в трее один
    и рисуется под масштаб основного экрана. Зовётся до создания окон.
    """
    import ctypes
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)    # PROCESS_SYSTEM_DPI_AWARE
    except (AttributeError, OSError):
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except (AttributeError, OSError):
            pass


def _load_icon(image):
    """HICON из картинки ровно её размера.

    Сам pystray пишет ico без списка размеров — Pillow кладёт туда только
    стандартные стороны не больше картинки, и 20 точек при 125 % пропадает, — и
    грузит его с LR_DEFAULTSIZE, то есть большим значком, который оболочка
    потом сама ужимает до трея.
    """
    from pystray._util import win32

    side = image.width
    fd, path = tempfile.mkstemp(suffix=".ico")
    os.close(fd)
    try:
        image.save(path, format="ICO", sizes=[(side, side)])
        return win32.LoadImage(None, path, win32.IMAGE_ICON, side, side,
                               win32.LR_LOADFROMFILE)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _dark_menus():
    """Тёмное меню значка: окно тёмное всегда, светлое меню рядом выбивается.

    Нативное меню Win32 тёмным делает только недокументированный
    SetPreferredAppMode (uxtheme, ordinal 135) с ForceDark = 2, а
    FlushMenuThemes (ordinal 136) сбрасывает уже закэшированную тему меню.
    Есть с Windows 10 1903, сборка 18362. Установщик пускает и с 17763, а там
    под ordinal 135 другая функция, поэтому на старых сборках не зовём ничего.
    Зовётся до создания значка; на любой ошибке меню просто остаётся светлым.
    """
    try:
        import ctypes
        if sys.getwindowsversion().build < 18362:
            return
        uxtheme = ctypes.windll.uxtheme
        uxtheme[135](2)
        uxtheme[136]()
    except Exception:
        pass


def _child_pids(pid):
    """pid и его прямые дети. Окно бывает не в запущенном процессе:
    портативный onefile-exe — загрузчик, Python идёт его ребёнком; то же
    у python.exe из venv при запуске из исходников."""
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260)]

    k = ctypes.WinDLL("kernel32")
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    pids = {pid}
    snap = k.CreateToolhelp32Snapshot(0x2, 0)              # TH32CS_SNAPPROCESS
    if not snap or snap == wintypes.HANDLE(-1).value:
        return pids
    try:
        entry = PROCESSENTRY32W(dwSize=ctypes.sizeof(PROCESSENTRY32W))
        ok = k.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.th32ParentProcessID == pid:
                pids.add(entry.th32ProcessID)
            ok = k.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k.CloseHandle(snap)
    return pids


def _wait_visible(pid, timeout):
    """Ждёт видимое окно верхнего уровня у процесса pid (или его ребёнка).
    False — не дождались.

    По pid, а не по заголовку: окно с тем же именем могло остаться от процесса,
    запущенного из командной строки, а спрятанное прогретое окно FindWindow находил
    бы и невидимым.
    """
    import win32gui
    import win32process

    def visible():
        pids = _child_pids(pid)
        found = []

        def each(hwnd, _extra):
            if (win32gui.IsWindowVisible(hwnd)
                    and win32process.GetWindowThreadProcessId(hwnd)[1] in pids):
                found.append(hwnd)
            return True

        win32gui.EnumWindows(each, None)
        return bool(found)

    deadline = time.monotonic() + timeout
    while True:
        if visible():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def already_running(background=False):
    """True — трей этого сеанса уже есть; ему передано «покажи окно».

    Задача при входе (background) окно не открывает: трей уже запустили
    руками, и незапрошенная панель поверх всего только мешала бы.
    Мьютекс не создался по другой причине — считаем себя первым: лишний
    значок лучше, чем ни одного.

    Процесс без прав мьютекс здесь не занимает: решает run — сначала задача
    автозапуска, потом собственное занятие (tray._claim_unelevated).
    """
    try:
        if window._is_admin():
            if instance.claim():
                return False
        elif not instance.exists():
            return False
    except OSError:
        return False
    if not background:
        # Фокус сейчас у нас (щёлкнули ярлык), а окно покажет другой процесс.
        instance.allow_foreground()
        instance.signal(instance.TRAY_OPEN, wait=OPEN_SIGNAL_WAIT)
    return True


def _run_task():
    """Запускает трей задачей автозапуска. У неё обычные права, и запустить
    свою задачу пользователь может без UAC. False — задачи нет
    (портативная версия, автозапуск снят при установке) или она не запустилась.
    """
    import subprocess

    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                       "System32", "schtasks.exe")
    try:
        r = subprocess.run([exe, "/Run", "/TN", TRAY_TASK], capture_output=True,
                           timeout=10,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def _claim_unelevated(background):
    """Занять мьютекс трея, работающего от пользователя.

    False — трей уже есть: показать его окно (кроме запуска при входе).
    """
    try:
        if instance.claim():
            return True
    except OSError:
        return True
    if not background:
        instance.allow_foreground()
        instance.signal(instance.TRAY_OPEN, wait=OPEN_SIGNAL_WAIT)
    return False


def _bring_up():
    """Ярлык, заставший трей закрытым, запускает программу целиком: «Закрыть»
    опустило туннель, и без этого после ярлыка оставалось жать «Включить».
    Поднятый или поднимающийся (автозапуск службы) туннель не трогаем."""
    try:
        st = ipc.call("status").get("status", {})
        if not st.get("up") and not st.get("busy"):
            ipc.call("start", profile="")
    except ipc.NotRunning:
        pass                       # службы нет — значок покажет красным


def run(background=False):
    if already_running(background):
        return
    # Ярлык запускает трей без прав (в манифесте их нет — иначе UAC спрашивал
    # бы и тогда, когда трей уже есть и нужно только показать окно). Трея нет —
    # сначала пробуем задачу автозапуска, без UAC; без неё или если трей так и
    # не ответил — работаем от пользователя. Второй трей мьютекс не пустит.
    if not window._is_admin():
        if not background and _run_task():
            instance.allow_foreground()
            if instance.signal(instance.TRAY_OPEN, wait=TASK_OPEN_WAIT):
                # Трей задачи думает, что это вход в систему (--background):
                # туннель поднимает ярлык, start обычному пользователю можно.
                _bring_up()
                return
        if not _claim_unelevated(background):
            return
    if not background:
        threading.Thread(target=_bring_up, daemon=True).start()
    Tray().run(background)
    # Значок закрыт — процесс обязан закончиться. Обычный выход ждёт все
    # недемонические потоки, а их может оставить pywin32; тогда TunnelVPN-Tray.exe остался бы висеть без значка, и снять
    # его можно было бы только из диспетчера задач. Уборка уже сделана в on_quit.
    os._exit(0)
