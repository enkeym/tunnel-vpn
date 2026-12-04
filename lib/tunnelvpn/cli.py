"""Командная строка TunnelVPN — то же, что делает трей, но из консоли.

    tunnelvpn status              что сейчас поднято
    tunnelvpn start [ПРОФИЛЬ]     поднять
    tunnelvpn stop                опустить и откатить маршруты
    tunnelvpn list                туннели и их конфиги (* — активный)
    tunnelvpn use ТУННЕЛЬ КОНФИГ  выбрать конфиг туннеля (туннель — id или имя)
    tunnelvpn enable|disable ТУННЕЛЬ
                                  включить или выключить туннель, основной тоже:
                                  выключенный основной остаётся основным, а всё
                                  остальное идёт напрямую
    tunnelvpn profile ИМЯ         выбрать конфиг основного туннеля
    tunnelvpn log [N]             последние строки журнала sing-box
    tunnelvpn version

    tunnelvpn tray [--background] значок в трее и окно (обычный способ запуска);
                                  --background — только значок, без окна
    tunnelvpn window              окно с состоянием, конфигами и логом
                                  (--resident --hidden --tray-pid PID — так
                                  его зовёт трей; с ним уходит и окно)
    tunnelvpn admin-op ОП ЗАПРОС ОТВЕТ
                                  служебное: окно зовёт так себя же с правами
                                  администратора на одну команду в conf\\ —
                                  руками вводить незачем

Управление службой (нужны права администратора):

    tunnelvpn service install     поставить и запустить службу
    tunnelvpn service remove      снять службу
    tunnelvpn service start|stop|restart
    tunnelvpn service console     запустить логику службы прямо здесь, без установки

"""

import os
import sys

from . import ipc, paths, tunnels

# Весь вывод здесь русский, а консоль на английской Windows — cp1252, где
# кириллицы нет вовсе. Без этого `tunnelvpn status` падал бы с UnicodeEncodeError
# вместо того, чтобы показать состояние. errors='replace' страхует и на
# экзотических кодовых страницах: лучше вопросительные знаки, чем исключение.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


_MODES = {"list": "по списку", "all": "весь остальной трафик"}
_BLOCKED = "закрыт kill-switch: личный не работает, мимо туннеля не пускаю"


def _check_text(t):
    """Итог последней проверки туннеля для строки status; '' — не поднят."""
    if t.get("checking"):
        return "проверяю…"
    return {"up": f"отвечает {t.get('answer') or ''}".rstrip(),
            "rules": f"отвечает, но «{t.get('answer') or ''}» через него не открывается "
                     "— проверьте туннелирование",
            "error": "молчит",
            "none": "не с чем проверить: ни DNS в конфиге, ни домена в «пускать»"
            }.get(t.get("check"), "")


def _print_status(st):
    print("\n".join(status_lines(st)))


def status_lines(st):
    """Строки `tunnelvpn status`; их же окно кладёт в диагностику."""
    up = st.get("up")
    out = [f"TunnelVPN {st.get('version', '?')}: {'работает' if up else 'выключен'}"]
    if st.get("busy"):
        out.append(f"  сейчас   : {st['busy']}")
    if st.get("last_error"):
        out.append(f"  ошибка   : {st['last_error']}")
    items = st.get("tunnels") or []
    main = tunnels.by_kind(items, "personal")
    main_on = main is not None and main.get("enabled") is not False
    # У выключенного основного профиль пуст: процесса нет, конфиг не выбран.
    out.append("  профиль  : " + (st.get("profile") or "единственный конфиг основного"
                                 if main_on else "основной выключен" if main
                                 else "основного нет"))
    for t in items:
        check = ("выключен" if t.get("enabled") is False
                 else _check_text(t) if up else "")
        out.append(f"  туннель  : {t.get('name')} [{t.get('id')}], {_MODES.get(t.get('mode'), '?')}"
                   f" — {t.get('active') or 'конфиг не выбран'}"
                   + (f"; {check}" if check else ""))
    out.append(f"  sing-box : {st.get('pid') or 'не запущен'}")
    out.append(f"  tun      : {st.get('tun') or 'нет'}")
    out.append(f"  аплинк   : интерфейс {st.get('iface')} / шлюз {st.get('gw') or '—'}")
    out.append(f"  маршруты : под tun 0.0.0.0/1 {'есть' if st.get('r_low') else 'нет'}, "
               f"128.0.0.0/1 {'есть' if st.get('r_high') else 'нет'}")
    # v6_off — правило брандмауэра на физическом адаптере: при включённом VPN
    # стоит всегда, через туннель IPv6 идёт по v6 основного (main_v6).
    v6 = ("как есть" if not up else "через туннель" if st.get("main_v6") else "отключён")
    out.append(f"  IPv6     : {v6}"
               + (", мимо туннеля не закрыт" if up and not st.get("v6_off") else "")
               + (f"  !! утечка {st['v6_leak']}" if st.get("v6_leak") else ""))
    if up:
        state = {"tunnel": "через туннель", "leak": "!! УТЕЧКА, адрес провайдера",
                 "direct": "запасной, напрямую: личный не работает",
                 "blocked": _BLOCKED,
                 "unknown": "не удалось проверить"}.get(st.get("exit_state"), "?")
        # Без работающего основного выход и так direct — это не запасной.
        if not main_on:
            state = ("напрямую: основной туннель выключен" if main
                     else "напрямую: основного туннеля нет")
        # Выход сторож переключает раньше, чем проверка выхода его перемерит.
        elif st.get("out") == "direct":
            state = "запасной, напрямую: личный не работает"
        elif st.get("out") == "block":
            state = _BLOCKED
        out.append(f"  выход    : {st.get('exit_ip') or '—'} "
                   f"{st.get('exit_country') or ''} {st.get('exit_city') or ''} — {state}")
        # HTTPS проверяют только у туннеля без DNS.
        http = f"   HTTP {st['corp_http']}" if st.get("corp_http") else ""
        out.append(f"  корп-DNS : {st.get('corp_dns') or 'нет'} "
                   f"→ {st.get('corp_ip') or '—'}{http}")
    out.append(f"  kill-switch: {'да' if st.get('kill_switch') else 'нет'}")
    out.append(f"  автозапуск: {'да' if st.get('autostart') else 'нет'}")
    return out


def _call(op, **payload):
    try:
        return ipc.call(op, **payload)
    except ipc.NotRunning as exc:
        print(exc)
        print("поставить службу: tunnelvpn service install (от администратора)")
        sys.exit(1)


def _apply(reply=None):
    """Выбранный конфиг — сразу на живой VPN: служба перезапускает только
    процесс туннеля, у которого он сменился (решение #14)."""
    r = _call("apply") if reply is None else reply
    if not r.get("ok"):
        print(f"не вышло: {r.get('error')}")
        return 1
    applied = r.get("applied")
    if r.get("empty"):
        print("  конфигов не осталось — VPN выключен")
    elif applied == "off":
        print("  VPN выключен — применится при включении")
    elif applied == "sides":
        names = ", ".join(r.get("restarted") or [])
        print(f"  перезапущен процесс: {names}" if names
              else "  перезапускать нечего: конфиг уже в работе")
    elif applied == "full":
        print("  VPN перезапущен")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "status"

    if cmd in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0

    if cmd in ("version", "-v", "--version"):
        print(f"TunnelVPN {paths.version()}")
        # Где ищем бинарники — по этим строкам build.ps1 проверяет сборку.
        # MISSING латиницей: вывод читает PowerShell, кодировки там разные.
        for f in (paths.SINGBOX, paths.WINTUN):
            print(f + ("" if os.path.isfile(f) else "  MISSING"))
        return 0

    if cmd == "service":
        # win32serviceutil разбирает argv сам, поэтому подсовываем ему свой.
        from . import service
        sub = argv[1] if len(argv) > 1 else ""
        if sub == "console":
            service.run_in_console()
            return 0
        if sub == "run":
            # Так нас зовёт диспетчер служб у собранного exe — руками эту
            # команду вводить незачем.
            service.run_dispatcher()
            return 0
        sys.argv = [sys.argv[0]] + argv[1:]
        # Код ошибки — наружу: установщик проверяет install и start по нему.
        return 1 if service.handle_command_line() else 0

    if cmd == "tray":
        from . import tray
        tray.run(background="--background" in argv[1:])
        return 0

    if cmd == "window":
        from . import window
        args = argv[1:]
        tray_pid = None
        if "--tray-pid" in args:
            i = args.index("--tray-pid")
            if i + 1 < len(args) and args[i + 1].isdigit():
                tray_pid = int(args[i + 1])
        window.open_window(resident="--resident" in args,
                           hidden="--hidden" in args, tray_pid=tray_pid)
        return 0

    if cmd == "admin-op":
        # Короткий elevated-заход: окно попросило у пользователя UAC ровно на
        # одну команду в conf\ (add-config, read-config, ...), запустило этот
        # процесс с правами через ShellExecuteEx (runas) и ждёт результат
        # в файле — сам процесс интерактивно ничего не показывает.
        if len(argv) < 4:
            print("использование: tunnelvpn admin-op ОП ФАЙЛ-ЗАПРОСА ФАЙЛ-ОТВЕТА")
            return 1
        op, payload_file, result_file = argv[1], argv[2], argv[3]
        import json
        try:
            with open(payload_file, encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, ValueError):
            payload = {}
        try:
            r = ipc.call(op, **payload)
        except ipc.NotRunning as exc:
            r = {"ok": False, "error": str(exc)}
        try:
            with open(result_file, "w", encoding="utf-8") as fh:
                json.dump(r, fh, ensure_ascii=False)
        except OSError:
            pass
        return 0

    if cmd == "status":
        r = _call("status")
        _print_status(r.get("status", {}))
        return 0

    if cmd == "start":
        profile = argv[1] if len(argv) > 1 else ""
        print("→ включаю, это занимает до 30 секунд…")
        r = _call("start", profile=profile)
        if not r.get("ok"):
            print(f"не вышло: {r.get('error')}")
            return 1
        # Отмена — не ошибка: «Выключить» пришло посреди включения.
        print("→ отменено выключением" if r.get("cancelled") else "→ включено")
        return 0

    if cmd == "stop":
        try:
            r = ipc.call("stop")
        except ipc.NotRunning:
            from . import killguard, tunnel
            try:
                tunnel.Tunnel(print).stop()
                killguard.release()
            except OSError:
                r = {"ok": False, "error": "Не удалось убрать туннель и системную блокировку; "
                     "повторите команду от администратора"}
            else:
                r = {"ok": True}
        print("→ выключено" if r.get("ok") else f"не вышло: {r.get('error')}")
        return 0 if r.get("ok") else 1

    if cmd == "list":
        items = _call("status").get("status", {}).get("tunnels") or []
        for t in items:
            off = ", выключен" if t.get("enabled") is False else ""
            print(f"{t.get('name')} [{t.get('id')}], {_MODES.get(t.get('mode'), '?')}{off}:")
            for name in t.get("confs") or []:
                print(f"  {'*' if name == t.get('active') else ' '} {name}")
            if not t.get("confs"):
                print("    (нет конфигов)")
        if not items:
            print("туннелей нет")
        return 0

    if cmd == "use":
        if len(argv) < 3:
            print("укажите туннель и конфиг: tunnelvpn use home nl-1")
            return 1
        r = _call("set-active", tunnel=argv[1], name=argv[2], apply=True)
        if not r.get("ok"):
            print(f"не вышло: {r.get('error')}")
            return 1
        print(f"→ туннель {r.get('tunnel')}: {argv[2]}")
        return _apply(r if "applied" in r else None)

    if cmd in ("enable", "disable"):
        if len(argv) < 2:
            print(f"укажите туннель: tunnelvpn {cmd} work")
            return 1
        r = _call("set-enabled", tunnel=argv[1], on=cmd == "enable")
        if not r.get("ok"):
            print(f"не вышло: {r.get('error')}")
            return 1
        print(f"→ туннель {r.get('tunnel')}: {'включён' if r.get('enabled') else 'выключен'}")
        return _apply()

    if cmd == "profile":
        if len(argv) < 2:
            print("укажите имя: tunnelvpn profile nl-1")
            return 1
        r = _call("set-profile", profile=argv[1])
        if not r.get("ok"):
            print(f"не вышло: {r.get('error')}")
            return 1
        print(f"→ основной туннель: {argv[1]}")
        return _apply()

    if cmd == "log":
        n = int(argv[1]) if len(argv) > 1 and argv[1].isdigit() else 200
        for line in _call("log", lines=n).get("lines", []):
            print(line)
        return 0

    print(f"неизвестная команда: {cmd}")
    print("см. tunnelvpn help")
    return 1


if __name__ == "__main__":
    sys.exit(main())
