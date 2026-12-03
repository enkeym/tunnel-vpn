---
paths:
  - "lib/tunnelvpn/service.py"
  - "lib/tunnelvpn/probe.py"
---

## Ключи статуса
- Словарь статуса собирают `lib/tunnelvpn/probe.py:snapshot` (через `set(**kw)`) и
  `lib/tunnelvpn/service.py:_status`, `lib/tunnelvpn/service.py:_check`; читают по строковым ключам
  `lib/tunnelvpn/cli.py:_print_status`, `lib/tunnelvpn/tray.py:_title`, `lib/tunnelvpn/tray.py:_menu`,
  `lib/tunnelvpn/tray.py:_state_word`, `lib/tunnelvpn/tray.py:_conf_colors`
  и `lib/tunnelvpn/ui/js/core.js:render` (вид — `model.js:model`, `cards.js`, `topbar.js`, `settings.js`). Переименовал ключ (`up`, `busy`, `last_error`, `exit_state`,
  `corp_ip`, `v6_leak`, `log_level`) — читатель молча видит пустое значение.
- `retrying` — `lib/tunnelvpn/service.py:_status` (`_retry_left` и не `up`: подъём упал, сторож `_watch_once`
  ещё повторит) → `lib/tunnelvpn/tray.py:_tray_state` (`busy`), `lib/tunnelvpn/tray.py:_title`,
  `lib/tunnelvpn/ui/js/model.js:headOf` («Жду сеть…») и `problemsOf` (без «Не запускается»). Не `busy`: тот запирает
  сторож и кнопки, а «Выключить» во время ожидания обнуляет `_retry_left`. Потеряли ключ — при загрузке ПК
  снова красное «Не запускается» на время повтора.
- `main_v6` — `lib/tunnelvpn/service.py:_status` (`_conf_facts(...)["v6"]` активного конфига `tunnels.main_on`,
  та же `buildconfig.has_v6`, что `v6` в `assemble`) → строка IPv6 в `lib/tunnelvpn/ui/js/settings.js` и
  `lib/tunnelvpn/cli.py:_print_status`. `v6_off` (правило брандмауэра) при включённом VPN истинно всегда —
  о v6 основного не говорит; читать его как «сервер не выдаёт IPv6» — прежняя ошибка окна.
- `rev` — `lib/tunnelvpn/service.py:_status` (`_next_rev`: растёт на каждый статус, от `time.monotonic_ns` — после
  перезапуска службы не меньше прежнего) → `lib/tunnelvpn/ui/js/core.js:render` отбрасывает статус с `rev` меньше
  показанного; без службы (`no_service`) номера нет. Номер, начатый с нуля или взятый после снимка, — окно
  отбросит свежие статусы или положит старый поверх нового. Мок — `snap` в `lib/tunnelvpn/ui/dev/mock-api.js`.
- `log_level` — `lib/tunnelvpn/service.py:_status` (из `tunnels.json`) → галочка «подробный журнал» в
  `lib/tunnelvpn/ui/js/settings.js` (`=== 'debug'`).
- `kill_switch` — `lib/tunnelvpn/service.py:_status` (из `tunnels.json`) → переключатель «Kill-switch» в
  `lib/tunnelvpn/ui/js/settings.js:paintDebug`, строка `kill-switch:` в `lib/tunnelvpn/cli.py:status_lines`.
  В proxy-режиме переключатель неактивен (`paintDebug` получает `off` по `net_mode`).
- `net_mode` — `lib/tunnelvpn/service.py:_status` (`tun`|`proxy`, по умолчанию `tun`; пишет `probe.probe_fast` из
  `tunnels.json`) → переключатель «Системный прокси вместо TUN» в `settings.js:paintNet`; в proxy —
  `kill_switch` неактивен, в «Сейчас подключено» показывается `proxy`.
- `proxy` — адрес mixed-входа `127.0.0.1:<порт>` в proxy-режиме, `""` в tun. Источник — `probe._proxy_alive`
  (`state\run\proxy.json` → `sysproxy.port`, проверка `sysproxy.port_open` и `sysproxy.applied`); формула `up` — `probe.is_up`:
  `proxy_open` вместо `tun and r_low`. Читают `_status`, `probe.probe_slow` (проверки через прокси) и
  `settings.js`.
- `last` — `lib/tunnelvpn/service.py:_last_results` (`{id: итог}`, файл `last-check.json` по id туннеля,
  пишет `_remember_check` из `st["tunnels"][i]["check"]`) → `st["tunnels"][i]["last"]` →
  `lib/tunnelvpn/tray.py:_conf_colors` и `lib/tunnelvpn/ui/js/cards.js:cardState` («раньше работал»); старый `st["last"]` по
  `corp`/`personal` убран. Кружки при выключенном VPN.
- `tunnels` — `lib/tunnelvpn/service.py:_status` (`[{id, name, mode, active, confs, rules, carries, full, awg, check, answer,
  seq, last, checking}]`, без списков правил: `rules` — их число, `carries` — туннель что-то везёт
  (`lib/tunnelvpn/service.py:_carries`: у `mode list` есть записи в «пускать» или AllowedIPs активного
  конфига, у vless — только записи; `false` — пускать нечего, сборка `buildconfig` пропустит туннель),
  `full` — у конфига из `_in_use` есть
  0.0.0.0/0, `awg` — `{конфиг: bool}` по `lib/tunnelvpn/buildconfig.py:is_awg` (`AWG_KEYS`); оба —
  `_conf_facts` с кэшем `_conf_cache` по `(путь, mtime_ns)`) → `lib/tunnelvpn/window.py:_edit_conf`,
  карточки окна (`paintCard`, `cardMenu`, бейдж `badge` в `lib/tunnelvpn/ui/js/cards.js`), трей (пункты меню по id —
  `_tunnel_entries`, `_sync_menu`), CLI. Старых `profiles`/`corp`/`last`/`split` в статусе нет.
- `checking` — `lib/tunnelvpn/service.py:_status` (из `lib/tunnelvpn/probe.py:Prober.slow_busy`) → `checking` в
  `lib/tunnelvpn/ui/js/model.js:model` и `cards.js:cardState`: «проверяю…», пока идёт сетевая проверка.
- `link` — `lib/tunnelvpn/service.py:_link`/`_status`: одна вычисленная службой оценка `{kind, gen}`, чтобы трей и
  окно не повторяли сетевые правила. `kind`: `off`, `error`, `waiting`, `leak`, `blocked`, `fallback`, `idle`,
  `list`, `checking`, `tunnel`, `main_down`; `gen` — `route_gen`, к которому относится оценка. Читают
  `lib/tunnelvpn/tray.py:_tray_state` (`_TRAY_LINK`), `lib/tunnelvpn/ui/js/model.js:model` (`headOf`,
  `problemsOf`), `cards.js:cardState`. Новый `kind` без ветки в этих читателях — «Всё работает» или спиннер
  вместо отказа; `list` (нет активного `all`) — рабочий VPN по списку, не запасной выход.
- `route_gen` — `lib/tunnelvpn/probe.py:Prober.route_gen`/`new_route` (`lib/tunnelvpn/service.py:_start_locked`,
  `_stop_locked`, `_restart_side`, `_take_spare`): поколение маршрута, растёт при смене или перезапуске
  основного/активного конфига, смене `out`, аплинка и остановке. `_status` кладёт в `route_gen`, оценка — в
  `link.gen`; `Prober.net_fresh(gen)` и `_net_stale` считают успех протухшим (`NET_TTL`), а не «всё работает».
  Поздний результат пробы прежнего поколения отбрасывает `Prober.set_if`, поэтому чужое молчание и старый
  успех не попадают в новый маршрут.
- `check_gen`/`check_at` — `lib/tunnelvpn/probe.py:Prober._slow_guarded`: поколение и монотонное время
  завершения сетевой проверки; пишутся только для того же `route_gen`. По ним `_status` отличает свежий
  результат от протухшего (`checking`), не выдавая старый успех за действующий.
- `job` — текущая фоновая задача (реестр `lib/tunnelvpn/service.py:_job_start`/`_job_progress`/`_job_finish`,
  отдаёт `_job_now`) → `paintJob`/`jobRunningText` в `lib/tunnelvpn/ui/js/topbar.js`. Проверка ссылок: `done`,
  `total`, `added`, `failed`, `problems`. Amnezia Premium: `mode: "amnezia_single"`, фаза `phase` («выдача»,
  «проверка»), `country`, `attempted`, итог `name` — строки пишет `_search_amnezia`, менять с обеих сторон.
  Итог проверки победителя переносится на файл в задаче (`_note_test` со `stamp` = `_conf_stamp`): `tests`
  сразу показывает `up` без перепроверки; разойдутся метки — `_tests_of` отбросит итог и плитка
  покажет «не проверен» после удачного импорта.
- Проверка по туннелям: `check_seq` и `checks {id: {result, answer, seq}}` — `lib/tunnelvpn/probe.py:_take_slow`
  и `probe_slow`, итог туннеля «по списку» без смены `seq` — ещё `check_one` (↻ живого, `_note_check`).
  Обе спрашивают туннель «по списку» через `_list_ask`: процесс моложе `probe.SIDE_SETTLE` по
  `lib/tunnelvpn/tunnel.py:Side.started` (ставят `_start_side`/`_swap_slot`, пробер читает через
  `lib/tunnelvpn/service.py:_side_started`) молчит и с рабочим конфигом — его спрашивают снова короткой
  попыткой (`_slow_dns`/`_slow_http` с `quick`: одна попытка `SETTLE_*_TIMEOUT`, пауза `SETTLE_PAUSE`;
  по сроку — полная, `CORP_TRIES`), а туннель
  до итога остаётся `checking` (пилюля `model.js:problemsOf` его пропускает); `probe_slow` идёт дольше,
  `check_now` ждёт её до `CHECK_WAIT`
  (итог `_check_result`: `up`/`rules`/`error`/`none`/''; `rules` — DNS туннеля ответил
  `probe.DNS_NO_ADDR` на домен из «пускать», `answer` — этот домен) → `lib/tunnelvpn/service.py:_status` кладёт в
  `st["tunnels"][i]` поля `check`, `answer`, `seq`, `checking` и убирает `checks` →
  `lib/tunnelvpn/ipc.py:check_by_side` (ждёт id из `st["tunnels"]` по `seq`), `lib/tunnelvpn/tray.py:_conf_colors`
  (биты lParam — `_side_bits`/`_sides_of` по id на открытие меню), `lib/tunnelvpn/cli.py:_check_text`,
  `lib/tunnelvpn/window.py:_check` (`checkSides` с id ждущих → `CHECK_LEFT` в `lib/tunnelvpn/ui/js/model.js`).
  Запись туннеля, который не поднят, — с пустым `result` и свежим `seq`: по нему `check_by_side` перестаёт его
  ждать, не убирать. Удалённый туннель (`lib/tunnelvpn/service.py:_drop_tunnel` из `_remove_tunnel`,
  `_remove_config`/`_move_config` с `drop_tunnel`) снимает свою запись `Prober.forget_check`: `_new_tid` отдаёт его
  id новому туннелю, и тот показывал бы чужой итог.
- `busy === 'переподключаю'` — `lib/tunnelvpn/service.py:_start_locked` (reconnect из
  `lib/tunnelvpn/service.py:_watch_once`) → заголовок «Переподключаю» в
  `lib/tunnelvpn/ui/js/model.js:headOf`. Строку менять с обеих сторон.
- `busy` с началом `перезапускаю` — `lib/tunnelvpn/service.py:_restart_side` → заголовок «Перезапускаю» в
  `lib/tunnelvpn/ui/js/model.js:headOf` (`startsWith('перезапускаю')`). Строку менять с обеих сторон.
- `out` = `block` (kill-switch, `buildconfig.BLOCK_TAG`; `direct` и `block` — `buildconfig.AWAY_TAGS`, выбор —
  `lib/tunnelvpn/tunnel.py:away`) → `probe._slow_exit` (`exit_state = "blocked"` без адреса), `probe._check_result`
  (основной `error`), `lib/tunnelvpn/tray.py:_away` (`_tray_state` → `blocked`, `_title`, `_state_word`, `_conf_colors`),
  `lib/tunnelvpn/cli.py:status_lines`, `blocked` в `lib/tunnelvpn/ui/js/model.js:model` (`out` решает раньше `exit_state`,
  как `_away`) → `headOf`, `problemsOf`, `cards.js:cardState`/`roleOf`, `settings.js:paintNow`. Новое значение
  `out` — правка всех этих читателей, иначе окно и трей покажут «Всё работает» при закрытом выходе.
- `out` (текущий выход selector, `via-<id основного>` | `direct` | `block` | `''`) — `lib/tunnelvpn/service.py:_mind_sides`,
  `_do_start`, `_watch_once` через `prober.set` → `lib/tunnelvpn/probe.py:_slow_exit` (`exit_state = "direct"`
  вместо `leak`), `lib/tunnelvpn/cli.py:_print_status`, `lib/tunnelvpn/tray.py:_title`,
  `lib/tunnelvpn/tray.py:_conf_colors`, `lib/tunnelvpn/ui/js/model.js:model`. Значение `direct` —
  `buildconfig.DIRECT_TAG`; в трее, CLI и окне оно строкой.
- `exit_state === 'direct'` — `lib/tunnelvpn/probe.py:_slow_exit` → те же читатели и
  `lib/tunnelvpn/service.py:_remember_check`: личный не работает, но это не утечка. Основного нет
  (`main_tag` пуст) или он выключен — тоже `direct`, и `out` тогда тоже `direct`: `headOf` пишет «Всё работает ·
  всё остальное — напрямую, без VPN», `lib/tunnelvpn/tray.py:_title` — «всё остальное напрямую»,
  `lib/tunnelvpn/cli.py:status_lines` — «основного нет» / «основной туннель выключен»; работающий основной
  (`mode all` и `enabled`) они проверяют раньше `out`, иначе это читалось бы как запасной выход.
- `carries === false` у включённого туннеля, а основного нет или он выключен — «VPN включён, но трафик идёт
  напрямую»: `lib/tunnelvpn/service.py:_carries` → `lib/tunnelvpn/tray.py:_stray` (`_carries`, `_tray_state`
  → `fallback`, `_title`, `_state_word` «пускать нечего · трафик мимо», `_conf_colors` — `busy`) и
  `lib/tunnelvpn/ui/js/model.js:model` (`stray`) → `headOf`, `problemsOf`, `lib/tunnelvpn/ui/js/cards.js:cardState`.
  Без этой ветки `main` ищется только среди `mode all`, и окно писало «Всё работает», хотя ни один туннель
  трафик не везёт. `tray._stray` и `model.js` считают одно и то же по статусу: расхождение — разные ответы
  окна и трея.
- Основной включён в `tunnels.json`, а `lib/tunnelvpn/tunnel.py:main_id` ещё прежний (подъём на лету в
  `lib/tunnelvpn/service.py:_apply_locked`) — `lib/tunnelvpn/service.py:_status` отдаёт `out = ''`,
  `exit_state = 'unknown'` и `checking` у основного: иначе те же читатели показали бы `direct` прежней раскладки
  запасным выходом нового. После `_switch_main` `_apply_locked` сбрасывает `exit_state` до перепроверки.
- Туннель жив — `check == 'up'` из `lib/tunnelvpn/probe.py:_check_result` (у основного — выход не `leak`/
  `direct`, у «по списку» — ответ DNS, а без DNS у туннеля — HTTPS, `probe._list_part`) в `lib/tunnelvpn/tray.py:_conf_colors` и
  `lib/tunnelvpn/service.py:_remember_check` и `lib/tunnelvpn/ui/js/cards.js:cardState` (`check`, `answer`).
  `check == 'rules'` (сервер жив, правила не те): `cardState` — warn «работает · «домен» не открывается»,
  `model.js:problemsOf` — «проверьте туннелирование», `cards.js:splitState` — красный ⇄,
  `_conf_colors` — `busy`, `_remember_check` — как `up`, `lib/tunnelvpn/cli.py:_check_text` — своя строка.
  Ответ DNS «без адреса» — `lib/tunnelvpn/probe.py:_dns_addr` (`''` на NXDOMAIN) → `probe._dns_via_proxy`.
  DNS туннеля «по списку» `_slow_dns` спрашивает через вход его процесса: `Prober.link` ←
  `lib/tunnelvpn/service.py:_side_link` ← `lib/tunnelvpn/tunnel.py:link_of` (слот `Side.slot`). Не через tun:
  там запрос берёт `hijack-dns` основного процесса — ответ из его кэша и после замены на нерабочий конфиг.
  Проверка конфига (`lib/tunnelvpn/service.py:_run_test`) с ключом живого бокового процесса
  (`tunnel.side_with_key`) мерит этот процесс (`prober.check_one`), какой бы конфиг в нём ни стоял к ответу:
  заменили конфиг, пока проверка ждёт, — итог старого файла от нового процесса. Показать его не даёт только
  `_tests_of` (файла нет в `list_confs` или другой `_conf_stamp`); убрать эту сверку — ложный итог на плитке.
  `corp_ip`/`corp_http` (`probe_slow` для первого «по списку») читает только CLI.

## Срок ответа
- `lib/tunnelvpn/service.py:_status` отвечает быстрее `lib/tunnelvpn/ipc.py:STATUS_TIMEOUT` (5 с): дольше —
  `ipc.call("status")` бросает `NotRunning`, как при мёртвой службе, и молчание дольше
  `lib/tunnelvpn/tray.py:HEAL_AFTER` перезапускает службу (`tray._maybe_heal`). Ничего долгого и ничего под
  `self.lock`/`tunnels.LOCK` в `_status`: `start` держит `self.lock` до тридцати секунд. Исключение — первый
  `_singbox_version` (запуск `sing-box version`, кэш до перезапуска службы).
