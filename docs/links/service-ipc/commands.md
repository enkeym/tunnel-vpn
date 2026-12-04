---
paths:
  - "lib/tunnelvpn/service.py"
  - "lib/tunnelvpn/ipc.py"
---

## Команды канала
- Имя команды (`op`) — строка: ветка в `lib/tunnelvpn/service.py:handle` ↔ отправители
  `lib/tunnelvpn/cli.py:main`, `lib/tunnelvpn/tray.py:_poll_locked`, `lib/tunnelvpn/tray.py:_check_work`,
  `lib/tunnelvpn/tray.py:_quit_work`, `lib/tunnelvpn/window.py:_dispatch`,
  `lib/tunnelvpn/window.py:refresh`, `lib/tunnelvpn/window.py:_check`. Переименовал ветку — отправитель
  получит «неизвестная команда», граф этого не видит.
- Права команды — `lib/tunnelvpn/ipc.py:READ_OPS` и `lib/tunnelvpn/ipc.py:USER_OPS` через
  `lib/tunnelvpn/ipc.py:requires_admin`. Остальные открыты администратору и пользователю активной
  консольной сессии (`lib/tunnelvpn/ipc.py:_client_is_console`), поэтому окно зовёт их напрямую через
  `lib/tunnelvpn/window.py:_admin_call` без UAC. Отказ несёт `needs_admin` — только тогда окно поднимает
  права через UAC. Клиент из другой сессии (RDP, вторая учётная запись) без прав администратора получает
  отказ.
- Ветка, что правит `conf\` (load → изменить → `tunnels.save`), — в `lib/tunnelvpn/service.py:CONF_OPS`:
  `handle` держит её под `tunnels.LOCK` целиком. Без записи туда параллельная команда затрёт правку, а
  `os.replace` откажет с WinError 5/32. `apply`/`start`/`stop` туда не входят (свой `self.lock`, порядок —
  `self.lock` → `tunnels.LOCK`, обратный даст взаимную блокировку).
- `add-link` проверяет сеть без `tunnels.LOCK`, а запись профилей и load → изменить → save
  выполняет под ним в `lib/tunnelvpn/service.py:_add_link`. Если держать замок во время проверки,
  `lib/tunnelvpn/service.py:_status` не отвечает, и `lib/tunnelvpn/tray.py:_maybe_heal`
  перезапускает службу с обрывом VPN. Ключ Amnezia Premium (`vpn://`) сети в запросе не трогает
  вовсе: `lib/tunnelvpn/service.py:_add_amnezia` отвечает задачей до сети
  (`{ok, job, checking, added: 0, mode: "amnezia_single"}`), повторный заход тем же ключом
  (`Core._amnezia_jobs`, sha256 `api_key`) отдаёт тот же `job`; выдачи и запись победителя —
  в задаче `lib/tunnelvpn/service.py:_search_amnezia` (правило выдач — `docs/links/service-ipc/gateway.md`).
- `add-subscription` и `update-subscription` в `lib/tunnelvpn/service.py:CONF_OPS` не входят: качают
  подписку (`lib/tunnelvpn/subscriptions.py:fetch`) без замков вовсе, а слияние и запись
  `subscriptions.json` держат под `lib/tunnelvpn/subscriptions.py:LOCK` (сеть под ним — ждал бы
  `add-link`); туннель `_add_subscription` правит точечно под `tunnels.LOCK`. Порядок замков один:
  `tunnels.LOCK` → `subscriptions.LOCK`, обратного в `lib/tunnelvpn/subscriptions.py` нет.
- Экспорт: `export-links` и `export-configs` — вне `lib/tunnelvpn/ipc.py:READ_OPS`/`USER_OPS`,
  только администратору; отправители `lib/tunnelvpn/window.py:_dispatch` (`links`, `_export_links`,
  `_export_configs` — всё через `_admin_call`). Области `profile`/`subscription`/`manual`/`all`
  обслуживает `lib/tunnelvpn/subscriptions.py:links`, области `config`/`tunnel` —
  `lib/tunnelvpn/exports.py:links` (у wg/awg ссылок нет: отказ с указанием писать архив).
  `export-configs` отвечает содержимым `{ok, entries, links, manifest}`
  (`lib/tunnelvpn/exports.py:snapshot`) — служба на диск не пишет, путь назначения выбирает
  человек в диалоге окна; сверх `lib/tunnelvpn/ipc.py:MAX_EXPORT_ITEMS` — `ValueError` с просьбой
  меньшую область, а не урезанный экспорт. `exports.snapshot` берёт `tunnels.LOCK` →
  `subscriptions.LOCK` тем же порядком, что `_add_subscription`; на диск не пишет, `active` и файлы
  конфигов не меняет, шлюза и probe не трогает и в `lib/tunnelvpn/service.py:CONF_OPS` не входит.
- Туннель в payload — ключ `tunnel` (id или имя), запасной — `kind` (`corp`/`personal`) у `add-config`,
  `remove-config`, `read-config`, `save-config`; `set-active` (USER_OPS) ↔ `lib/tunnelvpn/cli.py:main` (`use`).
- `set-active`/`set-profile` в `lib/tunnelvpn/service.py:handle` до `tunnels.LOCK` поднимают `_human`/`_cmd`:
  идущий перебор запасных (`_try_spares`) отменяется после текущего кандидата и не снимает поднятый туннель,
  а выбор доводит следующий `apply`. `_take_spare` пишет `active` только если он не сменился с момента снимка
  (иначе `cancelled`).
- `save-config` (CONF_OPS) ↔ `lib/tunnelvpn/window.py:_edit_conf`: перезаписывает уже лежащий конфиг
  (`text`) — правка в Блокноте без прав. Новых файлов не создаёт, имя и туннель сверяет с
  `tunnels.list_confs`; текст проверяет `buildconfig.check_conf_text`, как `add-config`.
- `howto` (READ_OPS) ↔ `lib/tunnelvpn/window.py:_howto`: единственная команда, где ответ зависит от `trusted`
  обработчика (`lib/tunnelvpn/service.py:_howto` — подсети и домены туннеля только администратору и
  пользователю консоли). Читает
  `state\run\` — закрытый каталог; в ответ не должны попасть ключи, пароли socks и секрет `clash_api`.
  `get-tunnels`, `add-tunnel`, `set-tunnel`, `remove-tunnel`, `set-log-level`, `set-kill-switch`,
  `set-net-mode` — только
  администратору и пользователю консоли; отправитель — `lib/tunnelvpn/window.py:_dispatch` (`_tunnel_rules`, `_save_rules`, `del_tunnel`,
  `set_mode` → `set-tunnel {mode}` — и `all`, и `list` (лист «Только выбранные»); `net_mode` → `set-net-mode {mode: tun|proxy}`
  строго из `tunnels.NET_MODES`, без `apply`: запись делает `lib/tunnelvpn/service.py:_set_net_mode`, а пересборку конфига и
  перезапуск — следующий `apply` (окно зовёт его сразу), `lib/tunnelvpn/service.py:_apply` видит `mode != tunnel.net_mode`;
  `log_level` → `set-log-level {level}`; `kill_switch` → `set-kill-switch {on}` строго bool, без `apply`:
  `lib/tunnelvpn/service.py:_set_kill_switch` сам переводит выход `direct` ↔ `block`, а в proxy-режиме только помнит значение), у `add-tunnel` отправителей нет. Отказ `set-tunnel`
  (дубль записи, нет `0.0.0.0/0`, несколько конфигов или тот же файл у основного) — `error` строкой и
  `problems [{field: include|exclude, text, entry?}]`
  (`lib/tunnelvpn/service.py:_clash_of`, `_set_tunnel`; `entry` — у дублей). `check-rules` (только администратору,
  закрыта по умолчанию) — тот же `_plan_tunnel` без записи: `{include, exclude, include_apps, rejected, problems, fate}`;
  отправитель — `lib/tunnelvpn/window.py:_validate_rules`, только при `_is_admin()`. Программы (`include_apps`/`exclude_apps`)
  с другими туннелями не сверяются: `check-rules` их не получает. Правка расчёта
  `set-tunnel` — в `_plan_tunnel`, иначе проверка на лету и сохранение разойдутся; окно показывает `rulesFailed({error, problems})` красным у
  поля `field`, без `problems` — `error` под первым полем. Ответ `set-tunnel` — `rejected`
  `{include|exclude|include_apps|exclude_apps: [...]}` (программы — `_apps` → `routelist.parse_apps`), сохранённые
  `include`/`exclude`/`include_apps`/`exclude_apps` и `mode` (полный конфиг без «пускать» и программ без основного
  стал `all`; `rulesSaved` тогда перерисовывает лист с полями основного). При живом основном такой конфиг уходит к
  нему запасным (`_spare_blocks`, `_to_spare` → `_move_config(…, "all", drop_tunnel=True)`), туннель удалён,
  ответ `{ok, moved: {tunnel, name, main}}` без списков → окно `rulesMoved(moved)` и `apply`; `handle` проверяет
  конфиг уже по `moved.tunnel` (`_test_conf`), а не `_test_active` удалённого.
- Повышение в основной (`lib/tunnelvpn/service.py:_promote`, `_idle_full`) — в `_set_tunnel` (при `include`/`include_apps`),
  `_remove_tunnel`, `_remove_config` с `drop_tunnel`, `_move_config` с `drop_tunnel`: только когда основной ушёл
  этой командой. `set-tunnel {mode: list}` у основного («Только выбранные») его не зовёт — `_idle_full` требует пустых
  `include` и `include_apps`, а `mode` без списков не план; выбор человека не отменяется следующим удалением.
- `lib/tunnelvpn/cli.py:main` (`list`, `status`) читает `st["tunnels"]` (`id`, `name`, `mode`, `active`, `confs`,
  `check`, `answer`, `checking`, `rules`, `records`, `apps`). `records`/`apps` — счётчики активного режима
  (у `all` — `exclude`/`exclude_apps`, у `list` — `include`/`include_apps`) для сводки карточки. `add-config` с `tunnel=<id>` без `place` (окно `add_config {tunnel}` →
  `lib/tunnelvpn/window.py:_send_config`; трей конфиги не добавляет): конфиг становится активным, прежние остаются;
  общий частный DNS с выбранным конфигом туннеля «по списку» (`lib/tunnelvpn/service.py:_same_dns`, `_list_confs` —
  те же, что у `_place`) → `place: replace`, прежние удалены; затем `apply`. Ответ `check` — `{ok, status}`.
  Ответы `add-config`/`remove-config` без `profiles`/`corp`.
- `apply` (USER_OPS) ↔ `lib/tunnelvpn/window.py:_apply`, `lib/tunnelvpn/cli.py:_apply`
  → `lib/tunnelvpn/service.py:_apply`:
  ответ `{ok, applied: off|sides|full, restarted?: [id], empty?, error?}`; `empty` — живой VPN, а `.conf` ни у одного
  туннеля (`_any_conf` в `_apply_locked`, до `live_plan`): `_stop_locked`, `{ok: True, applied: off, empty: True}`
  — не `NO_CONFS` отказом `_start_locked` (окно `_guard` показало бы ошибку);
  CLI `_apply` печатает «конфигов не осталось», мок `ui/dev/mock-api.js:emptied` гасит `st.up`. Смена `net_mode` — тоже полный
  перезапуск (`applied: full`) и до `live_plan`: kill-switch снимается для proxy и ставится для tun по новому режиму.
  `sides` — уже после того, как sing-box
  принял rule-set (`Tunnel._write_sets`). `lib/tunnelvpn/window.py:_save_rules` шлёт `rulesSaved` с `applied` (у
  отказа — `failed`, у выключенного туннеля — `off`: `apply` не зовётся, правка берётся при включении) только
  по ответу `apply` — тост «Сохранено» в `ui/js/rules.js`. Занятый `lock` ждёт до `APPLY_WAIT`, а не
  отвечает «уже идёт»: правка уже на диске (`set-enabled` пишет без замка). Канал — поток на клиента
  (`ipc.Server._serve_one`), статус ожидание не держит. Под `lock` без `busy` — трей не сереет, а
  `_watch_once` пропускает круг по `lock.locked()`; `_human += 1` гасит начатый круг (`_mind_sides` выходит).
  `sides` — `lib/tunnelvpn/tunnel.py:reload_sides` (перезапуск боковых со сменившейся меткой `Side.source`),
  затем `_forget_side` (таймауты и пауза по туннелю); `None` от неё → `_stop_locked` + `_start_locked` под тем
  же `lock` (между ними никто не вклинится: ни вторая правка с «off», ни start с отказом). Отказ sing-box
  перечитать rule-set — тоже `None` от `reload_sides`, полный перезапуск сразу. Окно и CLI `use` шлют
  `set-active` с `apply: true`: `_switch_active` выбирает и применяет конфиг под одним `lock` и возвращает
  прежний выбор при сбое, если его не заменил новый. Без `applied` в ответе старой службы оба клиента шлют
  отдельный `apply`; CLI печатает итог по `applied`. CLI `profile` шлёт `apply` после `set-profile`; отказ — код 1.
  План из `live_plan` уходит в `reload_sides(plan)` — сборка одна. Трей `apply` не шлёт.
  Новый `applied` — CLI `_apply` его не печатает.
- `start` без единого `.conf` (`lib/tunnelvpn/service.py:_any_conf` в `_start_locked`) — `{ok: False, error: NO_CONFS}`
  без `last_error` и повторов: его шлют сами `lib/tunnelvpn/tray.py:_bring_up` и автоподключение службы на свежей
  установке. Заголовок «Добавьте конфиг» рисует `lib/tunnelvpn/ui/js/model.js` (`missing` по `hasConf`), значок
  трея — `off` (`tray._tray_state` по `last_error`). Поставить тут `last_error` — снова «Не запускается» и красный значок.
- `add-config` без `tunnel`/`kind` — авто: `lib/tunnelvpn/service.py:_place` по `buildconfig.is_full`/`allowed_nets`
  и частному `[Interface] DNS` (`_private_dns`) → `place` в ответе: `all` (запасным в основной того же
  протокола; такого нет — новый основной своего протокола, active прежний),
  `list` (новый туннель `t<N>`, `name` = имя файла), `replace` (молча), иначе `{ok: False, ask: {id, name, conf}}`
  без записи — окно повторяет с `place: "replace"` + `tunnel` или `place: "new"`. Замена (и старый `kind=corp`)
  переименовывает туннель в имя файла. У основного (`mode all`) замена убирает только выбранный конфиг, запасные
  остаются; новый обязан быть полным (`is_full`) и не совпадать именем с запасным — иначе `ok: False`. `remove-config` с `drop_tunnel` убирает туннель без конфигов.
  Ответы `remove-config` и `remove-profile` несут `main` — затронут включённый основной (`tunnels.main_tunnel`): без него окно применяет удаление без вопроса.
  `move-config` {`tunnel`, `name`, `to`: `new`|`all`, `drop_tunnel`} — только полный конфиг; `all` — основной
  того же протокола, что источник: такого нет — создаётся, чужой не смешивается (`.conf` не уходит в VLESS-основной);
  не в `READ_OPS/USER_OPS` → администратору. Отправитель авто, `place`, `drop_tunnel`, `move-config` —
  `lib/tunnelvpn/window.py:_send_config`/`_place_config` и `_dispatch` (`del_config`, `move_config`); `set-active` —
  ещё и `use_config` окна.
