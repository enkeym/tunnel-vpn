---
paths:
  - "lib/tunnelvpn/window.py"
  - "lib/tunnelvpn/ui/**"
---

## Мост WebView2
- Сообщения JS → Python: `send('<имя>', arg)` в `lib/tunnelvpn/ui/js/*.js` ↔ ветки
  `lib/tunnelvpn/window.py:_dispatch`. Имя без ветки молча возвращает `None` — кнопка не делает ничего.
  Форма `arg` — тоже договор: `{tunnel, name, seq}` у `use_config`; `{tunnel, name}` у
  `show_config`/`edit_config`/`test_config` (его же `_test_config` возвращает в `testDone`),
  `{tunnel, name, drop_tunnel}` у `del_config`, `{tunnel, name, to, drop_tunnel}` у `move_config`,
  `{tunnel, mode, keep_enabled?}` у `set_mode` (all — «всё остальное через этот туннель»; list — «Только выбранные» с
  листа, шлёт `rules.js:switchMode`, минуя авто-`spare`/`promoted`: payload без списков; list ставит `pinned` в
  `tunnels.json`, all снимает — пустые списки выбранной вкладки не уводят туннель запасным; прежний основной
  уходит в list с `pinned`, его вкладки остаются; `keep_enabled` — вкладка листа не включает выключенный туннель,
  без него пункт меню ⋮ «Всё остальное через этот» включает; выключенный основной не трогает, окно тогда не зовёт
  `apply` — режим возьмут на включении), карточки одним списком в порядке
  `st["tunnels"]` (`.cards` в `#pane-tunnels`),
  id строкой у `del_tunnel`/`tunnel_rules`, `{}`|`{tunnel}`|`{tunnel, place: "replace"}` у `add_config`,
  `{place, tunnel}` у `place_config`, `{tunnel, include?, exclude?, include_apps?, exclude_apps?}` (текст полей) у `save_rules`,
  `{name, <поля листа>}` у `export_rules`, `{scope, id?, tunnel?, conf?, name}` у `links`/`export_links`/
  `export_configs` (`conf` — имя конфига или id профиля, `name` — предложенное имя файла), `{field}` у `pick_app`,
  булево у `log_level`/`set_autostart`, `{tunnel, on, replace, seq}` у
  `set_enabled` (любой туннель, основной тоже, на лету и при v6 основного; кнопка ⏻ карточки (`locked`) не видит
  живую правку — второй щелчок шлёт `set_enabled` посреди неё, `apply` службы ждёт замок `APPLY_WAIT`).
  `seq` — `FLIP_SEQ` в `lib/tunnelvpn/ui/js/cards.js:sendEnabled` (все отправители `set_enabled`) ↔
  `lib/tunnelvpn/window.py:_flip`: под `_flip_lock` нажатие не новее записанного для того же туннеля
  (`_flip_seq`) отбрасывается, `set-enabled` — внутри замка; `ready` обнуляет счёт. Отправитель без `seq`
  или запись `set-enabled` вне `_flip` — мост (поток на вызов) снова кладёт старое нажатие поверх нового.
  Работающий основной в окне — `main` в `lib/tunnelvpn/ui/js/model.js:model` (`mode all` и `enabled`, как
  `tray._main_on`): от него `direct` («Запасной выход»), `headOf`, `roleOf`, выход/IPv6/запасной в `settings.js`.
  Слот основного (любой `all`) — `cardMenu` «Запасным к» и `fateOf` в `rules.js`, как `tunnels.main_tunnel` в службе.
- Пишущие операции (`lib/tunnelvpn/window.py:QUEUED_OPS`) мост не выполняет сам: `Api.send` кладёт
  их через `Api._post` и отвечает `None` сразу; `Api._drain_jobs` выполняет их по порядку в одном потоке.
  Операция, ответа которой страница ждёт через `request`
  (`lib/tunnelvpn/ui/js/core.js`), в `QUEUED_OPS` не попадает: `request` видит `None` как
  «нет ответа» и показывает ошибку там, где всё удалось. Итог длинной операции страница берёт
  из push-статуса (`render`, `failed`), а не из возврата `send`.
- Общий оптимистичный слой — `WANT`/`wanted`/`sendWanted`/`PENDING_MS` в `lib/tunnelvpn/ui/js/core.js`
  (одна реализация на карточки и топбар): целевое состояние рисуется сразу, команда уходит фоном,
  сверка — по push-статусу (`wanted` снимает ключ, когда статус догнал или вышло `PENDING_MS`).
  Ключи: `on:<id>` (`cards.js`), `vpn:up` — желаемый VPN целиком
  (`topbar.js:toggleVpn`/`restartVpn` задают, `topbar.js:shouldStop` сверяет на каждой отрисовке,
  `cards.js:startOnly` ставит вместе с флагами). Отказ — `failed` → `ON_FAILED` снимает эти ключи
  и `PENDING` топ-бара, тост об ошибке. Свой `seq` у `set_enabled` при этом обязателен: `wanted` — про
  отрисовку, порядок записи на VPN держит `_flip`. `pick:<id>` (`cards.js`) хранит запрос `use_config` до
  `configApplied({tunnel, seq, reply})` с тем же номером или до таймаута; выбранный конфиг берётся из `render`.
  `Api._post` отбрасывает старые `seq` и оставляет последний из соседних `use_config` одного туннеля;
  начатая операция доходит до своего ответа. `config_timing({seq, phase, ms})` пишет время до ответа
  или до подтверждения трафика по статусу того же `route_gen`.
- Вызовы Python → JS: `lib/tunnelvpn/window.py:js` / `lib/tunnelvpn/window.py:jsn` с именем функции
  (`render`, `renderHowto`, `renderVersion`, `renderLogs`, `failed`, `closeSheet`,
  `showConf(tid, name, text)`, `askPlace`, `showRules`, `rulesSaved`, `rulesMoved`, `rulesFailed`, `fillRules`, `checkStart`,
  `checkSides(st, ids)`, `checkDone`, `testDone({tunnel, name})`, `configApplied`, `askSwap({tunnel, clash})`, `autostartDone`,
  `logLevelDone`, `showAbout`) ↔ одноимённые функции верхнего уровня в `lib/tunnelvpn/ui/js/*.js` (`testDone`, `askSwap` —
  `cards.js`). Переименовал функцию — ошибка уходит в `jserror`, на экране ничего.
- Статус для `render`/`checkSides` берут и отдают под `lib/tunnelvpn/window.py:Api._render_lock`: `refresh`
  (опрос, кнопки) и `lib/tunnelvpn/ipc.py:check_by_side` (`lock=`). Новый `js("render", st)` со статусом,
  взятым вне замка, снова даст старый статус поверх свежего.
- Вопрос о месте конфига: ответ `add-config` с `ask` → `lib/tunnelvpn/window.py:_send_config` держит
  `self._asked = (имя, текст)` и зовёт `askPlace({id, name, conf, file})` → кнопка шлёт `place_config` →
  `lib/tunnelvpn/window.py:_place_config` повторяет `add-config` с `place` без второго диалога.
- Лист «Туннелирование»: `lib/tunnelvpn/window.py:_tunnel_rules` (`get-tunnels`) → `showRules({id, name, mode,
  active, switchable, pinned, include, exclude, include_apps, exclude_apps})` (`_RULE_KEYS`); `switchable` считает служба:
  `mode == "all"` или `pinned` или полный конфиг без основного своего протокола — только тогда `rules.js:modeBar`
  показывает вкладки «Исключать / Только выбранные» и в режиме «по списку»; `_save_rules` (`set-tunnel`) →
  `rulesSaved({include, exclude, include_apps, exclude_apps, rejected, mode, applied})` (`applied: off` —
  туннель выключен, `_apply` не зовётся, правка берётся при включении),
  `rulesMoved({tunnel, name, main})` (ушёл запасным: лист закрыт, затем `_apply`)
  или `rulesFailed({error, problems})` (`problems[] {field, text, line, token}` — `_locate` по `entry` службы;
  `field` — ключ поля `rules-<field>` в `lib/tunnelvpn/ui/js/rules.js`); `validate_rules` — возвратом `send` (`request`):
  `{fields: {include|exclude: routelist.check, include_apps|exclude_apps: routelist.check_apps}, max, max_apps, fate}`
  (программы в `check-rules` не уходят); форма `check` ↔ `paintField`/`paintProblems`,
  `line` — номер строки по `\n` (`routelist.tokens`) ↔ `pickToken`. Мок — `mockCheck`/`mockCheckApps` в
  `lib/tunnelvpn/ui/dev/mock-api.js`;
  `_load_rules` → `fillRules` (`_rules_from_file`: `{include, exclude}`, `include_apps`/`exclude_apps` — только если
  есть в файле, из JSON экспорта или `{text}` в первое поле); `_export_rules` пишет поля листа в JSON — тот же формат,
  что читает `_rules_from_file`. `ruleKeys` в странице: у `list` — `include, include_apps`, у `all` —
  `exclude, exclude_apps`.
  «Добавить программу…» (`.rules-pick`) → `pick_app` с `{field}` → `lib/tunnelvpn/window.py:_pick_app` (проводник,
  `routelist.app`) → `appPicked({path, field})` дописывает строку в поле `rules-<field>`; записывает только «Сохранить».
  `rulesSaved`/`rulesFailed` приходят после `_apply` — секунды: закрытие листа при `RULES.saving` ставит
  `RULES.left` и закрывает без вопроса «Отменить изменения?», ответ тогда — только тостом, `ON_FAILED` обнуляет `RULES`.
- Правки туннелей → `lib/tunnelvpn/window.py:_apply`: op `apply` (`lib/tunnelvpn/service.py:_apply`) — служба
  сама решает, перезапускать процесс туннеля или всё, выключенный не включает; затем
  `refresh(full=True)` обновляет статус, версии и «Сейчас подключено». Окно само `stop`/`start` не шлёт.
  Сменилось то, что держит основной процесс, — служба тут же перезапускает VPN, без вопроса.
  `remove-config`/`remove-profile` отвечают `main`, но окно его больше не читает: reconnect всегда сразу.
  `roleOf(t, m)` в `lib/tunnelvpn/ui/js/cards.js` — «остальное → «основной»/напрямую» по тем же
  `main`/`direct` из `lib/tunnelvpn/ui/js/model.js:model`, что заголовок.
- Импорт ссылок: `lib/tunnelvpn/service.py:_preview` возвращает `profiles, invalid, duplicates`,
  `lib/tunnelvpn/service.py:_add_link` — ещё `added, job, checking`; читает `lib/tunnelvpn/ui/js/sheets.js:addSheet`
  (единое окно: ссылки, адрес подписки и кнопка «Загрузить из файла…»). Файл `lib/tunnelvpn/window.py:_add_file`
  разбирает по содержимому: проходит `subscriptions.parse_import` — импорт `add-link`, иначе `.conf` идёт в `add_config`.
  Профили сохраняются сразу без сети; HTTP/SOCKS из новой пачки проверяет фоновая задача `job`
  (реестр `_job_*` в `lib/tunnelvpn/service.py`): недоступные удаляет `_check_added` с причиной,
  итог (`added, failed, problems`) — в `st["job"]` push-статуса, его рисует `paintJob` в `topbar.js`.
  Предпросмотр сеть не проверяет.
  Ключ `vpn://`: `_preview` локальный (`subscriptions.vpn_key`, `mode: "amnezia_single"`, `profiles: 1`) —
  лист открывается без сети и без единой выдачи; `add-link` отвечает задачей до сети (ключи `st["job"]` —
  `docs/links/service-ipc/status.md`), фазы поиска рисует `jobRunningText`, а тост привязан к задаче по
  `job` id (`JOB_TOAST`/`jobToast` в `lib/tunnelvpn/ui/js/topbar.js`): тост из `addSheet` живёт до конца
  задачи, новый его не перекрывает.
- Экспорт: лист `lib/tunnelvpn/ui/js/sheets.js:exportSheet` (пункты из одного `EXPORT_FORMATS` по областям,
  подсказка `EXPORT_HINT`; для wg/awg ссылочных пунктов нет), `showLinks`/`exportLinks` — показать и
  сохранить ссылки; отправители `cards.js:cardMenu` (группа — `tunnel`, иначе `config`), `topbar.js`
  (`btn-export`, всё), листы подписок и ручных в `sheets.js`, `settings.js` (показать все ссылки). `links` отвечает через `request`;
  `export_links`/`export_configs` не в `QUEUED_OPS` и идут в потоке моста: ответ службы собирает один
  writer `lib/tunnelvpn/window.py:_save_export` (диалог SAVE, `.tmp` + `os.replace`), удача —
  `js("exported", имя)`, отказ — `js("failed", …)`; один конфиг пишется `.conf`/`.txt`, остальное — ZIP
  `_export_zip` с путями только из `lib/tunnelvpn/exports.py:check_path` (`manifest.json`, `links.txt`,
  `configs/<tid>/<name>.conf`), `"L<n>"` в манифесте — номер строки `links.txt`, ссылка в манифест не
  дублируется. `_export_rules` пишет тем же `_save_export`. Мок — `links`/`export_links`/`export_configs`
  в `lib/tunnelvpn/ui/dev/mock-api.js`.
