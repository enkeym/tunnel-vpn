import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = os.path.join(ROOT, "lib", "tunnelvpn", "ui", "js")
NODE = shutil.which("node") or shutil.which("node.exe")

pytestmark = pytest.mark.skipif(not NODE, reason="для model.js нужен node")


def _model(statuses):
    with open(os.path.join(JS, "model.js"), encoding="utf-8") as fh:
        source = fh.read()
    script = "\n".join([
        "const PENDING_MS = 6000;",
        "const confOf = t => t.active || ((t.confs || []).length === 1 ? t.confs[0] : '');",
        source,
        f"const CASES = {json.dumps(statuses, ensure_ascii=False)};",
        """const out = {};
for (const [name, s] of Object.entries(CASES)) {
  const m = model(s, s.pending);
  out[name] = {link: m.link, head: m.head.title, worst: m.worst,
               problems: m.problems.map(p => [p.kind, p.text]),
               ids: m.problems.map(p => p.id),
               acts: m.problems.map(p => p.act)};
}
process.stdout.write(JSON.stringify(out));""",
    ])
    done = subprocess.run([NODE, "-"], input=script, capture_output=True,
                          text=True, encoding="utf-8", timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


TUNNEL = {"id": "home", "name": "Личный", "active": "nl.conf",
          "names": {"nl.conf": "nl-1"}, "confs": ["nl.conf"],
          "mode": "all", "enabled": True, "check": "ok", "carries": True}


def _status(**over):
    status = {"up": True, "loading": False, "no_service": False,
              "tunnels": [dict(TUNNEL)], "out": "", "exit_state": "",
              "v6_leak": ""}
    status.update(over)
    return status


def test_заголовок_сразу_показывает_команду_и_дальше_ждёт_сеть():
    cases = _model({
        "start": _status(up=False, pending={"start": True}, last_error="прошлая ошибка"),
        "starting": _status(up=False, busy="включаю"),
        "waiting": _status(up=False, retrying=True),
        "apply": _status(link={"kind": "tunnel"}, pending={"apply": True}),
        "checking": _status(link={"kind": "checking"}),
    })

    assert [c["head"] for c in cases.values()] == [
        "Подключаю…", "Подключаю…", "Жду сеть…", "Применяю…", "Проверяю…"]


def _card(status, tunnel, action="cardState(tun, state, model(state))"):
    with open(os.path.join(JS, "model.js"), encoding="utf-8") as fh:
        model = fh.read()
    with open(os.path.join(JS, "cards.js"), encoding="utf-8") as fh:
        cards = fh.read()
    script = "\n".join([
        "const PENDING_MS = 6000;",
        "const el = () => ({append() {}, addEventListener() {}, classList: {add() {}, remove() {}, toggle() {}}, dataset: {}});",
        "const $ = () => el();",
        "const icon = () => el();",
        "const onRender = () => {};",
        "const WANT = new Map();",
        model,
        cards,
        f"const state = {json.dumps(status, ensure_ascii=False)};",
        f"const tun = {json.dumps(tunnel, ensure_ascii=False)};",
        f"process.stdout.write(JSON.stringify({action}));",
    ])
    done = subprocess.run([NODE, "-"], input=script, capture_output=True,
                          text=True, encoding="utf-8", timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_свёрнутые_запасные_строки_обновляются_только_при_раскрытии():
    tunnel = {**TUNNEL, "mode": "list", "confs": ["nl.conf", "de.conf", "fr.conf"]}
    result = _card(_status(up=False), tunnel, """(() => {
  let writes = 0;
  const noop = () => {};
  Object.assign(globalThis, {
    POP: null, ibtn: el, orb: el, busyNow: () => false,
    wanted: (key, current) => WANT.get(key)?.val ?? current,
    plural: (count, words) => `${count} ${words[0]}`,
    setKind: noop, setOrb: noop, setIcon: noop, show: noop, setDisabled: noop,
    setText: (node, text) => { node.textContent = text; },
    setAttr: (node, key, value) => { node[key] = value; },
    setTip: (node, text) => { node.tip = text; },
    reconcile(box, configs, key, create, update) {
      const previous = new Map(box.children.map(row => [row.dataset.key, row]));
      box.children = configs.map(config => {
        const id = key(config);
        const row = previous.get(id) || create(config);
        row.dataset.key = id;
        update(row, config);
        writes++;
        return row;
      });
    },
  });
  state.tunnels = [tun];
  const card = makeCard();
  const list = card._r.list;
  list.children = [];
  list.replaceChildren = () => { list.children = []; };
  const paint = () => paintCard(card, tun, state, model(state));
  const order = () => list.children.map(row => row.dataset.key);
  paint();
  const initiallyHidden = writes;
  OPEN.add(tun.id);
  paint();
  const oldRows = list.children;
  OPEN.delete(tun.id);
  const before = writes;
  tun.active = 'fr.conf';
  tun.tests = {'de.conf': {result: 'up', answer: '42 мс'}};
  paint();
  const collapsed = {writes: writes - before, kept: list.children === oldRows};
  OPEN.add(tun.id);
  paint();
  const reopened = {order: order(), active: list.children[0]._r.pick['aria-checked'],
                    answer: list.children[2]._r.stateText.textContent};
  tun.confs = ['fr.conf'];
  paint();
  const single = order();
  OPEN.delete(tun.id);
  tun.active = '';
  tun.confs = ['nl.conf', 'de.conf'];
  paint();
  return {initiallyHidden, collapsed, reopened, single, automatic: order()};
})()""")

    assert result == {
        "initiallyHidden": 0,
        "collapsed": {"writes": 0, "kept": True},
        "reopened": {"order": ["fr.conf", "nl.conf", "de.conf"],
                     "active": "true", "answer": "42 мс"},
        "single": [],
        "automatic": ["nl.conf", "de.conf"],
    }


def test_ожидание_применения_ограничено_и_поздний_ответ_не_возвращает_его():
    result = _card(_status(), TUNNEL, """(() => {
  const timers = [];
  const sent = [];
  global.LAST = state;
  global.locked = () => false;
  global.render = () => {};
  global.send = (name, arg) => { sent.push({name, arg}); return Promise.resolve(); };
  global.setTimeout = (fn, ms) => timers.push({fn, ms});

  pickConf(tun, 'de.conf');
  const before = cardState(tun, state, model(state));
  const {ms} = timers[0] || {};
  timers[0]?.fn();
  configApplied({tunnel: tun.id, seq: sent[0].arg.seq, reply: {ok: true, route_gen: 12}});

  return {before, ms, active: WANT.has(`pick:${tun.id}`), calls: sent.map(x => x.name)};
})()""")

    assert result == {"before": ["busy", "Применяю…"], "ms": 6000, "active": False,
                      "calls": ["use_config"]}


@pytest.mark.parametrize("kind, want", [
    ("blocked", ["err", "не работает · kill-switch закрыл интернет"]),
    ("fallback", ["warn", "не работает · интернет идёт напрямую"]),
    ("leak", ["err", "трафик идёт мимо туннеля"]),
])
def test_карточка_показывает_аварию_раньше_проверки(kind, want):
    tun = {**TUNNEL, "tests": {"nl.conf": {"checking": True}},
           "check": "up", "answer": "12 мс"}
    status = _status(link={"kind": kind}, tunnels=[tun])

    assert _card(status, tun) == want


def test_повторная_проверка_держит_прежний_пинг_а_таймаут_его_снимает():
    tun = {**TUNNEL, "check": "up", "answer": "12 мс", "checking": True}
    assert _card(_status(tunnels=[tun]), tun) == [
        "busy", "через туннель · 12 мс"]

    tun = {**TUNNEL, "check": "up", "answer": "12 мс"}
    status = _status(link={"kind": "checking"}, tunnels=[tun])
    assert _card(status, tun) == ["busy", "через туннель · 12 мс"]

    stale = {**TUNNEL, "check": "error", "answer": "12 мс"}
    assert _card(_status(tunnels=[stale]), stale) == ["err", "не работает"]


def test_блокировка_без_основного_не_падает():
    off = {**TUNNEL, "enabled": False}
    out = _model({"blocked": _status(link={"kind": "blocked"},
                                     out="block", tunnels=[off])})

    assert out["blocked"]["problems"] == [
        ["err", "не работает — kill-switch закрыл интернет"]]
    assert out["blocked"]["ids"] == [""]
    assert out["blocked"]["acts"] == ["restart"]


def test_link_kind_сильнее_сырых_полей():
    waiting = {**TUNNEL}
    waiting.pop("check")
    out = _model({
        "blocked": _status(link={"kind": "blocked"}, out="direct",
                           exit_state="direct"),
        "blocked_waiting": _status(link={"kind": "blocked"}, out="direct",
                                   exit_state="direct", busy="переподключаю",
                                   tunnels=[waiting]),
        "fallback": _status(link={"kind": "fallback"}, out="block",
                            exit_state="blocked"),
        "leak": _status(link={"kind": "leak"}, exit_state="tunnel"),
    })

    assert out["blocked"]["link"] == "blocked"
    assert out["blocked"]["head"] == "Интернет закрыт"
    assert ["err", "не работает — kill-switch закрыл интернет"] in \
        out["blocked"]["problems"]
    assert out["blocked_waiting"]["head"] == "Интернет закрыт"
    assert out["blocked_waiting"]["problems"] == out["blocked"]["problems"]

    assert out["fallback"]["head"] != "Интернет закрыт"
    assert ["warn", "не работает — интернет идёт напрямую"] in \
        out["fallback"]["problems"]
    assert not any("kill-switch" in text for _, text in out["fallback"]["problems"])

    assert out["leak"]["head"] == "Трафик мимо туннеля"
    assert ["err", "трафик идёт мимо туннеля"] in out["leak"]["problems"]


def test_без_link_запасной_путь_как_раньше():
    out = _model({
        "blocked": _status(out="block", exit_state="blocked"),
        "fallback": _status(out="direct", exit_state="direct"),
        "leak": _status(exit_state="leak"),
    })

    assert out["blocked"]["link"] == "blocked"
    assert out["blocked"]["head"] == "Интернет закрыт"
    assert out["fallback"]["link"] == "fallback"
    assert out["fallback"]["head"] != "Интернет закрыт"
    assert out["leak"]["link"] == "leak"
    assert out["leak"]["head"] == "Трафик мимо туннеля"
