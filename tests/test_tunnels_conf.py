"""Туннели: conf\\tunnels.json, его проверка и переезд со старой пары.

Файл приходит и руками, и через канал службы с правами SYSTEM, поэтому
проверка отвечает и за смысл (один «весь остальной трафик», потолок), и за
безопасность (id и имя конфига становятся путями). Переезд случается один
раз на машине человека: ошибку в нём не перезапустить — потерянные правила
или выбранный не тот конфиг он заметит, только когда что-то перестанет
открываться.
"""

import json
import os
import shutil

import pytest

from tunnelvpn import paths, subscriptions, tunnels

WG = "[Interface]\nPrivateKey = x\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = y\n"


@pytest.fixture(autouse=True)
def clean_conf():
    for d in (paths.CONF_TUNNELS, paths.CONF_CORP, paths.CONF_PERSONAL):
        shutil.rmtree(d, ignore_errors=True)
    for f in (paths.TUNNELS_JSON, paths.SUBSCRIPTIONS_JSON, paths.PROFILE_FILE,
              os.path.join(paths.CONF, "site.env"),
              os.path.join(paths.CONF, "site.env.bak")):
        if os.path.exists(f):
            os.remove(f)
    yield


def _tunnel(**over):
    t = {"id": "work", "name": "Работа", "mode": "list", "proto": "wg",
         "active": "", "enabled": True, "include": [], "exclude": [],
         "include_apps": [], "exclude_apps": []}
    t.update(over)
    return t


def _data(*ts, **over):
    d = {"version": 1, "log_level": "info", "kill_switch": False,
         "net_mode": "tun", "tunnels": list(ts)}
    d.update(over)
    return d


def _put(kind, name):
    os.makedirs(os.path.join(paths.CONF, kind), exist_ok=True)
    with open(os.path.join(paths.CONF, kind, name), "w", encoding="utf-8") as fh:
        fh.write(WG)


def _site(text):
    with open(os.path.join(paths.CONF, "site.env"), "w", encoding="utf-8") as fh:
        fh.write(text)


def _profile(name):
    with open(paths.PROFILE_FILE, "w", encoding="utf-8") as fh:
        fh.write(name)


# ---------------------------------------------------------------- проверка

def test_нет_файла_пустой_список():
    assert tunnels.load() == {"version": 1, "log_level": "info", "kill_switch": False,
                              "net_mode": "tun", "tunnels": []}


def test_запись_и_чтение_дают_то_же():
    data = _data(_tunnel(include=["corp.example"], exclude=["198.51.100.7/32"]),
                 _tunnel(id="home", name="Личный", mode="all", active="nl-1"))
    assert tunnels.save(data) == data
    assert tunnels.load() == data


def test_списки_нормализуются_при_записи():
    saved = tunnels.save(_data(_tunnel(include=["A.RU", "https://b.ru/x", "a.ru"],
                                       exclude=["1.2.3.4"])))
    assert saved["tunnels"][0]["include"] == ["a.ru", "b.ru"]
    assert saved["tunnels"][0]["exclude"] == ["1.2.3.4/32"]


def test_файл_без_программ_читается_с_пустым_списком():
    """tunnels.json прежних версий поля exclude_apps не знает."""
    old = _tunnel()
    del old["exclude_apps"]

    assert tunnels.validate(_data(old))["tunnels"][0]["exclude_apps"] == []


def test_программы_нормализуются_повтор_без_регистра_выпадает():
    saved = tunnels.save(_data(_tunnel(mode="all", exclude_apps=[
        '"C:\\Games\\Steam\\steam.exe"', "c:\\games\\steam\\STEAM.EXE",
        "D:\\Tools\\..\\App\\app.exe"])))

    assert saved["tunnels"][0]["exclude_apps"] == ["C:\\Games\\Steam\\steam.exe",
                                                  "D:\\App\\app.exe"]


@pytest.mark.parametrize("bad", ["steam.exe", "C:\\Games\\notes.txt", "C:\\a?.exe"])
def test_не_путь_к_программе_отказ_с_его_именем(bad):
    with pytest.raises(ValueError, match="exclude_apps"):
        tunnels.validate(_data(_tunnel(exclude_apps=[bad])))


def test_программы_не_списком_отказ():
    with pytest.raises(ValueError, match="списком"):
        tunnels.validate(_data(_tunnel(exclude_apps="C:\\a.exe")))


def test_файл_без_включаемых_программ_читается_с_пустым_списком():
    """tunnels.json прежних версий поля include_apps не знает."""
    old = _tunnel()
    del old["include_apps"]

    assert tunnels.validate(_data(old))["tunnels"][0]["include_apps"] == []


def test_включаемые_программы_нормализуются_повтор_без_регистра_выпадает():
    saved = tunnels.save(_data(_tunnel(include_apps=[
        '"C:\\Games\\Steam\\steam.exe"', "c:\\games\\steam\\STEAM.EXE",
        "D:\\Tools\\..\\App\\app.exe"])))

    assert saved["tunnels"][0]["include_apps"] == ["C:\\Games\\Steam\\steam.exe",
                                                  "D:\\App\\app.exe"]


@pytest.mark.parametrize("bad", ["steam.exe", "C:\\Games\\notes.txt", "C:\\a?.exe"])
def test_не_путь_к_включаемой_программе_отказ_с_её_именем(bad):
    with pytest.raises(ValueError, match="include_apps"):
        tunnels.validate(_data(_tunnel(include_apps=[bad])))


def test_включаемые_программы_не_списком_отказ():
    with pytest.raises(ValueError, match="списком"):
        tunnels.validate(_data(_tunnel(include_apps="C:\\a.exe")))


def test_непонятная_запись_в_списке_отказ_с_её_именем():
    """Молча выкинуть её — значит пустить адрес не туда, куда просили."""
    with pytest.raises(ValueError, match="foo_bar"):
        tunnels.validate(_data(_tunnel(include=["a.ru", "foo_bar"])))


def test_два_туннеля_на_весь_трафик_отказ():
    with pytest.raises(ValueError, match="только один"):
        tunnels.validate(_data(_tunnel(id="a", mode="all"),
                               _tunnel(id="b", mode="all")))


def test_ни_одного_all_допустимо():
    """Тогда всё, что не забрали туннели, идёт напрямую."""
    data = _data(_tunnel(id="a"), _tunnel(id="b"))
    assert tunnels.validate(data) == data
    assert tunnels.main_tunnel(data) is None


def test_потолок_туннелей():
    ok = _data(*(_tunnel(id=f"t{i}") for i in range(tunnels.MAX_TUNNELS)))
    tunnels.validate(ok)
    with pytest.raises(ValueError, match="больше 8"):
        tunnels.validate(_data(*(_tunnel(id=f"t{i}")
                                 for i in range(tunnels.MAX_TUNNELS + 1))))


def test_повтор_id_отказ():
    with pytest.raises(ValueError, match="повторяются"):
        tunnels.validate(_data(_tunnel(), _tunnel(name="Другой")))


@pytest.mark.parametrize("tid", [
    "", "Work", "../x", "a/b", "a\\b", "-a", "a-", "a_b", "a.b", "раб",
    "con", "nul", "com1", "a" * 33, None, 5,
])
def test_недопустимый_id_отказ(tid):
    with pytest.raises(ValueError, match="id"):
        tunnels.validate(_data(_tunnel(id=tid)))


@pytest.mark.parametrize("tid", ["work", "home", "a", "nl-2", "0", "a" * 32])
def test_допустимый_id(tid):
    tunnels.validate(_data(_tunnel(id=tid)))


@pytest.mark.parametrize("active", ["..\\..\\Windows\\x", "a/b", "nl.", "CON"])
def test_имя_активного_конфига_проверяется(active):
    """Имя станет путём файла, который служба читает с правами SYSTEM."""
    with pytest.raises(ValueError, match="имя конфига"):
        tunnels.validate(_data(_tunnel(active=active)))


def test_conf_path_не_выпускает_из_папки_туннеля():
    with pytest.raises(ValueError):
        tunnels.conf_path("work", "..\\x")
    with pytest.raises(ValueError):
        tunnels.conf_path("..", "x")
    assert tunnels.conf_path("work", "corp") == os.path.join(
        paths.CONF_TUNNELS, "work", "corp.conf")


@pytest.mark.parametrize("over, msg", [
    ({"mode": "proxy"}, "режим"),
    ({"name": "  "}, "пустое имя"),
    ({"name": None}, "пустое имя"),
    ({"include": "a.ru"}, "списком"),
])
def test_поля_туннеля_проверяются(over, msg):
    with pytest.raises(ValueError, match=msg):
        tunnels.validate(_data(_tunnel(**over)))


def test_имя_туннеля_обрезается_и_схлопывает_пробелы():
    t = tunnels.validate(_data(_tunnel(name="  Офис \n  Иванов " + "я" * 60)))
    assert t["tunnels"][0]["name"].startswith("Офис Иванов я")
    assert len(t["tunnels"][0]["name"]) == tunnels.NAME_MAX_LEN


def test_уровень_журнала_проверяется():
    with pytest.raises(ValueError, match="уровень журнала"):
        tunnels.validate(_data(log_level="verbose"))
    assert tunnels.validate(_data(log_level="debug"))["log_level"] == "debug"


def test_kill_switch_строго_булев_и_выключен_по_умолчанию():
    d = _data()
    del d["kill_switch"]
    assert tunnels.validate(d)["kill_switch"] is False
    with pytest.raises(ValueError, match="kill_switch"):
        tunnels.validate(_data(kill_switch="true"))
    assert tunnels.validate(_data(kill_switch=True))["kill_switch"] is True


def test_режим_сети_по_умолчанию_tun():
    d = _data()
    del d["net_mode"]
    assert tunnels.validate(d)["net_mode"] == "tun"


def test_режим_сети_proxy_принимается():
    assert tunnels.validate(_data(net_mode="proxy"))["net_mode"] == "proxy"


def test_неизвестный_режим_сети_отказ():
    with pytest.raises(ValueError, match="режим сети"):
        tunnels.validate(_data(net_mode="tproxy"))


def test_испорченный_json_отказ_а_не_пустой_список():
    with open(paths.TUNNELS_JSON, "w", encoding="utf-8") as fh:
        fh.write("{не json")
    with pytest.raises(ValueError, match="не читается"):
        tunnels.load()


def test_чужая_версия_отказ():
    with pytest.raises(ValueError, match="версия"):
        tunnels.validate(_data(version=2))


def test_флаг_включён_по_умолчанию():
    """tunnels.json прошлых версий флага не знает: его туннели работали."""
    raw = _tunnel()
    del raw["enabled"]
    assert tunnels.validate(_data(raw))["tunnels"][0]["enabled"] is True


def test_флаг_только_true_или_false():
    with pytest.raises(ValueError, match="enabled"):
        tunnels.validate(_data(_tunnel(enabled="false")))
    t = tunnels.validate(_data(_tunnel(enabled=False)))["tunnels"][0]
    assert t["enabled"] is False


def test_выключенный_основной_остаётся_основным():
    """Слот основного — по режиму, работающий основной — ещё и по флагу."""
    data = tunnels.validate(_data(_tunnel(mode="all", enabled=False)))

    assert data["tunnels"][0]["enabled"] is False
    assert tunnels.main_tunnel(data)["id"] == "work"
    assert tunnels.main_on(data) is None


def test_работающий_основной_включён_и_в_режиме_all():
    assert tunnels.main_on(tunnels.validate(_data(_tunnel(mode="all"))))["id"] == "work"
    assert tunnels.main_on(tunnels.validate(_data(_tunnel()))) is None


def test_лишние_поля_не_сохраняются():
    saved = tunnels.save(_data(_tunnel(lishnee="x"), lishnee="y"))
    assert "lishnee" not in saved
    assert "lishnee" not in saved["tunnels"][0]


# ---------------------------------------------------------- активный конфиг

def test_активный_конфиг_по_имени():
    _put("tunnels/work", "a.conf")
    _put("tunnels/work", "b.conf")
    assert tunnels.active_conf(_tunnel(active="b")) == tunnels.conf_path("work", "b")


def test_без_выбора_берётся_единственный():
    _put("tunnels/work", "a.conf")
    assert tunnels.active_conf(_tunnel()) == tunnels.conf_path("work", "a")


def test_пустой_слот_без_конфига():
    assert tunnels.active_conf(_tunnel()) is None


def test_несколько_без_выбора_отказ():
    """Собрать «какой-нибудь» значило бы молча включить не тот сервер."""
    _put("tunnels/work", "a.conf")
    _put("tunnels/work", "b.conf")
    with pytest.raises(ValueError, match="несколько"):
        tunnels.active_conf(_tunnel())


def test_выбранный_пропал_отказ():
    _put("tunnels/work", "a.conf")
    with pytest.raises(ValueError, match="нет конфига «b»"):
        tunnels.active_conf(_tunnel(active="b"))



@pytest.mark.parametrize("kind, expected", [
    ("corp", "b"), ("personal", "home"), ("other", None),
])
def test_старый_тип_первый_по_списку_или_основной(kind, expected):
    items = [_tunnel(id="home", mode="all"), _tunnel(id="b"), _tunnel(id="c")]
    found = tunnels.by_kind(items, kind)
    assert (found["id"] if found else None) == expected


def test_старый_тип_без_подходящего_туннеля():
    assert tunnels.by_kind([_tunnel()], "personal") is None
    assert tunnels.by_kind([], "corp") is None


def test_основной_из_нескольких_выбирается_включённый():
    items = [_tunnel(id="old", mode="all", enabled=False),
             _tunnel(id="new", mode="all", enabled=True)]

    assert tunnels.by_kind(items, "personal")["id"] == "new"


# ------------------------------------------------------------------ переезд

SITE_ENV = """\
# настройки рабочей сети
CORP_DOMAINS="corp.example"
CORP_PROBE=git.corp.example
CORP_HOSTS="git.corp.example wiki.corp.example"
SB_CORP_EXCLUDE="198.51.100.7 203.0.113.9"
SB_LOG_LEVEL=debug
"""


def test_переезд_нынешней_установки():
    _site(SITE_ENV)
    _put("corp", "corp.conf")
    _put("personal", "nl-1.conf")
    _put("personal", "de-2.conf")
    _profile("nl-1")

    data = tunnels.migrate(log=lambda _: None)

    assert data == {
        "version": 1, "log_level": "debug", "kill_switch": False,
        "net_mode": "tun",
        "tunnels": [
            {"id": "work", "name": "Работа", "mode": "list", "proto": "wg",
             "active": "corp", "enabled": True, "include": ["corp.example"],
             "exclude": ["198.51.100.7/32", "203.0.113.9/32"],
             "include_apps": [], "exclude_apps": []},
            {"id": "home", "name": "Личный", "mode": "all", "proto": "wg",
             "active": "nl-1", "enabled": True, "include": [], "exclude": [],
             "include_apps": [], "exclude_apps": []},
        ],
    }
    assert tunnels.load() == data
    assert tunnels.list_confs("work") == ["corp"]
    assert tunnels.list_confs("home") == ["de-2", "nl-1"]
    assert not os.path.exists(paths.CONF_CORP)
    assert not os.path.exists(paths.CONF_PERSONAL)
    assert not os.path.exists(os.path.join(paths.CONF, "site.env"))
    with open(os.path.join(paths.CONF, "site.env.bak"), encoding="utf-8") as fh:
        assert fh.read() == SITE_ENV


def test_повторный_переезд_ничего_не_меняет():
    _site(SITE_ENV)
    _put("corp", "corp.conf")
    _put("personal", "nl-1.conf")
    tunnels.migrate(log=lambda _: None)
    with open(paths.TUNNELS_JSON, encoding="utf-8") as fh:
        before = fh.read()
    # Новый site.env после переезда не должен перетереть правила.
    _site('CORP_DOMAINS="other.ru"\n')

    assert tunnels.migrate(log=lambda _: None) is None

    with open(paths.TUNNELS_JSON, encoding="utf-8") as fh:
        assert fh.read() == before
    assert os.path.exists(os.path.join(paths.CONF, "site.env"))


def test_переезд_без_site_env_и_конфигов():
    """Свежая установка: туннелей нет, пока не добавлен первый конфиг."""
    data = tunnels.migrate(log=lambda _: None)
    assert data == tunnels.empty()
    assert tunnels.load() == data
    assert tunnels.migrate(log=lambda _: None) is None


def test_переезд_одного_site_env_создаёт_слоты():
    _site('CORP_DOMAINS="corp.example"\n')
    data = tunnels.migrate(log=lambda _: None)
    assert [t["id"] for t in data["tunnels"]] == ["work", "home"]


def test_без_профиля_берётся_единственный_личный():
    _put("personal", "nl-1.conf")
    data = tunnels.migrate(log=lambda _: None)
    assert tunnels.find(data, "home")["active"] == "nl-1"


def test_профиль_на_несуществующий_конфиг_не_переносится():
    _put("personal", "nl-1.conf")
    _put("personal", "de-2.conf")
    _profile("gone")
    data = tunnels.migrate(log=lambda _: None)
    assert tunnels.find(data, "home")["active"] == ""


def test_непонятное_в_site_env_в_журнал_а_не_молча():
    _site('CORP_DOMAINS="corp.example foo_bar"\nSB_LOG_LEVEL=loud\n')
    lines = []
    data = tunnels.migrate(log=lines.append)
    assert tunnels.find(data, "work")["include"] == ["corp.example"]
    assert data["log_level"] == "info"
    assert any("foo_bar" in x for x in lines)


def test_оборванный_переезд_доделывается():
    """Файлы уже в новой папке, tunnels.json ещё нет: активный не теряется."""
    os.makedirs(tunnels.conf_dir("work"))
    with open(tunnels.conf_path("work", "corp"), "w", encoding="utf-8") as fh:
        fh.write(WG)
    data = tunnels.migrate(log=lambda _: None)
    assert tunnels.find(data, "work")["active"] == "corp"


def test_файл_переезда_читается_как_json_с_кириллицей():
    _site(SITE_ENV)
    tunnels.migrate(log=lambda _: None)
    with open(paths.TUNNELS_JSON, encoding="utf-8") as fh:
        assert "Работа" in fh.read()
    with open(paths.TUNNELS_JSON, encoding="utf-8") as fh:
        assert json.load(fh)["version"] == 1



def _vless(host="example.com"):
    return (f"vless://11111111-1111-4111-8111-111111111111@{host}:443"
            "?encryption=none&security=tls&type=ws&path=%2Fws&fp=chrome#Test")


def test_протокол_по_умолчанию_wg():
    assert tunnels.validate(_data(_tunnel()))["tunnels"][0]["proto"] == "wg"


def test_неизвестный_протокол_отказ():
    with pytest.raises(ValueError, match="протокол"):
        tunnels.validate(_data(_tunnel(proto="hysteria")))


def test_vless_активный_это_id_профиля():
    pid = "p_0123456789abcdef"

    saved = tunnels.validate(_data(_tunnel(proto="vless", active=pid)))

    assert saved["tunnels"][0]["proto"] == "vless"
    assert saved["tunnels"][0]["active"] == pid


def test_vless_активный_не_имя_конфига():
    with pytest.raises(ValueError, match="id профиля"):
        tunnels.validate(_data(_tunnel(proto="vless", active="corp")))


def test_vless_без_профилей_конфига_нет():
    assert tunnels.active_conf(_tunnel(proto="vless")) is None


def test_vless_единственный_профиль_активный():
    profile = subscriptions.add_profile(_vless())

    assert tunnels.active_conf(_tunnel(proto="vless")) == profile
    assert tunnels.list_confs("work", "vless") == [profile["id"]]


def test_vless_выбранный_профиль_активный():
    profile = subscriptions.add_profile(_vless())
    subscriptions.add_profile(_vless("other.example"))
    tunnel = _tunnel(proto="vless", active=profile["id"])

    assert tunnels.active_conf(tunnel) == profile


def test_vless_несколько_без_выбора_отказ():
    subscriptions.add_profile(_vless())
    subscriptions.add_profile(_vless("other.example"))

    with pytest.raises(ValueError, match="профилей несколько"):
        tunnels.active_conf(_tunnel(proto="vless"))


def test_vless_выбранный_профиль_пропал_отказ():
    tunnel = _tunnel(proto="vless", active="p_0123456789abcdef")

    with pytest.raises(ValueError, match="нет профиля"):
        tunnels.active_conf(tunnel)
