from types import SimpleNamespace

import pytest

from tunnelvpn import winnet

ALIAS = "Ethernet 2's (Wi-Fi); 'x'"


class FakeFirewall:
    def __init__(self, names=(), interfaces=None):
        self.Rules = self
        self.names = list(names)
        self.interfaces = dict(interfaces or {})

    def Item(self, name):
        if name not in self.names:
            raise KeyError(name)
        return SimpleNamespace(Interfaces=self.interfaces.get(name, []))

    def Add(self, rule):
        self.names.append(rule.Name)

    def Remove(self, name):
        self.names.remove(name)


def _fw(monkeypatch, interfaces=None, names=(winnet.V6_RULE,)):
    fw = FakeFirewall(names, interfaces)
    monkeypatch.setattr(winnet, "_interface_alias", lambda _idx: ALIAS)
    monkeypatch.setattr(winnet, "_firewall", lambda: fw)
    return fw


@pytest.mark.parametrize("on", [[ALIAS], []])
def test_v6_block_не_трогает_правило_на_текущем_аплинке(monkeypatch, on):
    fw = _fw(monkeypatch, {winnet.V6_RULE: on})

    assert winnet.v6_block(12) is True

    assert winnet.last_error == ""
    assert fw.names == [winnet.V6_RULE]


@pytest.mark.parametrize("names", [[], [winnet.V6_RULE]])
def test_v6_block_привязывает_правило_к_текущему_аплинку(monkeypatch, names):
    fw = _fw(monkeypatch, {winnet.V6_RULE: ["Ethernet"]}, names)
    added = []
    monkeypatch.setattr(winnet, "_v6_add",
                        lambda _fw, alias: added.append(alias) or True)

    assert winnet.v6_block(12) is True

    assert added == [ALIAS]
    assert fw.names == []


def test_v6_block_без_com_возвращает_ошибку(monkeypatch):
    def no_com():
        raise OSError("COM не ответил")

    monkeypatch.setattr(winnet, "_firewall", no_com)

    assert winnet.v6_block(12) is False
    assert "COM не ответил" in winnet.last_error
