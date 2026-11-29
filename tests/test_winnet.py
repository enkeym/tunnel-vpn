import base64
import json
from types import SimpleNamespace

import pytest

from tunnelvpn import settings, update, winnet

ALIAS = "Ethernet 2's (Wi-Fi); 'x'"


class FakeFirewall:
    def __init__(self, names=()):
        self.Rules = self
        self.names = list(names)

    def Item(self, name):
        if name not in self.names:
            raise KeyError(name)

    def Add(self, rule):
        self.names.append(rule.Name)

    def Remove(self, name):
        self.names.remove(name)


class FakePowerShell:
    def __init__(self, name="", display_name="", aliases=(), target=ALIAS,
                 fail_update=False):
        self.name = name
        self.display_name = display_name
        self.aliases = list(aliases)
        self.target = target
        self.fail_update = fail_update
        self.calls = []

    @staticmethod
    def _decode(args):
        encoded = args[args.index("-EncodedCommand") + 1]
        return base64.b64decode(encoded).decode("utf-16-le")

    @staticmethod
    def _result(returncode, payload, error=""):
        return SimpleNamespace(
            returncode=returncode,
            stdout=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            stderr=error.encode("utf-8"))

    def __call__(self, args, timeout=15):
        script = self._decode(args)
        self.calls.append(script)
        if "Set-NetFirewallInterfaceFilter" in script:
            if self.fail_update:
                return self._result(1, {}, "доступ запрещён")
            self.aliases = [self.target]
            return self._result(0, {"state": "updated"})
        if not self.name and not self.display_name:
            return self._result(0, {"state": "missing"})
        return self._result(0, {
            "state": "found",
            "name": self.name or "{6f0c1a54-0000-4000-8000-000000000001}",
            "aliases": list(self.aliases)})


@pytest.mark.parametrize("identity", ["name", "display"])
@pytest.mark.parametrize("outcome", ["changed", "unchanged", "failed"])
def test_v6_block_tracks_interface_alias(monkeypatch, identity, outcome):
    name = winnet.V6_RULE if identity == "name" else ""
    display = "" if identity == "name" else winnet.V6_RULE
    old = "Ethernet"
    alias = ALIAS if outcome != "unchanged" else old
    ps = FakePowerShell(name=name, display_name=display, aliases=[old],
                        target=ALIAS, fail_update=outcome == "failed")
    fw = FakeFirewall([winnet.V6_RULE])
    monkeypatch.setattr(winnet, "_interface_alias", lambda _idx: alias)
    monkeypatch.setattr(winnet, "_firewall", lambda: fw)
    monkeypatch.setattr(settings, "_run", ps)

    result = winnet.v6_block(12)

    assert any("Get-NetFirewallRule" in s for s in ps.calls)
    assert any("Get-NetFirewallInterfaceFilter" in s for s in ps.calls)
    assert all("Remove-NetFirewallRule" not in s for s in ps.calls)
    assert all("New-NetFirewallRule" not in s for s in ps.calls)
    assert fw.names == [winnet.V6_RULE]

    if outcome == "unchanged":
        assert result is True
        assert winnet.last_error == ""
        assert ps.aliases == [old]
        assert len(ps.calls) == 1
        assert all("Set-NetFirewallInterfaceFilter" not in s for s in ps.calls)
        return

    sets = [s for s in ps.calls if "Set-NetFirewallInterfaceFilter" in s]
    assert len(sets) == 1
    assert f"-InterfaceAlias {update._q(ALIAS)}" in sets[0]
    stable = name or "{6f0c1a54-0000-4000-8000-000000000001}"
    assert f"Get-NetFirewallRule -Name {update._q(stable)}" in sets[0]

    if outcome == "changed":
        assert result is True
        assert winnet.last_error == ""
        assert ps.aliases == [ALIAS]
    else:
        assert result is False
        assert winnet.last_error
        assert ps.aliases == [old]
