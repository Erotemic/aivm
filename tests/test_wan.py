"""Tests for the WAN block: ``aivm host net wan`` and its enforcement."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from pytest import MonkeyPatch

from aivm.commands import CommandError
from aivm.config import AgentVMConfig
from aivm.config_store import (
    Store,
    find_network,
    load_store,
    parse_store_toml,
    set_network_wan_blocked,
    upsert_network,
)
from aivm.config_store.models import WAN_BLOCKED_SCHEMA_VERSION
from aivm.errors import AIVMError
from aivm.firewall import (
    _nft_script,
    apply_firewall,
    ensure_firewall_ready,
    probe_wan_block,
    remove_firewall,
)
from aivm.vm.domain import restart_vm
from aivm.vm.update.firewall import _firewall_update_drift
from tests.helpers import (
    CommandRecorder,
    FakeProc,
    activate_manager,
    command_recorder,
    noop,
    run_cli,
    written_cfg,
)

NET = 'aivm-net'


class FakeNft:
    """A kernel ruleset that remembers the last script loaded into it.

    Only the parts AIVM reads back are modelled: the policy marker and the
    WAN drop rule. Setting ``error`` makes every nft call fail.
    """

    def __init__(self) -> None:
        self.script = ''
        self.error = ''

    def install(self, monkeypatch: MonkeyPatch) -> CommandRecorder:
        rec = command_recorder(
            monkeypatch,
            {
                'virsh net-dumpxml': FakeProc(1),
                'nft --json list table': lambda _cmd: self.listing(),
                'nft delete table': FakeProc(0),
                'nft -f': FakeProc(0),
                'ssh -G': FakeProc(0, ''),
                'true': FakeProc(0),  # the cached-credentials probe
            },
        )
        record = rec.__call__

        def run(cmd: Any, **kwargs: Any) -> FakeProc:
            if list(cmd)[-3:] == ['nft', '-f', '-']:
                if self.error:
                    record(cmd, **kwargs)
                    return FakeProc(1, '', self.error)
                self.script = kwargs['input']
            return record(cmd, **kwargs)

        monkeypatch.setattr('aivm.commands.subprocess.run', run)
        return rec

    def listing(self) -> FakeProc:
        if self.error:
            return FakeProc(1, '', self.error)
        if not self.script:
            return FakeProc(1, '', 'Error: No such file or directory')
        table = re.findall(r'table inet (\S+) \{', self.script)[0]
        bridge = {
            'match': {
                'op': '==',
                'left': {'meta': {'key': 'iifname'}},
                'right': 'virbr-aivm',
            }
        }
        marker = re.findall(r'comment "(aivm-policy-[^"]+)"', self.script)[0]
        rules: list[dict[str, Any]] = [
            {'chain': 'input', 'comment': marker, 'expr': [bridge]}
        ]
        if 'drop comment "aivm-wan-down"' in self.script:
            rules.append(
                {
                    'chain': 'forward',
                    'comment': 'aivm-wan-down',
                    'expr': [bridge, {'drop': None}],
                }
            )
        payload = {
            'nftables': [
                {'rule': {'family': 'inet', 'table': table, **rule}}
                for rule in rules
            ]
        }
        return FakeProc(0, json.dumps(payload))


@pytest.fixture
def nft(monkeypatch: MonkeyPatch) -> FakeNft:
    activate_manager(monkeypatch, yes_sudo=True)
    return FakeNft()


def _blocked_cfg() -> AgentVMConfig:
    cfg = AgentVMConfig()
    cfg.firewall.wan_blocked = True
    return cfg


def _chain(script: str, name: str) -> str:
    return script.split(f'chain {name} {{')[1].split('}\n', 1)[0]


def _wan_blocked(path: Path) -> bool:
    net = find_network(load_store(path), NET)
    assert net is not None
    return net.firewall.wan_blocked


# -- Rendered policy --------------------------------------------------------


def test_blocked_policy_gives_established_connections_no_blanket_pass() -> None:
    script = _nft_script(_blocked_cfg(), inspect_live=False)
    established = [ln for ln in script.splitlines() if 'established' in ln]
    # Only replies to connections the host opened, which is how SSH survives.
    assert len(established) == 1
    assert 'ct direction reply' in established[0]
    assert 'established' not in script.split('chain forward')[1]


def test_blocked_policy_keeps_only_local_exceptions_and_no_dns() -> None:
    cfg = _blocked_cfg()
    cfg.firewall.allow_tcp_ports = [53, 8000]
    cfg.firewall.allow_udp_ports = [53]
    cfg.firewall.allow_tcp_endpoints = [
        '192.168.1.5:443',
        '192.168.1.5:53',
        '8.8.8.8:443',
    ]
    # An allowed port applies to every blocked range, so a public one here
    # must not become reachable.
    cfg.firewall.extra_block_cidrs = ['203.0.113.0/24']
    script = _nft_script(cfg, inspect_live=False)
    assert 'tcp dport {8000} accept' in script
    assert 'ip daddr 192.168.1.5 tcp dport 443 accept' in script
    assert '8.8.8.8' not in script
    assert '203.0.113.0' not in script
    assert not re.search(r'\b53\b', script.split('table inet', 3)[3])


def test_unblocked_policy_fingerprint_is_unchanged_by_the_option() -> None:
    """Existing tables must not report drift just because AIVM was upgraded."""
    script = _nft_script(AgentVMConfig(), inspect_live=False)
    fingerprint = (
        '5fa620d1a178f0d5b1acbce9807f21350a934a5904a5e536cdd7678629afc1fc'
    )
    assert f'aivm-policy-sha256:{fingerprint}' in script


# -- Persistence ------------------------------------------------------------


def test_saving_a_stale_config_does_not_undo_wan_down() -> None:
    reg = Store()
    stale = AgentVMConfig()
    upsert_network(reg, network=stale.network, firewall=stale.firewall)
    set_network_wan_blocked(reg, NET, True)
    # What a long `vm up` does when it finishes after a concurrent `wan down`.
    upsert_network(reg, network=stale.network, firewall=stale.firewall)
    assert reg.networks[0].firewall.wan_blocked


def test_blocked_store_is_refused_by_builds_that_would_ignore_it() -> None:
    text = (
        f'[[networks]]\nname = "{NET}"\n'
        '[networks.firewall]\nwan_blocked = true\n'
    )
    assert parse_store_toml(text).schema_version >= WAN_BLOCKED_SCHEMA_VERSION
    open_text = text.replace('true', 'false')
    assert (
        parse_store_toml(open_text).schema_version < WAN_BLOCKED_SCHEMA_VERSION
    )


# -- Commands ---------------------------------------------------------------


def test_wan_down_then_up_round_trip(
    monkeypatch: MonkeyPatch,
    tmp_path: Path,
    nft: FakeNft,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = written_cfg(tmp_path, **{'firewall.allow_tcp_ports': [8000]})
    nft.install(monkeypatch)
    argv = ['--config', str(path), '--yes']

    assert run_cli(['host', 'net', 'wan', 'down', *argv]) == 0
    out = capsys.readouterr().out
    assert 'DOWN (verified against live rules)' in out
    assert load_store(path).vms[0].name in out
    assert 'tcp/8000 on the host and LAN' in out
    assert _wan_blocked(path)
    assert 'aivm-wan-down' in nft.script
    assert run_cli(['host', 'net', 'wan', 'status', *argv]) == 0

    assert run_cli(['host', 'net', 'wan', 'up', *argv]) == 0
    assert not _wan_blocked(path)
    assert 'aivm-wan-down' not in nft.script
    capsys.readouterr()
    assert run_cli(['host', 'net', 'wan', 'status', *argv]) == 0
    assert f'WAN for network {NET}: UP' in capsys.readouterr().out


def test_wan_status_fails_when_live_rules_do_not_enforce_it(
    monkeypatch: MonkeyPatch,
    tmp_path: Path,
    nft: FakeNft,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = written_cfg(tmp_path)
    nft.install(monkeypatch)
    argv = ['--config', str(path), '--yes']
    run_cli(['host', 'net', 'wan', 'down', *argv])
    nft.script = ''  # a host reboot
    capsys.readouterr()
    assert run_cli(['host', 'net', 'wan', 'status', *argv]) == 1
    assert 'NOT CONFIRMED DOWN' in capsys.readouterr().out


def test_failed_load_leaves_the_record_unchanged(
    monkeypatch: MonkeyPatch, tmp_path: Path, nft: FakeNft
) -> None:
    path = written_cfg(tmp_path)
    nft.error = 'Operation not permitted'
    nft.install(monkeypatch)
    with pytest.raises(CommandError, match='not permitted'):
        run_cli(['host', 'net', 'wan', 'down', '--config', str(path), '--yes'])
    assert not _wan_blocked(path)


def test_wan_down_refuses_a_disabled_firewall(
    monkeypatch: MonkeyPatch, tmp_path: Path, nft: FakeNft
) -> None:
    path = written_cfg(tmp_path, **{'firewall.enabled': False})
    rec = nft.install(monkeypatch)
    with pytest.raises(AIVMError, match='firewall is disabled'):
        run_cli(['host', 'net', 'wan', 'down', '--config', str(path), '--yes'])
    assert not _wan_blocked(path)
    assert not rec.ran('nft')


def test_wan_down_dry_run_changes_nothing(
    monkeypatch: MonkeyPatch, tmp_path: Path, nft: FakeNft
) -> None:
    path = written_cfg(tmp_path)
    rec = nft.install(monkeypatch)
    argv = ['--config', str(path), '--yes', '--dry_run']
    assert run_cli(['host', 'net', 'wan', 'down', *argv]) == 0
    assert not _wan_blocked(path)
    assert not rec.ran('nft')


def test_wan_down_warns_about_a_configured_reverse_tunnel(
    monkeypatch: MonkeyPatch,
    tmp_path: Path,
    nft: FakeNft,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = written_cfg(tmp_path)
    rec = nft.install(monkeypatch)
    rec.route('ssh -G', FakeProc(0, 'user me\nremoteforward 1080 [x]:0\n'))
    run_cli(['host', 'net', 'wan', 'down', '--config', str(path), '--yes'])
    assert 'remoteforward 1080' in capsys.readouterr().out


# -- Enforcement ------------------------------------------------------------


@pytest.mark.parametrize('requested', [True, False])
def test_readiness_restores_the_block_after_a_reboot(
    monkeypatch: MonkeyPatch, nft: FakeNft, requested: bool
) -> None:
    """``--no-ensure_firewall`` does not opt out of an explicit wan down."""
    cfg = _blocked_cfg()
    nft.install(monkeypatch)
    ensure_firewall_ready(cfg, requested=requested)
    assert probe_wan_block(cfg, use_sudo=True)[0] is True


def test_readiness_replaces_rules_that_allow_wan(
    monkeypatch: MonkeyPatch, nft: FakeNft
) -> None:
    nft.install(monkeypatch)
    apply_firewall(AgentVMConfig())
    ensure_firewall_ready(_blocked_cfg())
    assert 'aivm-wan-down' in nft.script


def test_unverifiable_block_refuses_to_start(
    monkeypatch: MonkeyPatch, nft: FakeNft
) -> None:
    nft.error = 'sudo: a password is required'
    rec = nft.install(monkeypatch)
    with pytest.raises(AIVMError, match='could not be confirmed'):
        ensure_firewall_ready(_blocked_cfg())
    assert not rec.ran('nft', '-f')


def test_restart_refuses_before_shutting_the_vm_down(
    monkeypatch: MonkeyPatch, nft: FakeNft
) -> None:
    nft.error = 'sudo: a password is required'
    rec = nft.install(monkeypatch)
    # Whether this machine has virsh installed is beside the point.
    monkeypatch.setattr('aivm.vm.domain.require_host_capability', noop)
    rec.route('virsh dominfo', FakeProc(0, 'State: running'))
    with pytest.raises(AIVMError, match='could not be confirmed'):
        restart_vm(_blocked_cfg())
    assert not rec.ran('virsh', 'shutdown')


def test_fw_remove_is_refused_while_wan_is_down(
    monkeypatch: MonkeyPatch, nft: FakeNft
) -> None:
    rec = nft.install(monkeypatch)
    with pytest.raises(AIVMError, match='wan up'):
        remove_firewall(_blocked_cfg())
    assert not rec.calls


def test_vm_update_sees_no_drift_in_a_correct_block(
    monkeypatch: MonkeyPatch, nft: FakeNft
) -> None:
    cfg = _blocked_cfg()
    cfg.firewall.allow_tcp_ports = [53]  # withheld, so not drift
    nft.install(monkeypatch)
    apply_firewall(cfg)
    assert _firewall_update_drift(cfg) == (None, ())
