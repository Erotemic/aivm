"""``aivm list --json`` must emit parseable JSON instead of the human report.

The human-readable listing is the interactive surface; the JSON view exists so
scripts and agents can enumerate managed VMs (and the other sections) without
parsing prose. These tests pin the machine-readable contract: valid JSON on
stdout only, only the requested sections, and identical underlying data to the
human report.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aivm.cli.main import ListCLI
from aivm.cli.vm_lifecycle import VMListCLI
from aivm.config import AgentVMConfig, FirewallConfig, NetworkConfig
from aivm.config_store import (
    AttachmentEntry,
    NetworkEntry,
    PrincipalEntry,
    Store,
    VMEntry,
    save_store,
)


def _store(tmp_path: Path) -> Path:
    cfg = tmp_path / 'config.toml'
    net = NetworkEntry(
        name='aivm-net',
        network=NetworkConfig(),
        firewall=FirewallConfig(enabled=True),
    )
    alpha = VMEntry(name='alpha', network_name='aivm-net', cfg=AgentVMConfig())
    beta = VMEntry(name='beta', network_name='aivm-net', cfg=AgentVMConfig())
    att = AttachmentEntry(
        host_path='/home/x/proj', vm_name='alpha', owner_principal_id='p1',
        state='active',
    )
    principal = PrincipalEntry(
        id='p1', vm_name='alpha', host_user='x', host_uid=1000, host_gid=1000,
        guest_user='x', state='active',
    )
    save_store(
        Store(
            networks=[net],
            vms=[alpha, beta],
            attachments=[att],
            principals=[principal],
            store_kind='legacy',
        ),
        cfg,
    )
    return cfg


def test_json_lists_vm_names_machine_readably(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _store(tmp_path)

    assert ListCLI.main(argv=False, section='vms', config=str(cfg), json=True) == 0

    out = capsys.readouterr().out
    # stdout must be pure JSON: nothing else may precede or follow the object.
    payload = json.loads(out)
    assert [vm['name'] for vm in payload['vms']] == ['alpha', 'beta']
    assert payload['section'] == 'vms'
    assert payload['config_store'] == str(cfg)
    assert payload['store_kind'] == 'legacy'
    # Per-VM detail mirrors the human report's access counts.
    alpha = next(vm for vm in payload['vms'] if vm['name'] == 'alpha')
    assert alpha['network'] == 'aivm-net'
    assert alpha['strict_firewall'] is True
    assert alpha['access_active'] == 1
    assert alpha['access_total'] == 1


def test_json_section_filtering_omits_unrequested_sections(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _store(tmp_path)

    ListCLI.main(argv=False, section='vms', config=str(cfg), json=True)
    vms_only = json.loads(capsys.readouterr().out)
    assert 'vms' in vms_only
    assert 'networks' not in vms_only
    assert 'folders' not in vms_only

    ListCLI.main(argv=False, section='all', config=str(cfg), json=True)
    everything = json.loads(capsys.readouterr().out)
    assert {'vms', 'networks', 'folders'} <= set(everything)
    assert everything['networks'][0]['name'] == 'aivm-net'
    assert everything['folders'][0]['host_path'] == '/home/x/proj'


def test_json_empty_store_is_valid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = tmp_path / 'config.toml'
    save_store(Store(store_kind='legacy'), cfg)

    assert ListCLI.main(argv=False, section='vms', config=str(cfg), json=True) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload['vms'] == []


def test_default_without_json_still_human(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _store(tmp_path)

    ListCLI.main(argv=False, section='vms', config=str(cfg))

    out = capsys.readouterr().out
    assert 'Managed VMs' in out
    assert '- alpha | network=aivm-net' in out
    # The JSON view must not leak into the default human path.
    assert '"vms"' not in out


def test_vm_list_forwards_json_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _store(tmp_path)

    assert VMListCLI.main(argv=False, config=str(cfg), json=True) == 0

    payload = json.loads(capsys.readouterr().out)
    assert [vm['name'] for vm in payload['vms']] == ['alpha', 'beta']