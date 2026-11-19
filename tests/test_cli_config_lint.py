"""Tests for config-store lint command and unknown-key detection."""

from __future__ import annotations

from pathlib import Path

import pytest

from aivm.cli.config import ConfigLintCLI, _lint_store_file
from aivm.config import AgentVMConfig
from aivm.config_store import (
    AgentCredentialEntry,
    AttachmentEntry,
    Store,
    VMEntry,
    render_store_toml,
)
from aivm.credentials.agent_schema import agent_credential_id


def test_lint_store_file_detects_unknown_sections(tmp_path: Path) -> None:
    fpath = tmp_path / 'config.toml'
    fpath.write_text(
        '\n'.join(
            [
                'schema_version = 3',
                'active_vm = "aivm-2404"',
                'rogue_top = "x"',
                '',
                '[[networks]]',
                'name = "aivm-net"',
                '[networks.network]',
                'bridge = "virbr-aivm"',
                '[networks.firewall]',
                'enabled = true',
                '',
                '[[vms]]',
                'name = "aivm-2404"',
                'network_name = "aivm-net"',
                '[vms.vm]',
                'name = "aivm-2404"',
                '[vms.share]',
                'host_src = "/tmp/x"',
                '',
                '[[attachments]]',
                'host_path = "/tmp/x"',
                'vm_name = "aivm-2404"',
                'mode = "shared"',
                'guest_dst = "/tmp/x"',
                'tag = "hostcode"',
                'extra = "bad"',
                '',
            ]
        ),
        encoding='utf-8',
    )
    probs = _lint_store_file(fpath)
    text = '\n'.join(probs)
    assert 'unknown top-level key' in text
    assert "vms[0] unknown key/section: 'share'" in text
    assert "attachments[0] unknown key: 'extra'" in text


def test_config_lint_missing_store_reports_error_without_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / 'missing' / 'config.toml'

    rc = ConfigLintCLI.main(argv=False, config=str(path), yes=True)

    assert rc == 2
    assert not path.parent.exists()
    captured = capsys.readouterr()
    assert not captured.out
    assert f'Config store not found: {path}' in captured.err


def test_config_lint_missing_implicit_store_preserves_scope_choice(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from aivm.scoped_store import fresh_implicit_machine_store_choice_required

    shared = tmp_path / 'shared-machine'
    monkeypatch.delenv('AIVM_MACHINE_STORE_ROOT', raising=False)
    monkeypatch.setattr('aivm.machine_store.DEFAULT_MACHINE_STORE_ROOT', shared)
    assert fresh_implicit_machine_store_choice_required()

    assert ConfigLintCLI.main(argv=False, yes=True) == 2

    assert not shared.exists()
    assert fresh_implicit_machine_store_choice_required()
    assert 'Config store not found:' in capsys.readouterr().err


def test_config_lint_existing_split_store_without_root_is_readonly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / 'config.toml'
    defaults = tmp_path / 'defaults.toml'
    defaults.write_text('schema_version = 9\nstore_kind = "machine"\n')
    before = set(tmp_path.iterdir())

    rc = ConfigLintCLI.main(argv=False, config=str(root), yes=True)

    assert rc == 0
    assert 'Config lint passed' in capsys.readouterr().out
    assert not root.exists()
    assert set(tmp_path.iterdir()) == before


def test_config_lint_cli_passes_for_clean_store(tmp_path: Path) -> None:
    fpath = tmp_path / 'config.toml'
    fpath.write_text(
        '\n'.join(
            [
                'schema_version = 3',
                'active_vm = "aivm-2404"',
                '',
                '[behavior]',
                'yes_sudo = false',
                'verbose = 3',
                '',
                '[[networks]]',
                'name = "aivm-net"',
                '[networks.network]',
                'bridge = "virbr-aivm"',
                'subnet_cidr = "10.77.0.0/24"',
                'gateway_ip = "10.77.0.1"',
                'dhcp_start = "10.77.0.100"',
                'dhcp_end = "10.77.0.200"',
                '[networks.firewall]',
                'enabled = true',
                '',
                '[[vms]]',
                'name = "aivm-2404"',
                'network_name = "aivm-net"',
                '[vms.vm]',
                'name = "aivm-2404"',
                'cpus = 2',
                'ram_mb = 2048',
                '',
                '[[attachments]]',
                'host_path = "/tmp/x"',
                'vm_name = "aivm-2404"',
                'mode = "shared"',
                'guest_dst = "/tmp/x"',
                'tag = "hostcode"',
                '',
            ]
        ),
        encoding='utf-8',
    )
    rc = ConfigLintCLI.main(argv=False, config=str(fpath), yes=True)
    assert rc == 0


def test_config_lint_reports_unknown_tools_key_without_crashing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression: an unknown ``[vms.tools]`` key aborted the store parse
    inside ``load_config_document``, so lint crashed with a traceback instead
    of reporting the very problem it exists to find."""
    fpath = tmp_path / 'config.toml'
    fpath.write_text(
        '\n'.join(
            [
                'schema_version = 7',
                'active_vm = "aivm-2404"',
                '',
                '[[vms]]',
                'name = "aivm-2404"',
                'network_name = "aivm-net"',
                '[vms.tools]',
                'kubernets = "latest"',
                '',
            ]
        ),
        encoding='utf-8',
    )
    rc = ConfigLintCLI.main(argv=False, config=str(fpath), yes=True)
    assert rc == 2
    out = capsys.readouterr().out
    assert "vms[0].tools unknown key: 'kubernets'" in out


def test_config_lint_reports_pinned_claude_spec(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A pinned claude version parses but fails at status/provision resolve
    time, so lint must flag it instead of passing the config as clean."""
    fpath = tmp_path / 'config.toml'
    fpath.write_text(
        '\n'.join(
            [
                'schema_version = 7',
                'active_vm = "aivm-2404"',
                '',
                '[[vms]]',
                'name = "aivm-2404"',
                'network_name = "aivm-net"',
                '[vms.tools]',
                'claude = "1.2.3"',
                '',
            ]
        ),
        encoding='utf-8',
    )
    rc = ConfigLintCLI.main(argv=False, config=str(fpath), yes=True)
    assert rc == 2
    out = capsys.readouterr().out
    assert "vms[0].tools: Invalid config value [tools] claude = '1.2.3'" in out


def test_lint_accepts_current_renderer_record_fields(tmp_path: Path) -> None:
    """Every field emitted by the canonical renderer must be lint-clean.

    This guards the schema boundary between the config-store model/renderer and
    the independent typo detector.  In particular, persistent attachment
    identity and ssh-agent credentials previously became valid persisted state
    without being added to lint's duplicated allow-lists.
    """
    vm_name = 'aivm-2404'
    principal_id = 'principal-test'
    provider_host = 'github.com'
    owner = 'example'
    repository = 'repo'
    cred_id = agent_credential_id(
        vm_name, f'{provider_host}/{owner}/{repository}', principal_id
    )
    store = Store(
        schema_version=14,
        store_kind='machine',
        vms=[
            VMEntry(
                name=vm_name,
                network_name='aivm-net',
                cfg=AgentVMConfig(),
            )
        ],
        attachments=[
            AttachmentEntry(
                host_path='/data/shared',
                vm_name=vm_name,
                owner_principal_id=principal_id,
                guest_dst='/data/shared',
                tag='hostcode-shared',
                mirror_home='no',
                source_dev=2304,
                source_ino=123456,
            )
        ],
        agent_credentials=[
            AgentCredentialEntry(
                id=cred_id,
                vm_name=vm_name,
                principal_id=principal_id,
                provider_host=provider_host,
                owner=owner,
                repository=repository,
                provider_key_title='aivm:test',
                state='pending',
            )
        ],
    )

    rendered = render_store_toml(store, attachment_style='nested')
    assert 'mirror_home = "no"' in rendered
    assert 'source_dev = 2304' in rendered
    assert 'source_ino = 123456' in rendered
    assert '[[vms.agent_credentials]]' in rendered

    fpath = tmp_path / 'rendered.toml'
    fpath.write_text(rendered, encoding='utf-8')
    assert _lint_store_file(fpath) == []


def test_lint_rejects_unknown_agent_credential_key(tmp_path: Path) -> None:
    fpath = tmp_path / 'config.toml'
    fpath.write_text(
        '\n'.join(
            [
                'schema_version = 14',
                'store_kind = "machine"',
                '',
                '[[vms]]',
                'name = "aivm-2404"',
                'network_name = "aivm-net"',
                '',
                '[[vms.agent_credentials]]',
                'id = "agent-git-000000000000"',
                'principal_id = "principal-test"',
                'kind = "github-deploy-key"',
                'provider_host = "github.com"',
                'owner = "example"',
                'repository = "repo"',
                'access = "read"',
                'provider_key_id = ""',
                'provider_key_title = "aivm:test"',
                'key_fingerprint = ""',
                'state = "pending"',
                'typo = "bad"',
                '',
            ]
        ),
        encoding='utf-8',
    )
    probs = _lint_store_file(fpath)
    assert "vms[0].agent_credentials[0] unknown key: 'typo'" in probs
