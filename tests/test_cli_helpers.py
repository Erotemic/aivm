"""Tests for shared CLI helpers.

Covers auto share-tag generation, the SSH-config upsert, ``help``
plan/raw/completion output, config-driven behavior defaults, and the
``resolve_vm_name`` / SSH-identity service helpers.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from pytest import MonkeyPatch

import aivm
import aivm.cli._common as common_mod
import aivm.services as services_mod
from aivm.attachments.guest import (
    _upsert_ssh_config_entry,
)
from aivm.cli.help import HelpCompletionCLI, HelpRawCLI, PlanCLI
from aivm.commands import CommandManager
from aivm.config import AgentVMConfig
from aivm.config_store import Store, save_store, upsert_attachment, upsert_vm
from aivm.services import maybe_offer_create_ssh_identity
from aivm.vm.share import _auto_share_tag_for_path
from tests.helpers import make_cfg, run_cli, write_store


def test_auto_share_tag_collision() -> None:
    p = Path('/tmp/my project')
    tag1 = _auto_share_tag_for_path(p, set())
    tag2 = _auto_share_tag_for_path(p, {tag1})
    assert tag1 != ''
    assert tag2 != tag1
    assert len(tag2) <= 36


def test_upsert_ssh_config_no_confirm_when_unchanged(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv('HOME', str(tmp_path))
    cfg = AgentVMConfig()
    path1, changed1 = _upsert_ssh_config_entry(cfg, dry_run=False, yes=True)
    assert path1.exists()
    assert changed1 is True

    # Should not require --yes when no file update is needed.
    monkeypatch.setattr('sys.stdin.isatty', lambda: False)
    path2, changed2 = _upsert_ssh_config_entry(cfg, dry_run=False, yes=False)
    assert path2 == path1
    assert changed2 is False


def test_upsert_ssh_config_names_dedicated_forwarded_agent(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv('HOME', str(tmp_path))
    cfg = AgentVMConfig()
    socket_path = '/tmp/aivm-agent-credentials-1000/scope-test.sock'

    path, changed = _upsert_ssh_config_entry(
        cfg,
        dry_run=False,
        yes=True,
        forward_agent_socket=socket_path,
    )

    assert changed is True
    text = path.read_text(encoding='utf-8')
    assert f'  IdentityAgent {socket_path}\n' in text
    assert '  AddKeysToAgent no\n' in text
    assert f'  ForwardAgent {socket_path}\n' in text
    assert 'SSH_AUTH_SOCK' not in text


def test_plan_omits_default_config_flag(
    monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    default = Path('/tmp/default-config.toml')
    monkeypatch.setattr(
        'aivm.cli.help.cfg_path',
        lambda p: default if p is None else Path(p),
    )
    PlanCLI.main(argv=False, config=None, yes=True)
    out = capsys.readouterr().out
    assert '--config' not in out
    assert 'aivm config init' in out
    assert f'Config: {default}' in out


def test_plan_includes_nondefault_config_flag(
    monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    default = Path('/tmp/default-config.toml')
    custom = Path('/tmp/custom-config.toml')
    monkeypatch.setattr(
        'aivm.cli.help.cfg_path',
        lambda p: default if p is None else Path(p),
    )
    PlanCLI.main(argv=False, config=str(custom), yes=True)
    out = capsys.readouterr().out
    assert 'aivm config init' in out
    assert f'--config {custom}' in out


def test_cli_yes_sudo_defaults_from_config(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg_path = tmp_path / 'config.toml'
    store = Store()
    store.defaults = AgentVMConfig()
    store.behavior.yes_sudo = True
    save_store(store, cfg_path)
    monkeypatch.setattr('aivm.cli.help.cfg_path', lambda p: cfg_path)
    parsed = PlanCLI.cli(
        argv=False,
        data={'config': str(cfg_path), 'yes': False, 'yes_sudo': False},
    )
    assert parsed.yes_sudo is True  # type: ignore


def test_cli_auto_approve_readonly_sudo_defaults_from_config(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg_path = tmp_path / 'config.toml'
    store = Store()
    store.defaults = AgentVMConfig()
    store.behavior.auto_approve_readonly_sudo = False
    save_store(store, cfg_path)
    monkeypatch.setattr('aivm.cli.help.cfg_path', lambda p: cfg_path)
    PlanCLI.cli(
        argv=False,
        data={'config': str(cfg_path), 'yes': False, 'yes_sudo': False},
    )
    assert common_mod._CURRENT_AUTO_APPROVE_READONLY_SUDO.get(True) is False


def test_cli_verbose_defaults_from_behavior_config(tmp_path: Path) -> None:
    cfg_path = tmp_path / 'config.toml'
    store = Store()
    store.defaults = make_cfg(None, **{'verbosity': 2})
    cfg = make_cfg(None, **{'vm.name': 'vm-verbose', 'verbosity': 2})
    upsert_vm(store, cfg)
    store.active_vm = cfg.vm.name
    store.behavior.verbose = 4
    save_store(store, cfg_path)
    assert common_mod._resolve_cfg_verbosity(str(cfg_path)) == 4


@pytest.mark.parametrize('flag', ['--version', '-V'])
def test_version_flag_reports_package_version(
    capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    # The modal version flag only exists while the CLI class carries a
    # ``__version__``, so this also guards the package-init import order that
    # lets ``aivm.cli.main`` read it back.
    rc = run_cli([flag])
    assert rc == 0
    assert capsys.readouterr().out.strip() == aivm.__version__


def test_help_raw_outputs_direct_system_commands(
    monkeypatch: MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = write_store(
        tmp_path / 'config.toml',
        make_cfg(
            None,
            **{
                'vm.name': 'vm-raw',
                'network.name': 'net-raw',
                'firewall.table': 'fw-raw',
            },
        ),
    )
    monkeypatch.setattr('aivm.cli.help.cfg_path', lambda p: cfg_path)
    rc = HelpRawCLI.main(argv=False, config=str(cfg_path), yes=True)
    assert rc == 0
    out = capsys.readouterr().out
    # strip ansi to remove colors
    clean = re.sub(r'\x1b\[[0-9;]*m', '', out)
    assert 'aivm help raw' in clean
    assert 'sudo virsh dominfo vm-raw' in clean
    assert 'sudo virsh net-info net-raw' in clean
    assert 'sudo nft list table inet fw-raw' in clean


def test_help_completion_outputs_bash_setup(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = HelpCompletionCLI.main(argv=False, shell='bash', yes=True)
    assert rc == 0
    out = capsys.readouterr().out
    clean = re.sub(r'\x1b\[[0-9;]*m', '', out)
    assert 'aivm help completion' in clean
    assert 'python -m pip install argcomplete' in clean
    assert 'register-python-argcomplete aivm' in clean
    assert 'activate-global-python-argcomplete' in clean


def test_help_completion_rejects_unknown_shell() -> None:
    with pytest.raises(RuntimeError, match='--shell must be one of'):
        HelpCompletionCLI.main(argv=False, shell='tcsh', yes=True)


def test_hydrate_runtime_defaults_skips_detection_when_paths_already_set(
    monkeypatch: MonkeyPatch,
) -> None:
    cfg = AgentVMConfig()
    cfg.paths.ssh_identity_file = '/tmp/id_existing'
    cfg.paths.ssh_pubkey_path = '/tmp/id_existing.pub'
    monkeypatch.setattr(
        'aivm.services.detect_ssh_identity',
        lambda: (_ for _ in ()).throw(
            AssertionError('detect_ssh_identity should not be called')
        ),
    )
    assert services_mod.hydrate_ssh_identity_defaults(cfg) is False


def test_resolve_vm_name_prefers_active_vm_for_multi_attached_folder(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'proj'
    host_src.mkdir()

    store = Store()
    upsert_vm(store, make_cfg(None, **{'vm.name': 'vm-a'}))
    upsert_vm(store, make_cfg(None, **{'vm.name': 'vm-b'}))
    store.active_vm = 'vm-b'
    upsert_attachment(store, host_path=host_src, vm_name='vm-a')
    upsert_attachment(store, host_path=host_src, vm_name='vm-b')
    save_store(store, cfg_path)

    monkeypatch.setattr('aivm.services.cfg_path', lambda p: cfg_path)
    vm_name, resolved = services_mod.resolve_vm_name(
        config_opt=str(cfg_path),
        vm_opt='',
        host_src=host_src,
    )
    assert vm_name == 'vm-b'
    assert resolved == cfg_path


def test_resolve_vm_name_errors_noninteractive_for_multi_attached_folder(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'proj'
    host_src.mkdir()

    store = Store()
    upsert_vm(store, make_cfg(None, **{'vm.name': 'vm-a'}))
    upsert_vm(store, make_cfg(None, **{'vm.name': 'vm-b'}))
    store.active_vm = ''
    upsert_attachment(store, host_path=host_src, vm_name='vm-a')
    upsert_attachment(store, host_path=host_src, vm_name='vm-b')
    save_store(store, cfg_path)

    monkeypatch.setattr('aivm.services.cfg_path', lambda p: cfg_path)
    monkeypatch.setattr('sys.stdin.isatty', lambda: False)
    with pytest.raises(RuntimeError, match='attached to multiple VMs'):
        services_mod.resolve_vm_name(
            config_opt=str(cfg_path),
            vm_opt='',
            host_src=host_src,
        )


def test_maybe_offer_create_ssh_identity_generates_distinct_aivm_key(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg = AgentVMConfig()
    fake_home = tmp_path / 'home'
    ssh_dir = fake_home / '.ssh'
    calls: list[list[str]] = []

    CommandManager.activate(CommandManager(yes=True))
    monkeypatch.setattr(
        services_mod.Path, 'home', staticmethod(lambda: fake_home)
    )
    monkeypatch.setattr(
        'aivm.services.which', lambda cmd: '/usr/bin/ssh-keygen'
    )

    class Proc:
        def __init__(self) -> None:
            self.returncode = 0
            self.stdout = ''
            self.stderr = ''

    def fake_subprocess_run(cmd: list[str], **kwargs: Any) -> Proc:
        del kwargs
        normalized = [str(c) for c in cmd]
        calls.append(normalized)
        if normalized[:2] == ['mkdir', '-p']:
            ssh_dir.mkdir(parents=True, exist_ok=True)
            return Proc()
        if normalized[:2] == ['chmod', '700']:
            return Proc()
        if normalized[:4] == ['ssh-keygen', '-q', '-t', 'ed25519']:
            key_path = Path(normalized[5])
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_text('PRIVATE', encoding='utf-8')
            Path(str(key_path) + '.pub').write_text('PUBLIC', encoding='utf-8')
            return Proc()
        raise AssertionError(f'unexpected command: {cmd}')

    monkeypatch.setattr('aivm.commands.subprocess.run', fake_subprocess_run)

    changed = maybe_offer_create_ssh_identity(
        cfg,
        yes=True,
        prompt_reason='test prompt',
    )

    assert changed is True
    assert cfg.paths.ssh_identity_file == str(ssh_dir / 'id_aivm_ed25519')
    assert cfg.paths.ssh_pubkey_path == str(ssh_dir / 'id_aivm_ed25519.pub')
    assert any(
        cmd[:4] == ['ssh-keygen', '-q', '-t', 'ed25519'] for cmd in calls
    )


@pytest.mark.parametrize('verbosity', [1, 2, 3])
def test_logging_transcript_and_diagnostic_formats(verbosity: int) -> None:
    import os
    import subprocess
    import sys

    code = f"""
from aivm.cli._common import _setup_logging
from loguru import logger
_setup_logging({verbosity}, 1)
logger.info('command transcript marker')
logger.warning('warning marker')
logger.debug('debug marker')
logger.trace('trace marker')
"""
    result = subprocess.run(
        [sys.executable, '-c', code], capture_output=True, text=True,
        check=True, env={**os.environ, 'NO_COLOR': '1'},
    )
    if verbosity == 1:
        assert result.stderr == (
            'INFO: command transcript marker\nWARNING: warning marker\n'
        )
    else:
        assert re.search(
            r'\d{4}-\d{2}-\d{2} .*\| INFO +\| .* - command transcript marker',
            result.stderr,
        )
        assert 'debug marker' in result.stderr
        assert ('trace marker' in result.stderr) == (verbosity == 3)


def test_transcript_colors_preserve_plain_text_and_command_arguments() -> None:
    """Exercise the real log sink, not the plain-message test recorder."""
    import os
    import subprocess
    import sys

    code = r'''
import os
import sys
from unittest.mock import patch
from aivm.cli._common import _setup_logging
from aivm.commands import CommandManager, Elided
from loguru import logger
from subprocess import CompletedProcess

sys.stderr.isatty = lambda: os.environ['TEST_TTY'] == '1'
_setup_logging(int(os.environ['TEST_VERBOSITY']), 1)
mgr = CommandManager(yes=True)
with patch('aivm.commands.os.geteuid', return_value=0), \
     patch('aivm.commands.subprocess.run', side_effect=[CompletedProcess([], 3, '', ''), CompletedProcess([], 0, '', '')]):
    with mgr.step('Reconcile <red>literal</red>'):
        # A sudo-requesting read stays visible in a plan, even as root.
        mgr.submit(['findmnt', '<red>literal</red>'], sudo=True, role='read',
                   check=False, summary='Inspect export')
        mgr.submit(['mount', '--bind', '/source', '/export'], role='modify')
# Unprivileged read results may be DEBUG-only. Exercise a visible nonzero.
with patch('aivm.commands.subprocess.run', return_value=CompletedProcess([], 3, '', '')):
    with mgr.step('Tolerated result'):
        mgr.submit(['test-helper'], role='modify', check=False)
CommandManager(dry_run=True).preview(['bash', '-c', Elided('echo hello', 'script')])
logger.warning('warning marker')
logger.error('error marker')
'''
    env = os.environ.copy()
    env.pop('NO_COLOR', None)

    def run(tty: bool, no_color: bool = False, verbosity: int = 1) -> str:
        test_env = {**env, 'TEST_TTY': '1' if tty else '0',
                    'TEST_VERBOSITY': str(verbosity)}
        if no_color:
            test_env['NO_COLOR'] = '1'
        result = subprocess.run(
            [sys.executable, '-c', code], capture_output=True, text=True,
            check=False, env=test_env,
        )
        assert result.returncode == 0, result.stderr
        return result.stderr

    colored = run(True)
    plain = run(False)
    assert '\x1b[' not in plain
    assert run(True, no_color=True) == plain
    assert re.sub(r'\x1b\[[0-9;]*m', '', colored) == plain
    assert '\x1b[2mINFO:' in colored
    assert '\x1b[1mStep: Reconcile <red>literal</red>' in colored
    assert "\x1b[36mfindmnt '<red>literal</red>'" in colored
    assert '\x1b[36mmount --bind /source /export' in colored
    assert 'EXIT [' not in plain
    assert '\x1b[33mCheck [1] returned nonzero: Inspect export' in colored
    debug = run(True, verbosity=2)
    assert '\x1b[32mEXIT [2]: 0' in debug
    assert '\x1b[33mEXIT [1]: 3' in debug
    assert '\x1b[33mDRYRUN:' in colored
    assert '<<OMITTED script>>' in plain
    assert 'WARNING: warning marker' in plain
    assert 'ERROR: error marker' in plain
