"""Guest routing for independent ssh-agent repository credentials."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from aivm.commands import CommandManager, CommandResult
from aivm.config import AgentVMConfig
from aivm.config_store import AgentCredentialEntry
from aivm.credentials import agent_guest, guest_config
from aivm.credentials.agent_guest import (
    RepositoryVerificationNetworkError,
    probe_repository_access,
    reconcile_guest_agent_credentials,
    render_git_config,
    render_ssh_config,
)
from aivm.credentials.agent_schema import agent_credential_id
from aivm.credentials.guest_config import guest_ssh_command
from aivm.errors import AIVMError, UserDeclinedError
from tests.helpers import FakeCommandManager


def _entry() -> AgentCredentialEntry:
    vm_name = 'aivm-2404'
    principal_id = 'principal-test'
    canonical = 'github.com/erotemic/aivm'
    return AgentCredentialEntry(
        id=agent_credential_id(vm_name, canonical, principal_id),
        vm_name=vm_name,
        principal_id=principal_id,
        provider_host='github.com',
        owner='Erotemic',
        repository='aivm',
        access='write',
        provider_key_id='123',
        provider_key_title='test-agent-key',
        key_fingerprint='SHA256:example',
        state='active',
    )


def test_agent_guest_routing_uses_public_key_selector() -> None:
    entry = _entry()
    ssh = render_ssh_config([entry])
    git = render_git_config([entry])

    alias = f'aivm-agent-cred-{entry.id}'
    assert f'Host {alias}' in ssh
    assert 'HostName github.com' in ssh
    assert (
        f'IdentityFile ~/.local/share/aivm/agent-credentials/{entry.id}/'
        'id_ed25519.pub'
    ) in ssh
    assert 'IdentitiesOnly yes' in ssh
    assert 'id_ed25519\n' not in ssh
    assert f'[url "git@{alias}:Erotemic/aivm.git"]' in git
    assert 'insteadOf = git@github.com:Erotemic/aivm.git' in git
    assert 'insteadOf = https://github.com/Erotemic/aivm.git' in git


def test_guest_ssh_command_forwards_only_named_agent_socket(tmp_path: Path) -> None:
    cfg = AgentVMConfig()
    cfg.vm.name = 'aivm-2404'
    cfg.vm.user = 'agent'
    cfg.paths.ssh_identity_file = str(tmp_path / 'vm-login-key')
    socket_path = tmp_path / 'dedicated-agent.sock'

    cmd = guest_ssh_command(
        cfg,
        '10.77.0.195',
        'ssh-add -l -E sha256',
        forward_agent_socket=socket_path,
    )

    assert cmd[:7] == [
        'ssh',
        '-o',
        f'IdentityAgent={socket_path}',
        '-o',
        'AddKeysToAgent=no',
        '-o',
        f'ForwardAgent={socket_path}',
    ]
    assert '-A' not in cmd
    assert not any(part.startswith('SSH_AUTH_SOCK=') for part in cmd)
    assert cmd[-2:] == ['agent@10.77.0.195', 'ssh-add -l -E sha256']

def test_guest_selector_is_private_mode_for_openssh(monkeypatch) -> None:
    cfg = AgentVMConfig()
    cfg.vm.name = 'aivm-2404'
    entry = _entry()
    installed: list[tuple[str, str]] = []

    monkeypatch.setattr(agent_guest, 'inspect_guest_checks', lambda *a, **k: (False,))
    monkeypatch.setattr(agent_guest, 'ensure_guest_managed_includes', lambda *a, **k: None)
    monkeypatch.setattr(agent_guest, '_remove_stale_public_selectors', lambda *a, **k: None)

    def fake_install(
        cfg_arg,
        ip,
        *,
        relpath,
        text,
        mode,
        manager,
        label,
    ):
        del cfg_arg, ip, text, manager, label
        installed.append((relpath, mode))
        return True

    monkeypatch.setattr(agent_guest, 'install_guest_file_if_changed', fake_install)
    reconcile_guest_agent_credentials(
        cfg,
        '10.77.0.195',
        credentials=(entry,),
        public_keys={entry.id: 'ssh-ed25519 AAAATEST agent-test'},
        manager=FakeCommandManager(),
    )

    selector = next(item for item in installed if item[0].endswith('id_ed25519.pub'))
    assert selector[1] == '600'


def test_guest_file_reconciliation_checks_mode_as_well_as_content(monkeypatch) -> None:
    cfg = AgentVMConfig()
    observed: dict[str, object] = {}

    def fake_run_guest(cfg_arg, ip, *, script, **kwargs):
        del cfg_arg, ip, kwargs
        observed['check_script'] = script
        return SimpleNamespace(code=1)

    def fake_install(cfg_arg, ip, **kwargs):
        del cfg_arg, ip
        observed['install_mode'] = kwargs['mode']

    monkeypatch.setattr(guest_config, 'run_guest', fake_run_guest)
    monkeypatch.setattr(guest_config, 'install_guest_file', fake_install)

    changed = guest_config.install_guest_file_if_changed(
        cfg,
        '10.77.0.195',
        relpath='.local/share/aivm/test.pub',
        text='ssh-ed25519 AAAATEST\n',
        mode='600',
        manager=FakeCommandManager(),
        label='test selector',
    )

    assert changed
    assert 'stat -c %a' in str(observed['check_script'])
    assert '= 600' in str(observed['check_script'])
    assert observed['install_mode'] == '600'



@pytest.fixture
def guest_routing_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Exercise actual remote scripts in an isolated local guest home."""
    for tool in ('sh', 'git', 'sha256sum', 'stat'):
        if shutil.which(tool) is None:
            pytest.skip(f'guest routing script test requires {tool}')
    home = tmp_path / 'guest home'
    home.mkdir()
    cfg = AgentVMConfig()
    cfg.vm.name = 'aivm-2404'
    cfg.vm.user = 'agent'
    cfg.paths.ssh_identity_file = str(tmp_path / 'vm-login-key')
    # No real network, host Git config, or host home is involved. Use the
    # real command manager, but replace SSH with the remote shell locally.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith('GIT_')}
    env.update(HOME=str(home), GIT_CONFIG_GLOBAL=str(home / '.gitconfig'),
               GIT_CONFIG_NOSYSTEM='1', TMPDIR=str(tmp_path))
    real_run = subprocess.run
    commands: list[list[str]] = []
    results: list[str] = []

    def fake_ssh(cmd, **kwargs):
        assert cmd[0] == 'ssh', cmd
        assert '-A' not in cmd
        assert not any(str(part).startswith('ForwardAgent=') for part in cmd)
        commands.append(list(cmd))
        kwargs['env'] = env
        result = real_run(['sh', '-c', str(cmd[-1])], **kwargs)
        results.append(result.stdout or '')
        return result

    monkeypatch.setattr('aivm.commands.subprocess.run', fake_ssh)
    return cfg, home, commands, results


def _populate_routing_home(
    home: Path, entries: tuple[AgentCredentialEntry, ...],
) -> dict[str, str]:
    public_keys = {entry.id: 'ssh-ed25519 AAAATEST agent-test' for entry in entries}
    files = {
        '.ssh/config': 'Include ~/.ssh/aivm.d/*.conf\n',
        '.gitconfig': '[include]\n    path = ~/.config/aivm/gitconfig-agent-credentials\n',
        '.ssh/aivm.d/agent-credentials.conf': render_ssh_config(list(entries)),
        '.config/aivm/gitconfig-agent-credentials': render_git_config(list(entries)),
    }
    for entry in entries:
        files[agent_guest.guest_public_key_relpath(entry.id)] = public_keys[entry.id] + '\n'
    for name, text in files.items():
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o600)
    return public_keys


@pytest.mark.parametrize('count', [1, 2, 4])
def test_healthy_credential_routing_is_one_ssh(guest_routing_home, count: int) -> None:
    cfg, home, calls, replies = guest_routing_home
    first = _entry()
    entries = tuple(
        replace(first, repository=f'repo-{index}', id=agent_credential_id(
            first.vm_name, f'github.com/erotemic/repo-{index}', first.principal_id,
        )) for index in range(count)
    )
    public_keys = _populate_routing_home(home, entries)
    manager = CommandManager(yes=True)
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode)
              for path in home.rglob('*') if path.is_file()}
    reconcile_guest_agent_credentials(
        cfg, '10.77.0.195', credentials=entries, public_keys=public_keys,
        manager=manager,
    )
    assert len(calls) == 1
    assert replies == ['AIVM-GUEST-CHECKS-V1:' + ' ok' * (count + 4) + '\n']
    assert manager.mutation_generation == 0
    assert {path: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode)
            for path in home.rglob('*') if path.is_file()} == before


@pytest.mark.parametrize('drift, failing_index', [
    ('ssh-include', 0), ('git-include', 0), ('selector-mode', 1),
    ('selector-content', 1), ('ssh-config', 2), ('git-config', 3),
    ('stale-selector', 4),
])
def test_batched_drift_uses_existing_repair_path(
    guest_routing_home, drift: str, failing_index: int,
) -> None:
    cfg, home, calls, replies = guest_routing_home
    entry = _entry()
    public_keys = _populate_routing_home(home, (entry,))
    selector = home / agent_guest.guest_public_key_relpath(entry.id)
    stale = selector.parent.parent / 'stale-entry'
    if drift == 'ssh-include':
        # Git include is already present. A subshell in an if-condition can
        # accidentally ignore set -e and report the combined check healthy.
        (home / '.ssh/config').write_text('Host other\n    User git\n')
    elif drift == 'git-include':
        (home / '.gitconfig').write_text('[user]\n    name = Test\n')
    elif drift == 'selector-mode':
        selector.chmod(0o644)
    elif drift == 'selector-content':
        selector.write_text('wrong key\n')
    elif drift == 'ssh-config':
        (home / agent_guest._SSH_MANAGED).write_text('wrong config\n')
    elif drift == 'git-config':
        (home / agent_guest._GIT_MANAGED).write_text('# drifted but valid config\n')
    elif drift == 'stale-selector':
        stale.mkdir()
    manager = CommandManager(yes=True)
    reconcile_guest_agent_credentials(
        cfg, '10.77.0.195', credentials=(entry,), public_keys=public_keys,
        manager=manager,
    )
    expected = ['ok'] * 5
    expected[failing_index] = 'drift'
    assert replies[0] == 'AIVM-GUEST-CHECKS-V1: ' + ' '.join(expected) + '\n'
    assert manager.mutation_generation == 1
    # The original repair path reads every item in order and repairs only
    # the one that actually drifted. The next healthy pass batches again.
    assert len(calls) == 7
    assert selector.read_text() == public_keys[entry.id] + '\n'
    assert selector.stat().st_mode & 0o777 == 0o600
    assert not stale.exists()
    if drift == 'ssh-include':
        assert 'Host other' in (home / '.ssh/config').read_text()
    if drift == 'git-include':
        assert 'name = Test' in (home / '.gitconfig').read_text()
    calls.clear()
    replies.clear()
    reconcile_guest_agent_credentials(
        cfg, '10.77.0.195', credentials=(entry,), public_keys=public_keys,
        manager=manager,
    )
    assert len(calls) == 1
    assert replies == ['AIVM-GUEST-CHECKS-V1:' + ' ok' * 5 + '\n']
    assert manager.mutation_generation == 1


def test_batched_drift_does_not_bypass_repair_approval(
    guest_routing_home, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg, home, calls, _replies = guest_routing_home
    entry = _entry()
    public_keys = _populate_routing_home(home, (entry,))
    selector = home / agent_guest.guest_public_key_relpath(entry.id)
    selector.chmod(0o644)
    monkeypatch.setattr('aivm.commands.os.geteuid', lambda: 1000)
    monkeypatch.setattr('sys.stdin.isatty', lambda: True)
    prompts: list[str] = []

    def decline(prompt: str) -> str:
        prompts.append(prompt)
        return 'n'

    monkeypatch.setattr('builtins.input', decline)
    manager = CommandManager()
    with pytest.raises(UserDeclinedError):
        reconcile_guest_agent_credentials(
            cfg, '10.77.0.195', credentials=(entry,), public_keys=public_keys,
            manager=manager,
        )
    assert len(prompts) == 1
    assert selector.stat().st_mode & 0o777 == 0o644
    assert manager.mutation_generation == 0
    assert not any('mv "$tmp" "$target"' in cmd[-1] for cmd in calls)


@pytest.mark.parametrize('result', [
    CommandResult(255, 'AIVM-GUEST-CHECKS-V1:' + ' ok' * 5 + '\n', 'transport error'),
    CommandResult(0, '', ''),
    CommandResult(0, 'AIVM-GUEST-CHECKS-V1: ok drift\n', ''),
    CommandResult(0, 'AIVM-GUEST-CHECKS-V1: ok ok bogus ok ok\n', ''),
    CommandResult(0, ('AIVM-GUEST-CHECKS-V1:' + ' ok' * 5 + '\n') * 2, ''),
])
def test_bad_inspection_result_never_repairs(monkeypatch, result: CommandResult) -> None:
    calls: list[str] = []

    def fake_run_guest(*args, **kwargs):
        assert kwargs['role'] == 'read'
        calls.append(kwargs['script'])
        return result

    def no_repair(*args, **kwargs):
        pytest.fail('incomplete inspection must not enter repair path')

    monkeypatch.setattr(guest_config, 'run_guest', fake_run_guest)
    monkeypatch.setattr(agent_guest, 'ensure_guest_managed_includes', no_repair)
    monkeypatch.setattr(agent_guest, 'install_guest_file_if_changed', no_repair)
    monkeypatch.setattr(agent_guest, '_remove_stale_public_selectors', no_repair)
    entry = _entry()
    with pytest.raises(AIVMError, match='inspection'):
        reconcile_guest_agent_credentials(
            AgentVMConfig(), '10.77.0.195', credentials=(entry,),
            public_keys={entry.id: 'ssh-ed25519 AAAATEST agent-test'},
            manager=CommandManager(),
        )
    assert len(calls) == 1


def test_oversized_inspection_retains_serial_path(guest_routing_home, monkeypatch) -> None:
    cfg, home, calls, _replies = guest_routing_home
    entry = _entry()
    public_keys = _populate_routing_home(home, (entry,))
    monkeypatch.setattr(guest_config, '_MAX_BATCH_BYTES', 1)
    manager = CommandManager(yes=True)
    reconcile_guest_agent_credentials(
        cfg, '10.77.0.195', credentials=(entry,), public_keys=public_keys,
        manager=manager,
    )
    assert len(calls) == 5
    assert manager.mutation_generation == 0

def test_repository_preflight_exercises_managed_git_route(monkeypatch, tmp_path: Path) -> None:
    cfg = AgentVMConfig()
    cfg.vm.name = 'aivm-2404'
    entry = _entry()
    socket_path = tmp_path / 'agent.sock'
    observed: dict[str, object] = {}

    def fake_run_guest(cfg_arg, ip, *, script, forward_agent_socket, **kwargs):
        del cfg_arg, kwargs
        observed['ip'] = ip
        observed['script'] = script
        observed['socket'] = forward_agent_socket
        return SimpleNamespace(code=0, stdout='', stderr='')

    monkeypatch.setattr(agent_guest, 'run_guest', fake_run_guest)
    probe_repository_access(
        cfg,
        '10.77.0.195',
        socket_path=socket_path,
        credential=entry,
        manager=FakeCommandManager(),
    )

    assert observed['ip'] == '10.77.0.195'
    assert observed['socket'] == socket_path
    assert 'git ls-remote git@github.com:Erotemic/aivm.git HEAD' in str(
        observed['script']
    )


def test_repository_preflight_classifies_guest_network_failure(
    monkeypatch, tmp_path: Path
) -> None:
    cfg = AgentVMConfig()
    cfg.vm.name = 'aivm-2404'
    entry = _entry()

    monkeypatch.setattr(
        agent_guest,
        'run_guest',
        lambda *a, **k: SimpleNamespace(
            code=128,
            stdout='',
            stderr=(
                'ssh: connect to host github.com port 22: Connection refused\n'
                'fatal: Could not read from remote repository.\n'
            ),
        ),
    )

    with pytest.raises(RepositoryVerificationNetworkError) as exc_info:
        probe_repository_access(
            cfg,
            '10.77.0.195',
            socket_path=tmp_path / 'agent.sock',
            credential=entry,
            manager=FakeCommandManager(),
        )

    assert 'Connection refused' in str(exc_info.value)


def test_repository_preflight_keeps_auth_failure_hard(
    monkeypatch, tmp_path: Path
) -> None:
    cfg = AgentVMConfig()
    cfg.vm.name = 'aivm-2404'
    entry = _entry()

    monkeypatch.setattr(
        agent_guest,
        'run_guest',
        lambda *a, **k: SimpleNamespace(
            code=128,
            stdout='',
            stderr='git@github.com: Permission denied (publickey).',
        ),
    )

    with pytest.raises(AIVMError) as exc_info:
        probe_repository_access(
            cfg,
            '10.77.0.195',
            socket_path=tmp_path / 'agent.sock',
            credential=entry,
            manager=FakeCommandManager(),
        )

    assert not isinstance(exc_info.value, RepositoryVerificationNetworkError)
    assert 'Permission denied (publickey)' in str(exc_info.value)
