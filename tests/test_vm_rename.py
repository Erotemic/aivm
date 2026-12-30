"""Coverage for renaming a managed VM across every artifact naming it."""

from __future__ import annotations

from pathlib import Path

import pytest
from pytest import MonkeyPatch

from aivm.config import AgentVMConfig
from aivm.config_store import CredentialEntry, Store, load_store, save_store
from aivm.credentials.models import GitRepository
from aivm.credentials.service import credential_id_for_grant
from aivm.credentials.validation import credential_id
from aivm.machine_store import machine_store_layout
from aivm.scoped_store import (
    StoreScope,
    persist_creator_vm,
    resolve_store_scope,
)
from aivm.services import load_cfg
from aivm.vm.rename import (
    VMRenameError,
    _renamed_store,
    rename_managed_vm,
    validate_vm_name,
)
from tests.helpers import FakeProc, activate_manager, command_recorder, run_cli


@pytest.fixture(autouse=True)
def _assume_domain_host_capability(monkeypatch: MonkeyPatch) -> None:
    """The command recorder supplies virsh independently of host PATH."""
    monkeypatch.setattr(
        'aivm.vm.domain.require_host_capability', lambda capability: None
    )


def _scope_and_cfg(cfg_path: Path) -> tuple[StoreScope, AgentVMConfig]:
    return resolve_store_scope(str(cfg_path)), load_cfg(str(cfg_path))


def _shutoff_routes(old: str, new: str) -> dict[object, object]:
    """Routes for a shut-off ``old`` and an absent ``new``."""
    return {
        ('virsh', 'domstate', old): FakeProc(0, 'shut off\n', ''),
        ('virsh', 'domstate', new): FakeProc(1, '', 'not found'),
        ('virsh', 'dominfo', old): FakeProc(0, 'Name: ' + old, ''),
        ('virsh', 'domrename', old, new): FakeProc(0, '', ''),
        ('virsh', 'dumpxml', new): FakeProc(0, '<domain/>', ''),
    }


@pytest.mark.parametrize(
    'name',
    [
        pytest.param('', id='empty'),
        pytest.param('-leading-hyphen', id='leading_hyphen'),
        pytest.param('has space', id='space'),
        pytest.param('has/slash', id='slash'),
        pytest.param('x' * 64, id='too_long'),
    ],
)
def test_invalid_new_names_are_refused(name: str) -> None:
    """The name becomes a path component and a unit suffix; keep it safe."""
    with pytest.raises(VMRenameError):
        validate_vm_name(name)


def test_rename_repoints_every_store_record(
    tmp_path: Path, monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    """A rename must move VM, attachment, and principal references together.

    A record left naming the old VM is orphaned: nothing resolves it, and the
    VM it belongs to no longer exists under that name.
    """
    activate_manager(monkeypatch, yes=True)
    rec = command_recorder(
        monkeypatch,
        _shutoff_routes('test-vm', 'renamed-vm'),
        default=FakeProc(0, '', ''),
    )
    scope, cfg = _scope_and_cfg(cfg_path)

    rename_managed_vm(scope, cfg, cfg_path, 'renamed-vm')

    reg = load_store(cfg_path)
    assert [item.name for item in reg.vms] == ['renamed-vm']
    assert all(item.vm_name == 'renamed-vm' for item in reg.attachments)
    assert all(item.vm_name == 'renamed-vm' for item in reg.principals)
    assert all(item.vm_name == 'renamed-vm' for item in reg.credentials)
    assert 'domrename test-vm renamed-vm' in ' '.join(
        ' '.join(cmd) for cmd in rec.normalized
    )


def test_rename_refuses_a_running_vm(
    tmp_path: Path, monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    """Moving the disk and redefining the domain both need a shut-off VM."""
    activate_manager(monkeypatch, yes=True)
    command_recorder(
        monkeypatch,
        {
            ('virsh', 'domstate', 'test-vm'): FakeProc(0, 'running\n', ''),
        },
        default=FakeProc(0, '', ''),
    )
    scope, cfg = _scope_and_cfg(cfg_path)

    with pytest.raises(VMRenameError, match='is running'):
        rename_managed_vm(scope, cfg, cfg_path, 'renamed-vm')

    # Refusal happens before the first move, so the store is untouched.
    assert [item.name for item in load_store(cfg_path).vms] == ['test-vm']


def test_rename_refuses_when_the_target_name_is_taken(
    tmp_path: Path, monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    """Two VMs sharing a name would make the store ambiguous."""
    activate_manager(monkeypatch, yes=True)
    command_recorder(
        monkeypatch,
        _shutoff_routes('test-vm', 'other-vm'),
        default=FakeProc(0, '', ''),
    )
    scope, cfg = _scope_and_cfg(cfg_path)
    reg = load_store(cfg_path)
    from dataclasses import replace as dc_replace

    from aivm.config_store import save_store

    save_store(
        dc_replace(
            reg, vms=[*reg.vms, dc_replace(reg.vms[0], name='other-vm')]
        ),
        cfg_path,
        reason='second VM for collision test',
    )
    _scope, cfg = _scope_and_cfg(cfg_path)

    with pytest.raises(VMRenameError, match='already has a VM named'):
        rename_managed_vm(scope, cfg, cfg_path, 'other-vm')


def test_rename_moves_the_storage_tree(
    tmp_path: Path, monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    """The disk lives under a directory named for the VM."""
    activate_manager(monkeypatch, yes=True)
    rec = command_recorder(
        monkeypatch,
        _shutoff_routes('test-vm', 'renamed-vm'),
        default=FakeProc(0, '', ''),
    )
    scope, cfg = _scope_and_cfg(cfg_path)
    base = Path(cfg.paths.base_dir) / 'test-vm'
    (base / 'images').mkdir(parents=True, exist_ok=True)
    (base / 'images' / 'test-vm.qcow2').write_text('disk')

    rename_managed_vm(scope, cfg, cfg_path, 'renamed-vm')

    images = base / 'images'
    moves = [cmd[-2:] for cmd in rec.normalized if cmd and cmd[0] == 'mv']
    # The domain XML is repointed at the new disk filename, so the file has
    # to be renamed as well as its directory.
    assert moves == [
        [str(images / 'test-vm.qcow2'), str(images / 'renamed-vm.qcow2')],
        [str(base), str(base.with_name('renamed-vm'))],
    ]


def _github_credential(vm_name: str, principal_id: str = '') -> CredentialEntry:
    repo = GitRepository('github.com', 'Kitware', 'kwimage')
    return CredentialEntry(
        id=credential_id(vm_name, repo.canonical, principal_id),
        vm_name=vm_name,
        principal_id=principal_id,
        owner='Kitware',
        repository='kwimage',
        provider_key_title='title',
        key_fingerprint='SHA256:abc',
        state='active',
    )


def test_rename_keeps_credential_ids(
    monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    """The guest refers to its keys by credential id."""
    activate_manager(monkeypatch, yes=True)
    command_recorder(
        monkeypatch,
        _shutoff_routes('test-vm', 'renamed-vm'),
        default=FakeProc(0, '', ''),
    )
    reg = load_store(cfg_path)
    entry = _github_credential('test-vm')
    reg.credentials.append(entry)
    save_store(reg, cfg_path)
    scope, cfg = _scope_and_cfg(cfg_path)

    rename_managed_vm(scope, cfg, cfg_path, 'renamed-vm')

    renamed = load_store(cfg_path)
    assert [(c.vm_name, c.id) for c in renamed.credentials] == [
        ('renamed-vm', entry.id)
    ]
    # Older builds must ask for an upgrade, not report a corrupt store.
    assert renamed.schema_version == 15

    # Granting the repository again finds the kept record, and a new VM that
    # reuses the old name does not get the same id.
    repo = GitRepository('github.com', 'Kitware', 'kwimage')
    grant_id = credential_id_for_grant
    assert grant_id(renamed, 'renamed-vm', repo, '') == entry.id
    assert grant_id(renamed, 'test-vm', repo, '') != entry.id


def test_rename_reports_every_problem_before_asking(
    monkeypatch: MonkeyPatch,
    cfg_path: Path,
) -> None:
    routes = dict(_shutoff_routes('test-vm', 'renamed-vm'))
    routes[('virsh', 'domstate', 'test-vm')] = FakeProc(0, 'running\n', '')
    routes[('virsh', 'domstate', 'renamed-vm')] = FakeProc(0, 'shut off\n', '')
    rec = command_recorder(monkeypatch, routes, default=FakeProc(0, '', ''))
    reg = load_store(cfg_path)
    reg.credentials.append(_github_credential('test-vm', 'someone-else'))
    save_store(reg, cfg_path)

    def no_prompt(*args: object) -> str:
        raise AssertionError('must not ask about a rename that cannot run')

    monkeypatch.setattr('builtins.input', no_prompt)
    with pytest.raises(VMRenameError) as info:
        run_cli(
            ['vm', 'rename', 'renamed-vm', '--vm', 'test-vm',
             '--config', str(cfg_path)]
        )  # fmt: skip

    message = str(info.value)
    assert 'is running' in message
    assert "domain named 'renamed-vm' already exists" in message
    assert 'Other users of this VM have repository credentials' in message
    assert not [c for c in rec.normalized if c[0] == 'mv' or 'domrename' in c]


def test_failed_redefinition_restores_the_domain_name(
    monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    activate_manager(monkeypatch, yes=True)
    scope, cfg = _scope_and_cfg(cfg_path)
    base = Path(cfg.paths.base_dir) / 'test-vm'
    xml = (
        f'<domain><devices><disk><source file="{base}/images/test-vm.qcow2"/>'
        '</disk></devices></domain>'
    )
    renamed: list[bool] = []

    def domstate(*args: object, **kwargs: object) -> FakeProc:
        return FakeProc(0, 'shut off\n', '') if renamed else FakeProc(1, '', '')

    def domrename(*args: object, **kwargs: object) -> FakeProc:
        renamed.append(True)
        return FakeProc(0, '', '')

    routes = dict(_shutoff_routes('test-vm', 'renamed-vm'))
    routes[('virsh', 'domstate', 'renamed-vm')] = domstate
    routes[('virsh', 'domrename', 'test-vm', 'renamed-vm')] = domrename
    routes[('virsh', 'dumpxml', 'renamed-vm')] = FakeProc(0, xml, '')
    routes[('virsh', 'define')] = FakeProc(1, '', 'define failed')
    rec = command_recorder(monkeypatch, routes, default=FakeProc(0, '', ''))

    with pytest.raises(Exception, match='define'):
        rename_managed_vm(scope, cfg, cfg_path, 'renamed-vm')

    assert any(
        cmd[-3:] == ['domrename', 'renamed-vm', 'test-vm']
        for cmd in rec.normalized
    )


def test_domain_xml_storage_paths_follow_the_rename(
    tmp_path: Path, monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    """Both the directory and the disk filename carry the VM name.

    Repointing only the directory leaves the domain pointed at
    ``.../renamed-vm/images/test-vm.qcow2``, which no longer exists.
    """
    activate_manager(monkeypatch, yes=True)
    scope, cfg = _scope_and_cfg(cfg_path)
    base = Path(cfg.paths.base_dir) / 'test-vm'
    xml = (
        '<domain>'
        '<devices>'
        f'<disk><source file="{base}/images/test-vm.qcow2"/></disk>'
        f'<filesystem><source dir="{base}/shared-root"/></filesystem>'
        '</devices>'
        '</domain>'
    )
    routes = dict(_shutoff_routes('test-vm', 'renamed-vm'))
    routes[('virsh', 'dumpxml', 'renamed-vm')] = FakeProc(0, xml, '')
    defined: list[str] = []

    def define(cmd: list[str], **kwargs: object) -> FakeProc:
        # Read now: the file is removed once virsh has consumed it.
        defined.append(Path(cmd[-1]).read_text(encoding='utf-8'))
        return FakeProc(0, '', '')

    routes[('virsh', 'define')] = define
    command_recorder(monkeypatch, routes, default=FakeProc(0, '', ''))

    rename_managed_vm(scope, cfg, cfg_path, 'renamed-vm')

    [written] = defined
    assert 'renamed-vm/images/renamed-vm.qcow2' in written
    assert 'renamed-vm/shared-root' in written
    assert 'test-vm' not in written


def test_a_failed_domain_step_restores_the_moved_artifacts(
    tmp_path: Path, monkeypatch: MonkeyPatch, cfg_path: Path
) -> None:
    """The store is written last, so a mid-rename failure must be undone.

    Leaving storage at the new name while the store still says the old one
    would make the VM unresolvable from either direction.
    """
    activate_manager(monkeypatch, yes=True)
    routes = dict(_shutoff_routes('test-vm', 'renamed-vm'))
    routes[('virsh', 'dumpxml', 'renamed-vm')] = FakeProc(
        1, '', 'dumpxml failed'
    )
    rec = command_recorder(monkeypatch, routes, default=FakeProc(0, '', ''))
    scope, cfg = _scope_and_cfg(cfg_path)
    base = Path(cfg.paths.base_dir) / 'test-vm'
    (base / 'images').mkdir(parents=True, exist_ok=True)

    with pytest.raises(Exception):
        rename_managed_vm(scope, cfg, cfg_path, 'renamed-vm')

    moves = [cmd for cmd in rec.normalized if cmd and cmd[0] == 'mv']
    forward = [c for c in moves if c[-1].endswith('renamed-vm')]
    backward = [c for c in moves if c[-1].endswith('test-vm')]
    assert forward and backward, 'each completed move must be reversed'
    assert [item.name for item in load_store(cfg_path).vms] == ['test-vm']


def test_dry_run_inspects_but_changes_nothing(
    monkeypatch: MonkeyPatch,
    cfg_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rec = command_recorder(
        monkeypatch,
        _shutoff_routes('test-vm', 'renamed-vm'),
        default=FakeProc(0, '', ''),
    )
    before = cfg_path.read_text()

    argv = ['vm', 'rename', 'renamed-vm', '--vm', 'test-vm', '--dry_run']
    assert run_cli([*argv, '--config', str(cfg_path)]) == 0

    assert 'DRYRUN: rename VM test-vm -> renamed-vm' in capsys.readouterr().out
    assert cfg_path.read_text() == before
    changes = {'mv', 'umount', 'rm', 'domrename', 'define', 'systemctl'}
    assert not [cmd for cmd in rec.normalized if changes & set(cmd)]


def test_a_renamed_vm_keeps_one_principal_per_user(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    """Principal ids are seeded from the VM name but outlive it."""
    monkeypatch.setenv('AIVM_MACHINE_STORE_ROOT', str(tmp_path / 'machine'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'config'))
    root = machine_store_layout().config_path
    scope = resolve_store_scope(str(root))
    assert scope.is_machine
    cfg = AgentVMConfig()
    cfg.vm.name = 'old'
    reg = Store(store_kind='machine')
    original, _ = persist_creator_vm(
        scope, reg, cfg, set_active=True, reason='create'
    )

    renamed = _renamed_store(load_store(root), 'old', 'new')
    cfg.vm.name = 'new'
    kept, _ = persist_creator_vm(
        scope, renamed, cfg, set_active=True, reason='vm up'
    )
    assert kept.id == original.id

    # A new VM given the old name seeds the same id. It must not replace the
    # renamed VM's record.
    cfg.vm.name = 'old'
    persist_creator_vm(
        scope, renamed, cfg, set_active=False, reason='create another'
    )
    principals = load_store(root).principals
    assert sorted(item.vm_name for item in principals) == ['new', 'old']
