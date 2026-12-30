"""Editing a VM's name in its config file asks for a rename."""

from __future__ import annotations

from pathlib import Path

import pytest
from pytest import CaptureFixture, MonkeyPatch

from aivm.config_store import (
    InvalidConfigError,
    Store,
    load_store,
    save_store_split,
    upsert_vm,
)
from aivm.config_store.io import pending_vm_renames
from tests.helpers import FakeProc, command_recorder, make_cfg, run_cli


@pytest.fixture
def root(tmp_path: Path) -> Path:
    store = Store()
    upsert_vm(store, make_cfg(tmp_path, **{'vm.name': 'vm-a'}))
    path = tmp_path / 'store' / 'config.toml'
    save_store_split(store, path)
    return path


def _edit_names(root: Path, which: str) -> Path:
    """Rename vm-a to vm-new in the record, ``[vms.vm]``, or both."""
    fragment = root.parent / 'vms' / 'vm-a.toml'
    first, second = fragment.read_text().split('[vms.vm]')
    old, new = 'name = "vm-a"', 'name = "vm-new"'
    assert old in first and old in second
    if which != 'inner':
        first = first.replace(old, new)
    if which != 'record':
        second = second.replace(old, new)
    fragment.write_text(f'{first}[vms.vm]{second}')
    return fragment


def _answer(monkeypatch: MonkeyPatch, answer: str) -> list[str]:
    prompts: list[str] = []
    monkeypatch.setattr('sys.stdin.isatty', lambda: True)

    def ask(prompt: str = '') -> str:
        prompts.append(prompt)
        # Later prompts are ordinary command approvals.
        return answer if len(prompts) == 1 else 'y'

    monkeypatch.setattr('builtins.input', ask)
    return prompts


def _routes() -> dict[object, object]:
    return {
        ('virsh', 'domstate', 'vm-a'): FakeProc(0, 'shut off\n', ''),
        ('virsh', 'domstate', 'vm-new'): FakeProc(1, '', 'not found'),
        ('virsh', 'dumpxml', 'vm-new'): FakeProc(0, '<domain/>', ''),
    }


@pytest.fixture(autouse=True)
def _host_capability(monkeypatch: MonkeyPatch) -> None:
    """The recorder supplies virsh independently of the host PATH."""
    monkeypatch.setattr(
        'aivm.vm.domain.require_host_capability', lambda capability: None
    )


@pytest.mark.parametrize('which', ['record', 'inner', 'both'])
def test_update_renames_after_confirmation(
    root: Path, monkeypatch: MonkeyPatch, which: str
) -> None:
    _edit_names(root, which)
    prompts = _answer(monkeypatch, 'y')
    rec = command_recorder(monkeypatch, _routes(), default=FakeProc(0, '', ''))

    assert run_cli(['vm', 'update', '--config', str(root)]) == 0

    assert "Rename this VM to 'vm-new'" in prompts[0]
    assert ['virsh', 'domrename', 'vm-a', 'vm-new'] in rec.normalized
    assert [vm.name for vm in load_store(root).vms] == ['vm-new']
    # A leftover old name would read as a request to rename it back.
    assert pending_vm_renames(root) == []


@pytest.mark.parametrize('which', ['record', 'inner'])
def test_declining_restores_only_the_name(
    root: Path, monkeypatch: MonkeyPatch, which: str
) -> None:
    fragment = root.parent / 'vms' / 'vm-a.toml'
    before = '# keep me\n' + fragment.read_text()
    fragment.write_text(before)
    _edit_names(root, which)
    _answer(monkeypatch, 'n')

    argv = ['config', 'edit', 'vm-a', '--editor', 'true']
    assert run_cli([*argv, '--config', str(root)]) == 0

    assert fragment.read_text() == before


def test_editor_changing_both_names_is_asked_about(
    root: Path, tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    fragment = root.parent / 'vms' / 'vm-a.toml'
    before = fragment.read_text()
    script = tmp_path / 'edit.sh'
    script.write_text('#!/bin/sh\nsed -i s/vm-a/vm-new/ "$1"\n')
    script.chmod(0o755)
    prompts = _answer(monkeypatch, 'n')

    argv = ['config', 'edit', 'vm-a', '--editor', str(script)]
    assert run_cli([*argv, '--config', str(root)]) == 0

    assert "Rename this VM to 'vm-new'" in prompts[0]
    assert fragment.read_text() == before


@pytest.mark.parametrize('flag', ['--yes', '--dry_run'])
def test_rename_is_never_assumed(
    root: Path,
    monkeypatch: MonkeyPatch,
    capsys: CaptureFixture[str],
    flag: str,
) -> None:
    fragment = _edit_names(root, 'record')
    text = fragment.read_text()
    prompts = _answer(monkeypatch, 'y')
    rec = command_recorder(monkeypatch, _routes())
    code = run_cli(['vm', 'update', flag, '--config', str(root)])
    assert code == (0 if flag == '--dry_run' else 2)
    assert not prompts and not rec.normalized
    assert fragment.read_text() == text
    assert 'without confirmation' in capsys.readouterr().err


def test_other_commands_refuse_a_changed_record_name(root: Path) -> None:
    """Otherwise the existing VM looks absent and a second gets created."""
    _edit_names(root, 'record')
    with pytest.raises(InvalidConfigError, match='aivm vm update'):
        load_store(root)


def test_inner_name_alone_does_not_block_other_commands(root: Path) -> None:
    _edit_names(root, 'inner')
    assert [vm.name for vm in load_store(root).vms] == ['vm-a']
