"""An invalid config store must not disable the commands that explain it."""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
from pytest import CaptureFixture, MonkeyPatch

from aivm.config_store import (
    CredentialEntry,
    InvalidConfigError,
    Store,
    diagnose_config_document,
    load_store,
    save_store,
    save_store_split,
    upsert_vm,
)
from aivm.credentials.models import GitRepository
from aivm.credentials.validation import credential_id
from aivm.errors import AIVMError
from tests.helpers import make_cfg, run_cli


@pytest.fixture
def split_store(tmp_path: Path) -> Path:
    """A split store with a credential on ``vm-a`` and a healthy ``vm-b``."""
    store = Store()
    for name in ('vm-a', 'vm-b'):
        upsert_vm(store, make_cfg(tmp_path, **{'vm.name': name}))
    store.credentials.append(
        CredentialEntry(
            id=credential_id(
                'vm-a', GitRepository('github.com', 'Kitware', 'kwimage').canonical
            ),
            vm_name='vm-a',
            owner='Kitware',
            repository='kwimage',
            provider_key_title='title',
            key_fingerprint='SHA256:abc',
            state='active',
        )
    )
    store.active_vm = 'vm-a'
    root = tmp_path / 'store' / 'config.toml'
    save_store_split(store, root)
    return root


def _rename_in_place(root: Path, old: str, new: str) -> Path:
    fragment = root.parent / 'vms' / f'{old}.toml'
    text = fragment.read_text()
    assert f'name = "{old}"' in text
    fragment.write_text(text.replace(f'name = "{old}"', f'name = "{new}"', 1))
    return fragment


def _editor(tmp_path: Path, old: str, new: str) -> str:
    """Return an editor command that replaces ``old`` in the opened file."""
    script = tmp_path / 'editor.sh'
    script.write_text(f'#!/bin/sh\nsed -i {shlex.quote(f"s/{old}/{new}/")} "$1"\n')
    script.chmod(0o755)
    return str(script)


@pytest.fixture(params=['renamed', 'syntax'])
def broken(request: pytest.FixtureRequest, split_store: Path) -> Path:
    """The ``vm-a`` fragment, broken by a name change or a syntax error."""
    if request.param == 'renamed':
        return _rename_in_place(split_store, 'vm-a', 'vm-a-new')
    fragment = split_store.parent / 'vms' / 'vm-a.toml'
    fragment.write_text(fragment.read_text() + 'oops = [\n')
    return fragment


def test_strict_load_names_the_file(split_store: Path, broken: Path) -> None:
    with pytest.raises(InvalidConfigError, match=str(broken)) as info:
        load_store(split_store)
    # The CLI prints AIVMError without a traceback.
    assert isinstance(info.value, AIVMError)
    assert [item.path for item in info.value.problems] == [broken]
    # The suggested command has to open the broken file, not config.toml.
    assert '`aivm config edit vm vm-a`' in str(info.value)


@pytest.mark.parametrize(
    ('argv', 'code'),
    [
        (['config', 'paths'], 0),
        (['config', 'show'], 0),
        (['config', 'lint'], 2),
        (['status'], 2),
    ],
    ids=['paths', 'show', 'lint', 'status'],
)
def test_inspection_commands_survive(
    split_store: Path,
    broken: Path,
    capsys: CaptureFixture[str],
    argv: list[str],
    code: int,
) -> None:
    assert run_cli([*argv, '--config', str(split_store)]) == code
    captured = capsys.readouterr()
    assert str(broken) in captured.out + captured.err
    assert 'vm-b' in captured.out or argv[-1] == 'lint'


@pytest.mark.parametrize('target', [['vm'], ['vm-a'], ['vm', 'vm-a']])
def test_edit_opens_and_repairs_the_broken_fragment(
    tmp_path: Path, split_store: Path, target: list[str]
) -> None:
    _rename_in_place(split_store, 'vm-a', 'vm-a-new')
    editor = _editor(tmp_path, 'vm-a-new', 'vm-a')
    argv = ['config', 'edit', *target, '--config', str(split_store)]
    assert run_cli([*argv, '--editor', editor]) == 0
    assert {vm.name for vm in load_store(split_store).vms} == {'vm-a', 'vm-b'}


@pytest.mark.parametrize('command', [['config', 'edit', 'vm'], ['vm', 'edit']])
def test_edit_reports_a_name_change(
    tmp_path: Path,
    split_store: Path,
    capsys: CaptureFixture[str],
    command: list[str],
) -> None:
    """``vm-b`` has no credentials, so its renamed fragment still parses."""
    argv = [*command, 'vm-b', '--config', str(split_store)]
    editor = _editor(tmp_path, 'name = "vm-b"', 'name = "vm-c"')
    assert run_cli([*argv, '--editor', editor]) == 2
    err = capsys.readouterr().err
    assert "names VM 'vm-b' as 'vm-c'" in err
    assert 'aivm vm update' in err


def test_edit_can_revert_a_bad_edit(
    tmp_path: Path, split_store: Path, monkeypatch: MonkeyPatch
) -> None:
    before = split_store.read_bytes()
    monkeypatch.setattr('sys.stdin.isatty', lambda: True)
    monkeypatch.setattr('builtins.input', lambda prompt: 'r')
    editor = _editor(tmp_path, 'schema_version = .*', 'schema_version = [')
    argv = ['config', 'edit', '--config', str(split_store)]
    assert run_cli([*argv, '--editor', editor]) == 0
    assert split_store.read_bytes() == before


def test_partial_store_cannot_be_saved(split_store: Path, broken: Path) -> None:
    """Saving a view that omits a fragment would delete that fragment."""
    partial = diagnose_config_document(split_store).store
    assert [vm.name for vm in partial.vms] == ['vm-b']
    text = broken.read_text()
    for save in (save_store, save_store_split):
        with pytest.raises(AIVMError, match='incomplete view'):
            save(partial, split_store)
    assert broken.read_text() == text


def test_conflict_between_valid_files_is_reported(split_store: Path) -> None:
    _rename_in_place(split_store, 'vm-b', 'vm-a')
    problems = diagnose_config_document(split_store).problems
    assert any("duplicate VM definition for 'vm-a'" in str(p) for p in problems)


def test_broken_profile_does_not_block_paths_or_edit(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    from aivm.machine_store import machine_store_layout
    from aivm.profile_store import profile_store_path

    monkeypatch.setenv('AIVM_MACHINE_STORE_ROOT', str(tmp_path / 'machine'))
    root = machine_store_layout().config_path
    save_store_split(Store(store_kind='machine', schema_version=9), root)
    profile = profile_store_path()
    profile.parent.mkdir(parents=True, exist_ok=True)
    profile.write_text('oops = [\n')

    assert run_cli(['config', 'paths']) == 0
    assert str(profile) in capsys.readouterr().err
    editor = _editor(tmp_path, 'oops = .*', '')
    assert run_cli(['config', 'edit', 'profile', '--editor', editor]) == 0
