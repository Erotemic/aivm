"""First-run launcher previews must not initialize host or guest state."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from aivm.cli.vm_connect import VMCodeCLI, VMSSHCLI
from aivm.config import AgentVMConfig
from aivm.config_store import Store, inspect_store_for_preview, save_store
from aivm.errors import AIVMError


def _snapshot(root: Path) -> dict[str, bytes | None]:
    """Capture every path below the isolated test root, including lock files."""
    return {
        str(path.relative_to(root)): path.read_bytes() if path.is_file() else None
        for path in sorted(root.rglob('*'))
    }


def _forbid_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected(*args: Any, **kwargs: Any) -> None:
        raise AssertionError('dry-run attempted a host, guest, or config write')

    monkeypatch.setattr('aivm.cli.vm_connect.ensure_host_capability', unexpected)
    monkeypatch.setattr('aivm.cli.config.init.initialize_config_defaults', unexpected)
    monkeypatch.setattr('aivm.vm.create_ops.create_vm_from_defaults', unexpected)
    monkeypatch.setattr('aivm.commands.CommandManager.run', unexpected)
    monkeypatch.setattr('builtins.input', unexpected)


@pytest.mark.parametrize('command', [VMCodeCLI, VMSSHCLI], ids=['code', 'ssh'])
@pytest.mark.parametrize('yes', [False, True], ids=['prompt-mode', 'auto-approve'])
def test_fresh_implicit_bootstrap_preview_is_read_only(
    command: type[VMCodeCLI] | type[VMSSHCLI],
    yes: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Even store path selection must not mkdir on a fresh host."""
    root = tmp_path / 'isolated'
    root.mkdir()
    project = root / 'project'
    project.mkdir()
    monkeypatch.setenv('XDG_CONFIG_HOME', str(root / 'xdg-config'))
    monkeypatch.setenv('XDG_DATA_HOME', str(root / 'xdg-data'))
    monkeypatch.setenv('XDG_STATE_HOME', str(root / 'xdg-state'))
    monkeypatch.setenv('XDG_CACHE_HOME', str(root / 'xdg-cache'))
    monkeypatch.delenv('AIVM_MACHINE_STORE_ROOT', raising=False)
    # Avoid depending on host-wide libvirt/store installation in the test.
    monkeypatch.setattr('aivm.machine_store.DEFAULT_MACHINE_STORE_ROOT', root / 'shared')
    _forbid_effects(monkeypatch)
    before = _snapshot(root)

    result = command.main(argv=False, host_src=str(project), dry_run=True, yes=yes)

    assert result == 0
    out = capsys.readouterr().out
    assert 'DRYRUN:' in out
    assert 'would' in out
    assert 'prerequisites have not been verified' in out
    assert _snapshot(root) == before


@pytest.mark.parametrize('command', [VMCodeCLI, VMSSHCLI], ids=['code', 'ssh'])
@pytest.mark.parametrize('defaults_exist', [False, True], ids=['no-store', 'defaults-only'])
def test_explicit_store_first_vm_preview_is_read_only(
    command: type[VMCodeCLI] | type[VMSSHCLI],
    defaults_exist: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = tmp_path / 'project'
    project.mkdir()
    path = tmp_path / 'settings' / 'config.toml'
    if defaults_exist:
        config = AgentVMConfig()
        config.vm.name = 'saved-first-vm'
        save_store(Store(defaults=config), path)
        (path.parent / '.aivm-store.lock').unlink()
    _forbid_effects(monkeypatch)
    before = _snapshot(tmp_path)

    assert command.main(
        argv=False,
        host_src=str(project),
        config=str(path),
        dry_run=True,
        yes=True,
    ) == 0

    out = capsys.readouterr().out
    assert 'DRYRUN: no managed VM exists' in out
    assert ('saved-first-vm' in out) == defaults_exist
    assert ('initialize configuration' in out) != defaults_exist
    assert _snapshot(tmp_path) == before


def test_preview_refuses_recovery_of_incomplete_transaction(tmp_path: Path) -> None:
    path = tmp_path / 'config.toml'
    txn = tmp_path / '.aivm-store-transaction'
    txn.mkdir()
    (txn / 'metadata.json').write_text('{"write": []}', encoding='utf-8')
    before = _snapshot(tmp_path)
    with pytest.raises(AIVMError, match='unfinished transaction'):
        inspect_store_for_preview(path)
    assert _snapshot(tmp_path) == before
