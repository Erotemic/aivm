"""Config inspection must never initialize or repair a persisted store."""

from __future__ import annotations

from pathlib import Path

import pytest

from aivm.cli.config.show import ConfigShowCLI
from aivm.config import AgentVMConfig
from aivm.config_store import Store, render_store_toml
from aivm.errors import AIVMError
from aivm.scoped_store import fresh_implicit_machine_store_choice_required


def test_missing_explicit_store_does_not_create_parent_or_lock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / 'uninitialized' / 'config.toml'

    assert ConfigShowCLI.main(argv=False, config=str(path)) == 2

    assert not path.parent.exists()
    output = capsys.readouterr()
    assert not output.out
    assert str(path) in output.err
    assert f'aivm config init --config {path}' in output.err


def test_missing_implicit_store_keeps_first_run_choice_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    shared = tmp_path / 'shared-machine'
    monkeypatch.delenv('AIVM_MACHINE_STORE_ROOT', raising=False)
    monkeypatch.setattr('aivm.machine_store.DEFAULT_MACHINE_STORE_ROOT', shared)
    assert fresh_implicit_machine_store_choice_required()

    assert ConfigShowCLI.main(argv=False) == 2

    assert not shared.exists()
    assert fresh_implicit_machine_store_choice_required()
    assert 'not initialized' in capsys.readouterr().err


def test_show_existing_legacy_document_does_not_create_lock(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parent = tmp_path / 'existing'
    parent.mkdir()
    path = parent / 'config.toml'
    source = render_store_toml(Store())
    path.write_text(source, encoding='utf-8')
    before = set(parent.iterdir())
    monkeypatch.setattr(
        'aivm.cli.config.show.highlight_code',
        lambda text, *, lexer_name: text,
    )

    assert ConfigShowCLI.main(argv=False, config=str(path)) == 0

    assert source in capsys.readouterr().out
    assert path.read_text(encoding='utf-8') == source
    assert set(parent.iterdir()) == before


def test_show_existing_split_fragments_without_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parent = tmp_path / 'split'
    parent.mkdir()
    path = parent / 'config.toml'
    defaults = parent / 'defaults.toml'
    defaults.write_text('schema_version = 9\nstore_kind = "machine"\n')
    monkeypatch.setattr(
        'aivm.cli.config.show.highlight_code',
        lambda text, *, lexer_name: text,
    )

    assert ConfigShowCLI.main(argv=False, config=str(path)) == 0

    assert 'store_kind = "machine"' in capsys.readouterr().out
    assert not path.exists()
    assert sorted(p.name for p in parent.iterdir()) == ['defaults.toml']


def test_show_refuses_to_recover_interrupted_transaction(
    tmp_path: Path,
) -> None:
    parent = tmp_path / 'config'
    parent.mkdir()
    path = parent / 'config.toml'
    path.write_text(render_store_toml(Store()), encoding='utf-8')
    transaction = parent / '.aivm-store-transaction'
    transaction.mkdir()

    with pytest.raises(AIVMError, match='unfinished transaction'):
        ConfigShowCLI.main(argv=False, config=str(path))

    assert transaction.is_dir()
    assert not (parent / '.aivm-store.lock').exists()


def test_resolved_show_does_not_request_persistence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / 'config.toml'
    path.write_text(render_store_toml(Store()), encoding='utf-8')
    before = set(tmp_path.iterdir())

    def load_for_display(
        config_opt: str | None,
        *,
        vm_opt: str,
        host_src: Path,
        persist_runtime_defaults: bool,
    ) -> tuple[AgentVMConfig, Path]:
        assert config_opt == str(path)
        assert not persist_runtime_defaults
        return AgentVMConfig(), path

    monkeypatch.setattr(
        'aivm.cli.config.show.load_cfg_with_path', load_for_display
    )

    assert ConfigShowCLI.main(
        argv=False, config=str(path), resolved=True
    ) == 0
    assert '# Store:' in capsys.readouterr().out
    assert set(tmp_path.iterdir()) == before
