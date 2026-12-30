"""Source inventory is evidence, not an authorization or mount-health check."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from aivm.attachments import health
from aivm.config_store import AttachmentEntry, Store, save_store
from aivm.fs_identity import directory_identity


def _pinned(path: Path) -> AttachmentEntry:
    path.mkdir()
    identity = directory_identity(path)
    return AttachmentEntry(
        host_path=str(path), vm_name='vm-health', mode='persistent',
        guest_dst=f'/workspace/{path.name}', tag=path.name,
        source_dev=identity.dev, source_ino=identity.ino,
    )


def test_persistent_observation_preserves_saved_identity(tmp_path: Path) -> None:
    path = tmp_path / 'project'
    att = _pinned(path)
    before = replace(att)
    assert health.inspect_attachment_source(att).health == 'pin-matches'
    original = path.rename(tmp_path / 'original')
    assert health.inspect_attachment_source(att).health == 'missing'
    path.mkdir()
    changed = health.inspect_attachment_source(att)
    assert changed.health == 'identity-changed'
    assert 'expected dev=' in changed.detail and 'found dev=' in changed.detail
    path.rmdir()
    path.symlink_to(original, target_is_directory=True)
    # Even a link to the approved inode is not the approved lexical path.
    assert health.inspect_attachment_source(att).health == 'invalid-path'
    assert att == before


def test_persistent_observation_rejects_intermediate_symlink(tmp_path: Path) -> None:
    parent = tmp_path / 'parent'
    parent.mkdir()
    att = _pinned(parent / 'project')
    moved = parent.rename(tmp_path / 'moved')
    parent.symlink_to(moved, target_is_directory=True)
    assert health.inspect_attachment_source(att).health == 'invalid-path'


def test_unverified_is_not_reported_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    att = _pinned(tmp_path / 'private')

    def denied(path: Path) -> None:
        raise PermissionError(f'cannot inspect {path}')

    monkeypatch.setattr(health, 'directory_identity', denied)
    result = health.inspect_attachment_source(att)
    assert result.health == 'unverified'
    assert 'cannot inspect' in result.detail
    assert health.inspect_attachment_source(replace(att, source_dev=0)).health == 'unpinned'
    assert health.inspect_attachment_source(replace(att, state='detaching')).health == 'not-checked'
    assert health.inspect_attachment_source(replace(att, mode='git')).health == 'not-checked'
    assert health.inspect_attachment_source(replace(att, host_path='')).health == 'invalid-path'


@pytest.mark.parametrize('mode', ['direct-virtiofs', 'shared-root'])
def test_unpinned_share_source_is_observed_without_approval(
    tmp_path: Path, mode: str,
) -> None:
    path = tmp_path / 'share'
    att = AttachmentEntry(host_path=str(path), vm_name='vm', mode=mode)
    assert health.inspect_attachment_source(att).health == 'missing'
    path.write_text('not a directory')
    assert health.inspect_attachment_source(att).health == 'invalid-path'
    path.unlink()
    path.mkdir()
    assert health.inspect_attachment_source(att).health == 'directory-present'


def test_list_and_status_share_source_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from aivm.cli.main import ListCLI
    from aivm.status import ProbeOutcome, render_global_status

    good = _pinned(tmp_path / 'good')
    gone = _pinned(tmp_path / 'gone')
    Path(gone.host_path).rmdir()
    pending = replace(_pinned(tmp_path / 'pending'), state='detaching')
    cfg_path = tmp_path / 'config.toml'
    save_store(Store(attachments=[good, gone, pending]), cfg_path)
    before = cfg_path.read_bytes()
    assert ListCLI.main(argv=False, section='folders', config=str(cfg_path)) == 0
    listing = capsys.readouterr().out
    monkeypatch.setattr('aivm.status.check_commands', lambda: ([], []))
    monkeypatch.setattr('aivm.status.probe_runtime_environment', lambda: ProbeOutcome(True, 'ok'))
    status = render_global_status(cfg_path)
    for output in [listing, status]:
        assert 'host-source observations only' in output
        assert 'host_source=pin-matches' in output
        assert 'host_source=missing' in output
        assert 'state=detaching' in output
        assert 'host_source=not-checked' in output
    assert cfg_path.read_bytes() == before
