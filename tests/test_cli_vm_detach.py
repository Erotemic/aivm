"""Tests for explicit vm detach behavior."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

import pytest
from pytest import MonkeyPatch

from aivm.cli.vm_attach import VMDetachCLI
from aivm.config_store import (
    AttachmentEntry,
    Store,
    find_attachment_for_vm,
    load_store,
    save_store,
    upsert_vm,
)
from aivm.errors import AIVMError
from aivm.status import ProbeOutcome
from aivm.vm.share import AttachmentMode
from tests.helpers import (
    make_cfg,
    patch_ns,
    records,
    resolved_test_context,
    returns,
    run_cli,
)


def _forbidden(message: str) -> Callable[..., Any]:
    """Build a stub that fails the test if it is ever called."""

    def _stub(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise AssertionError(message)

    return _stub


def _record_remove(
    store: Store, saved: list[Path]
) -> Callable[[Any, Path, AttachmentEntry], bool]:
    """Remove the exact record from the in-memory store and record its path."""

    def _stub(cfg: Any, path: Path, attachment: AttachmentEntry) -> bool:
        del cfg
        saved.append(path)
        store.attachments.remove(attachment)
        return True

    return _stub


def test_vm_detach_shared_removes_store_and_detaches_mapping(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg = make_cfg(None, **{'vm.name': 'vm-shared'})
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'proj'
    host_src.mkdir()

    store = Store()
    store.attachments.append(
        AttachmentEntry(
            host_path=str(host_src.resolve()),
            vm_name=cfg.vm.name,
            mode=AttachmentMode.DIRECT_VIRTIOFS,
            guest_dst='/workspace/proj',
            tag='hostcode-proj',
        )
    )

    detached: list[Any] = []
    saved: list[Path] = []
    patch_ns(
        monkeypatch,
        'aivm.cli.vm_attach',
        {
            'resolve_context_for_code': returns(
                (resolved_test_context(cfg), cfg_path)
            ),
            'load_store': returns(store),
            'probe_vm_state': returns((ProbeOutcome(True, 'running'), True)),
            'detach_vm_share': records(detached, True),
            '_remove_attachment_record': _record_remove(store, saved),
        },
    )

    rc = VMDetachCLI.main(
        argv=False,
        config=str(cfg_path),
        host_src=str(host_src),
        yes=True,
    )
    assert rc == 0
    assert len(detached) == 1
    assert saved == [cfg_path]
    assert find_attachment_for_vm(store, host_src, cfg.vm.name) is None


def test_vm_detach_git_only_updates_store(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg = make_cfg(None, **{'vm.name': 'vm-git'})
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'repo'
    host_src.mkdir()

    store = Store()
    store.attachments.append(
        AttachmentEntry(
            host_path=str(host_src.resolve()),
            vm_name=cfg.vm.name,
            mode=AttachmentMode.GIT,
            guest_dst='/workspace/repo',
            tag='',
        )
    )

    saved: list[Path] = []
    patch_ns(
        monkeypatch,
        'aivm.cli.vm_attach',
        {
            'resolve_context_for_code': returns(
                (resolved_test_context(cfg), cfg_path)
            ),
            'load_store': returns(store),
            'probe_vm_state': returns((ProbeOutcome(False, 'shut off'), True)),
            'detach_vm_share': _forbidden(
                'detach_vm_share should not be called for git mode'
            ),
            '_remove_attachment_record': _record_remove(store, saved),
        },
    )

    rc = VMDetachCLI.main(
        argv=False,
        config=str(cfg_path),
        host_src=str(host_src),
        yes=True,
    )
    assert rc == 0
    assert saved == [cfg_path]
    assert find_attachment_for_vm(store, host_src, cfg.vm.name) is None


def test_vm_detach_shared_root_unbinds_guest_and_host(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    cfg = make_cfg(None, **{'vm.name': 'vm-shared-root'})
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'proj'
    host_src.mkdir()

    store = Store()
    store.attachments.append(
        AttachmentEntry(
            host_path=str(host_src.resolve()),
            vm_name=cfg.vm.name,
            mode=AttachmentMode.SHARED_ROOT,
            guest_dst='/workspace/proj',
            tag='hostcode-proj',
        )
    )

    guest_detaches: list[Any] = []
    host_detaches: list[Any] = []
    saved: list[Path] = []
    patch_ns(
        monkeypatch,
        'aivm.cli.vm_attach',
        {
            'resolve_context_for_code': returns(
                (resolved_test_context(cfg), cfg_path)
            ),
            'load_store': returns(store),
            'probe_vm_state': returns((ProbeOutcome(True, 'running'), True)),
            '_resolve_ip_for_ssh_ops': returns('10.77.0.42'),
            '_detach_shared_root_guest_bind': records(guest_detaches),
            '_detach_shared_root_host_bind': records(host_detaches),
            'detach_vm_share': _forbidden(
                'detach_vm_share should not be called for shared-root mode'
            ),
            '_remove_attachment_record': _record_remove(store, saved),
        },
    )

    rc = VMDetachCLI.main(
        argv=False,
        config=str(cfg_path),
        host_src=str(host_src),
        yes=True,
    )
    assert rc == 0
    assert len(guest_detaches) == 1
    assert len(host_detaches) == 1


@pytest.mark.parametrize('unrelated_state', [None, 'active', 'detaching'])
def test_vm_detach_persistent_prunes_host_and_guest_before_record_removal(
    monkeypatch: MonkeyPatch, tmp_path: Path, unrelated_state: str | None,
) -> None:
    from aivm.config_store import save_store

    cfg = make_cfg(None, **{'vm.name': 'vm-persistent-detach'})
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'proj'
    host_src.mkdir()
    reg = Store()
    reg.attachments.append(
        AttachmentEntry(
            host_path=str(host_src.resolve()),
            vm_name=cfg.vm.name,
            mode='persistent',
            access='ro',
            guest_dst='/workspace/proj',
            tag='hostcode-proj',
        )
    )
    if unrelated_state is not None:
        # Model the reported failure: the selected source was moved and an
        # unrelated persistent export has an unavailable source (or its own
        # interrupted detach). Neither should block the selected retry.
        reg.attachments[0].state = 'detaching'
        reg.attachments.append(AttachmentEntry(
            host_path=str(tmp_path / 'unavailable'),
            vm_name=cfg.vm.name,
            mode='persistent', guest_dst='/workspace/unavailable',
            tag='hostcode-unavailable', state=unrelated_state,
            source_dev=1, source_ino=1,
        ))
    save_store(reg, cfg_path)
    if unrelated_state is not None:
        moved = tmp_path / 'moved'
        host_src.rename(moved)
        host_src.symlink_to(moved, target_is_directory=True)

    syncs: list[Any] = []
    replay_syncs: list[Any] = []
    host_replays: list[Any] = []
    guest_replays: list[Any] = []
    artifact_cleanups: list[Any] = []
    replay_order: list[str] = []

    def record_guest_replay(*args: Any, **kwargs: Any) -> None:
        assert kwargs['only_guest_dst'] == '/workspace/proj'
        guest_replays.append((args, kwargs))
        replay_order.append('guest')

    def record_host_replay(*args: Any, **kwargs: Any) -> None:
        assert kwargs['only_guest_dst'] == '/workspace/proj'
        host_replays.append((args, kwargs))
        replay_order.append('host')

    patch_ns(
        monkeypatch,
        'aivm.cli.vm_attach',
        {
            'resolve_context_for_code': returns(
                (resolved_test_context(cfg), cfg_path)
            ),
            'probe_vm_state': returns(
                (
                    ProbeOutcome(True, 'vm-persistent-detach state=running'),
                    True,
                )
            ),
            '_resolve_ip_for_ssh_ops': returns('10.0.0.11'),
            '_detach_shared_root_host_bind': _forbidden(
                'persistent detach should not tear down host bind'
            ),
            '_detach_shared_root_guest_bind': _forbidden(
                'persistent detach should use replay reconcile instead'
            ),
            '_sync_persistent_attachment_manifest_on_host': records(
                syncs, cfg_path
            ),
            # The root-owned replay manifest sync escalates for real; the
            # seam is the subject of test_persistent_host.py.
            '_sync_persistent_host_replay_manifest': records(
                replay_syncs, cfg_path
            ),
            '_reconcile_persistent_attachments_in_guest': record_guest_replay,
            '_reconcile_persistent_host_binds': record_host_replay,
            '_cleanup_persistent_host_replay_artifacts': records(
                artifact_cleanups, True
            ),
        },
    )

    rc = VMDetachCLI.main(
        argv=False,
        config=str(cfg_path),
        host_src=str(host_src),
        yes=True,
    )

    assert rc == 0
    assert len(syncs) == 2
    assert len(replay_syncs) == (1 if unrelated_state is None else 2)
    assert len(host_replays) == 1
    assert len(guest_replays) == 1
    assert replay_order == ['guest', 'host']
    assert guest_replays[0][1]['reconcile_host'] is False
    assert len(artifact_cleanups) == (1 if unrelated_state is None else 0)
    remaining = load_store(cfg_path)
    assert find_attachment_for_vm(remaining, host_src, cfg.vm.name) is None
    if unrelated_state is None:
        assert not remaining.attachments
    else:
        assert len(remaining.attachments) == 1
        assert remaining.attachments[0] == reg.attachments[1]


def test_persistent_detach_retains_detaching_record_when_host_prune_fails(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    from aivm.config_store import save_store

    cfg = make_cfg(None, **{'vm.name': 'vm-persistent-failure'})
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'proj'
    host_src.mkdir()
    save_store(
        Store(
            attachments=[
                AttachmentEntry(
                    host_path=str(host_src.resolve()),
                    vm_name=cfg.vm.name,
                    mode='persistent',
                    guest_dst='/workspace/proj',
                    tag='hostcode-proj',
                )
            ]
        ),
        cfg_path,
    )
    patch_ns(
        monkeypatch,
        'aivm.cli.vm_attach',
        {
            'resolve_context_for_code': returns(
                (resolved_test_context(cfg), cfg_path)
            ),
            'probe_vm_state': returns((ProbeOutcome(False, 'shut off'), True)),
            '_sync_persistent_attachment_manifest_on_host': records(
                [], cfg_path
            ),
            '_sync_persistent_host_replay_manifest': records([], cfg_path),
            '_reconcile_persistent_host_binds': lambda *a, **k: (
                _ for _ in ()
            ).throw(RuntimeError('simulated busy host bind')),
        },
    )

    rc = VMDetachCLI.main(
        argv=False,
        config=str(cfg_path),
        host_src=str(host_src),
        yes=True,
    )
    assert rc == 2
    retained = find_attachment_for_vm(
        load_store(cfg_path), host_src, cfg.vm.name
    )
    assert retained is not None
    assert retained.state == 'detaching'


def test_detach_matches_deleted_source_lexically(
    monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    from aivm.config_store import save_store

    cfg = make_cfg(None, **{'vm.name': 'vm-missing-source'})
    cfg_path = tmp_path / 'config.toml'
    host_src = tmp_path / 'gone'
    save_store(
        Store(
            attachments=[
                AttachmentEntry(
                    host_path=str(host_src),
                    vm_name=cfg.vm.name,
                    mode='git',
                    guest_dst='/workspace/gone',
                )
            ]
        ),
        cfg_path,
    )
    patch_ns(
        monkeypatch,
        'aivm.cli.vm_attach',
        {
            'resolve_context_for_code': returns(
                (resolved_test_context(cfg), cfg_path)
            ),
            'probe_vm_state': returns((ProbeOutcome(False, 'shut off'), True)),
        },
    )
    rc = VMDetachCLI.main(
        argv=False,
        config=str(cfg_path),
        host_src=str(host_src),
        yes=True,
    )
    assert rc == 0
    assert (
        find_attachment_for_vm(load_store(cfg_path), host_src, cfg.vm.name)
        is None
    )


@pytest.fixture
def missing_folder_store(monkeypatch: MonkeyPatch, tmp_path: Path) -> Path:
    """One present and one missing folder, on a shut-off VM."""
    cfg = make_cfg(None, **{'vm.name': 'vm-missing'})
    cfg_path = tmp_path / 'config.toml'
    (tmp_path / 'here').mkdir()
    store = Store()
    upsert_vm(store, cfg)
    store.attachments = [
        AttachmentEntry(
            host_path=str(tmp_path / name),
            vm_name='vm-missing',
            mode='direct-virtiofs',
        )
        for name in ('here', 'gone')
    ]
    save_store(store, cfg_path)
    # The live VM is the boundary; everything else runs for real.
    patch_ns(
        monkeypatch,
        'aivm.cli.vm_attach',
        {'probe_vm_state': returns((ProbeOutcome(False, 'shut off'), False))},
    )
    monkeypatch.setattr('sys.stdin.isatty', lambda: True, raising=False)
    return cfg_path


def _attached_names(cfg_path: Path) -> list[str]:
    return [Path(a.host_path).name for a in load_store(cfg_path).attachments]


@pytest.mark.parametrize(
    ('answer', 'code', 'left'),
    [
        pytest.param('y', 0, ['here'], id='accepted'),
        pytest.param('', 1, ['gone', 'here'], id='declined'),
    ],
)
def test_detach_missing_asks_even_with_yes(
    missing_folder_store: Path,
    monkeypatch: MonkeyPatch,
    answer: str,
    code: int,
    left: list[str],
) -> None:
    asked: list[str] = []

    def reply(prompt: str = '') -> str:
        asked.append(prompt)
        return answer

    monkeypatch.setattr('builtins.input', reply)
    argv = ['detach', '--missing', '--yes', '--config']
    assert run_cli([*argv, str(missing_folder_store)]) == code
    assert len(asked) == 1
    assert _attached_names(missing_folder_store) == left


def test_detach_missing_keeps_a_folder_that_came_back(
    missing_folder_store: Path, monkeypatch: MonkeyPatch, tmp_path: Path
) -> None:
    def reply(prompt: str = '') -> str:
        (tmp_path / 'gone').mkdir()
        return 'y'

    monkeypatch.setattr('builtins.input', reply)
    argv = ['detach', '--missing', '--config', str(missing_folder_store)]
    assert run_cli(argv) == 0
    assert _attached_names(missing_folder_store) == ['gone', 'here']


@pytest.mark.parametrize(
    ('extra', 'tty', 'code'),
    [
        pytest.param(['--dry_run'], True, 0, id='dry_run'),
        pytest.param(['--yes'], False, 1, id='not_a_terminal'),
    ],
)
def test_detach_missing_only_lists_when_it_cannot_ask(
    missing_folder_store: Path,
    monkeypatch: MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra: list[str],
    tty: bool,
    code: int,
) -> None:
    monkeypatch.setattr('sys.stdin.isatty', lambda: tty, raising=False)
    monkeypatch.setattr('builtins.input', _forbidden('must not ask'))
    argv = ['detach', '--missing', '--config', str(missing_folder_store)]
    assert run_cli([*argv, *extra]) == code
    out = capsys.readouterr().out
    assert '/gone (' in out and '/here (' not in out
    assert _attached_names(missing_folder_store) == ['gone', 'here']


def test_detach_missing_rejects_a_directory(missing_folder_store: Path) -> None:
    argv = ['detach', '/some/dir', '--missing', '--config']
    with pytest.raises(AIVMError, match='Do not combine'):
        run_cli([*argv, str(missing_folder_store)])
