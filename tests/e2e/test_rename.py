"""Rename against real libvirt, qemu-img, bind mounts, and systemd.

The disk is blank, so the VM starts but boots no guest. That needs no image
download and well under a megabyte of disk. What it proves is the part fakes cannot: that every path
recorded by those tools is valid under the new name, and that a late failure
puts all of it back.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from aivm.config import AgentVMConfig
from aivm.config_store import (
    AttachmentEntry,
    CredentialEntry,
    Store,
    load_store,
    save_store_split,
    upsert_network,
    upsert_vm,
)
from aivm.credentials.models import GitRepository
from aivm.credentials.validation import credential_id
from aivm.machine_store import machine_store_layout
from aivm.profile_store import (
    UserProfileStore,
    load_user_profile,
    save_user_profile,
)
from aivm.scoped_store import current_principal_entry
from tests.e2e._helpers import _host_context_enabled, require_passwordless_sudo
from tests.helpers import run_cli

pytestmark = pytest.mark.e2e


def _run(*cmd: str, check: bool = True) -> str:
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    assert proc.returncode == 0 or not check, f'{cmd}: {proc.stderr}'
    return proc.stdout


def _sudo(*cmd: str, check: bool = True) -> str:
    return _run('sudo', '-n', *cmd, check=check)


def _virsh(*cmd: str, check: bool = True) -> str:
    return _sudo('virsh', '-c', 'qemu:///system', *cmd, check=check)


@dataclass
class _Host:
    old: str
    new: str
    root: Path
    base: Path
    source: Path
    data: Path
    cred_id: str


def _replay_units(name: str) -> list[str]:
    """Return the unit file and, when enabled, its boot-target symlink."""
    found = _sudo('find', '/etc/systemd/system', '-name', f'*-{name}.service')
    return sorted(found.split())


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Host]:
    if os.getenv('AIVM_E2E') != '1' or not _host_context_enabled():
        pytest.skip('Set AIVM_E2E=1 to run e2e tests.')
    require_passwordless_sudo()
    old = f'aivm-e2e-ren-{uuid.uuid4().hex[:6]}'
    new = f'{old}-new'
    monkeypatch.setenv('AIVM_MACHINE_STORE_ROOT', str(tmp_path / 'machine'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'config'))
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))

    # Not under tmp_path, whose private parents QEMU's user cannot enter.
    storage = Path(tempfile.mkdtemp(prefix='aivm-e2e-ren-', dir='/var/tmp'))
    storage.chmod(0o755)
    base = storage / old
    for name in ('images', 'cloud-init', 'persistent-root'):
        (base / name).mkdir(parents=True)
    backing = base / 'images' / 'base.img'
    disk = base / 'images' / f'{old}.qcow2'
    _run('qemu-img', 'create', '-f', 'qcow2', str(backing), '1M')
    _run(
        'qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2',
        '-b', str(backing), str(disk),
    )  # fmt: skip
    seed = base / 'cloud-init' / f'{old}-seed.iso'
    seed.write_text('seed')
    source = tmp_path / 'project'
    source.mkdir()
    (source / 'flag.txt').write_text('precious')

    cfg = AgentVMConfig()
    cfg.vm.name = old
    cfg.paths.base_dir = str(base.parent)
    cfg.paths.state_dir = str(tmp_path / 'state')
    store = Store(store_kind='machine', schema_version=13)
    upsert_network(store, network=cfg.network, firewall=cfg.firewall)
    upsert_vm(store, cfg)
    principal = current_principal_entry(cfg)
    store.principals.append(principal)
    info = source.stat()
    store.attachments.append(
        AttachmentEntry(
            host_path=str(source),
            vm_name=old,
            owner_principal_id=principal.id,
            mode='persistent',
            guest_dst=str(source),
            tag='hostcode-project',
            source_dev=info.st_dev,
            source_ino=info.st_ino,
        )
    )
    repo = GitRepository('github.com', 'example', 'repo')
    cred_id = credential_id(old, repo.canonical, principal.id)
    store.credentials.append(
        CredentialEntry(
            id=cred_id,
            vm_name=old,
            principal_id=principal.id,
            owner='example',
            repository='repo',
            provider_key_title='title',
            key_fingerprint='SHA256:abc',
            state='active',
        )
    )
    root = machine_store_layout().config_path
    save_store_split(store, root)
    save_user_profile(
        UserProfileStore(active_vm=old, state_dir=str(tmp_path / 'state'))
    )
    data = tmp_path / 'data' / 'aivm'
    key = data / old / 'credentials' / cred_id
    key.mkdir(parents=True, mode=0o700)
    (key / 'id_ed25519').write_text('private')

    xml = tmp_path / 'domain.xml'
    xml.write_text(f"""
        <domain type='qemu'><name>{old}</name>
        <memory unit='MiB'>64</memory>
        <memoryBacking><source type='memfd'/><access mode='shared'/></memoryBacking>
        <os><type arch='x86_64'>hvm</type></os>
        <devices>
        <disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
          <source file='{disk}'/><target dev='vda' bus='virtio'/></disk>
        <disk type='file' device='cdrom'><driver name='qemu' type='raw'/>
          <source file='{seed}'/><target dev='sda' bus='sata'/><readonly/></disk>
        <filesystem type='mount'><driver type='virtiofs'/>
          <source dir='{base}/persistent-root'/>
          <target dir='persistent-root'/></filesystem>
        </devices></domain>""")
    result = _Host(old, new, root, base, source, data, cred_id)
    try:
        _virsh('define', str(xml))
        argv = ['vm', 'install_persistent_host_replay_service', '--yes']
        assert run_cli([*argv, '--vm', old]) == 0
        argv = ['vm', 'persistent_host_replay', '--yes']
        assert run_cli([*argv, '--vm', old]) == 0
        assert _mounts(storage), 'fixture must have a live bind'
        yield result
    finally:
        for name in (old, new):
            _virsh('destroy', name, check=False)
        for target in _mounts(storage):
            _sudo('umount', target, check=False)
        # Refuse to recurse into a bind that would not unmount.
        assert not _mounts(storage)
        _sudo('rm', '-rf', '--one-file-system', str(storage))
        for name in (old, new):
            _virsh('undefine', name, check=False)
            for unit in _replay_units(name):
                _sudo('systemctl', 'disable', Path(unit).name, check=False)
                _sudo('rm', '-f', unit)
            for path in _sudo(
                'find', '/var/lib/aivm', '-name', f'{name}-*.json', check=False
            ).split():
                _sudo('rm', '-f', path)
        _sudo('systemctl', 'daemon-reload')


def _mounts(under: Path) -> list[str]:
    targets = _run('findmnt', '--list', '-n', '-o', 'TARGET').splitlines()
    return [item for item in targets if item.startswith(f'{under}/')]


def _assert_usable(host: _Host, name: str, gone: str) -> None:
    """Everything describes ``name``, nothing describes ``gone``."""
    base = host.base.with_name(name)
    disk = base / 'images' / f'{name}.qcow2'
    xml = _virsh('dumpxml', name)
    assert str(disk) in xml
    assert f'{base}/cloud-init/{name}-seed.iso' in xml
    assert f"dir='{base}/persistent-root'" in xml
    assert _virsh('domstate', gone, check=False).strip() == ''
    # Opens the whole chain, so a stale base-image path fails here.
    chain = json.loads(
        _sudo('qemu-img', 'info', '--backing-chain', '--output=json', str(disk))
    )
    assert chain[0]['backing-filename'] == str(base / 'images' / 'base.img')
    assert not host.base.with_name(gone).exists()

    store = load_store(host.root)
    assert [item.name for item in store.vms] == [name]
    assert [item.vm_name for item in store.attachments] == [name]
    assert [(c.vm_name, c.id) for c in store.credentials] == [
        (name, host.cred_id)
    ]
    key = host.data / name / 'credentials' / host.cred_id / 'id_ed25519'
    assert key.read_text() == 'private'
    assert not (host.data / gone).exists()
    assert load_user_profile().active_vm == name
    assert len(_replay_units(name)) == 2, 'installed and enabled'
    assert _replay_units(gone) == []
    assert (host.source / 'flag.txt').read_text() == 'precious'


def test_rename_and_back_with_attachments_and_credentials(host: _Host) -> None:
    argv = ['vm', 'rename', host.new, '--vm', host.old, '--dry_run']
    assert run_cli(argv) == 0
    _assert_usable(host, host.old, host.new)

    for old, new in ((host.old, host.new), (host.new, host.old)):
        assert run_cli(['vm', 'rename', new, '--vm', old, '--yes']) == 0
        _assert_usable(host, new, old)
        [unit, _link] = _replay_units(new)
        assert f'--vm-name "{new}" ' in Path(unit).read_text()
        # Starting it exercises QEMU opening the moved disk, the exports, and
        # the store write that `vm up` makes under the new name.
        argv = ['vm', 'up', '--config', str(host.root), '--yes']
        assert run_cli([*argv, '--ensure_firewall', 'False']) == 0
        assert _virsh('domstate', new).strip() == 'running'
        binds = _mounts(host.base.with_name(new))
        assert len(binds) == 1
        assert (Path(binds[0]) / 'flag.txt').read_text() == 'precious'
        store = load_store(host.root)
        [principal] = store.principals
        assert [a.owner_principal_id for a in store.attachments] == [
            principal.id
        ]
        _virsh('destroy', new)


def test_failure_at_the_last_step_restores_everything(
    host: _Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise OSError('disk full')

    monkeypatch.setattr('aivm.vm.rename.save_scope_store', fail)
    with pytest.raises(OSError, match='disk full'):
        run_cli(['vm', 'rename', host.new, '--vm', host.old, '--yes'])
    _assert_usable(host, host.old, host.new)


def test_detach_missing_removes_a_persistent_folder(
    host: _Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Uses this module's host: a live bind whose source then disappears."""
    moved = host.source.with_name('moved')
    host.source.rename(moved)
    monkeypatch.setattr('sys.stdin.isatty', lambda: True, raising=False)
    monkeypatch.setattr('builtins.input', lambda prompt='': 'y')

    argv = ['detach', '--missing', '--vm', host.old, '--yes']
    assert run_cli(argv) == 0

    assert load_store(host.root).attachments == []
    assert _mounts(host.base) == []
    assert _replay_units(host.old) == []
    assert (moved / 'flag.txt').read_text() == 'precious'
