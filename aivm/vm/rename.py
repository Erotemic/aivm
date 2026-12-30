"""Rename a managed VM across every artifact that carries its name.

The VM name is not a label: it is the identity. It names the libvirt domain
and appears in the disk filename, the AIVM-owned storage tree, the split
store fragment, the machine-state and bootstrap directory stems (through a
``<clean>-<sha256[:12]>`` encoding), the per-user cache, and the ``vm_name``
field of every attachment, credential, and principal record. Renaming is
therefore a coordinated move of all of them, not a field edit -- which is why
it cannot be a ``vm update`` drift dimension: ``update`` finds its subject
*by* name, so a changed name leaves it nothing to compare against.

Every refusal is collected before the first change. After that, each step
records how to reverse itself, and a failure anywhere up to and including the
store write reverses the completed ones. Saving the store commits the rename.
Reinstalling the root replay service follows the commit, because it is derived
from the store and can be regenerated at any time.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from loguru import logger as log

from ..attachments.resolve import ATTACHMENT_MODE_PERSISTENT
from ..commands import CommandManager
from ..config import AgentVMConfig
from ..config_store import (
    Store,
    find_principal_for_host_identity,
    load_store,
    parse_store_toml,
    render_split_fragments,
)
from ..config_store.models import STABLE_CREDENTIAL_ID_SCHEMA_VERSION
from ..credentials.rename import (
    credential_key_dirs,
    credentials_owned_by_others,
    stop_agent,
)
from ..enrollment import bootstrap_identity_paths
from ..errors import AIVMError, CommandControlError
from ..host_identity import current_host_identity
from ..machine_store import (
    current_machine_group_gid,
    machine_resource_locks,
    machine_store_layout,
)
from ..privilege import (
    path_needs_sudo,
    path_read_needs_sudo,
    virsh_needs_sudo,
)
from ..profile_store import save_user_profile
from ..runtime import virsh_cmd
from ..scoped_store import (
    StoreScope,
    load_scope_profile,
    save_scope_store,
)
from .deletion import mounts_below
from .domain import _get_vm_state, vm_exists
from .host_access import _sudo_path_exists, _undetermined_existence_error
from .paths import _paths, persistent_root_host_dir, shared_root_host_dir

#: Libvirt accepts a wide range of domain names, but the name is also used as
#: a path component and a systemd unit suffix. Keep it to the intersection
#: that is safe in all three without escaping.
VM_NAME_PATTERN = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$')


class VMRenameError(AIVMError):
    """Raised when a rename cannot start or cannot be completed safely."""


def validate_vm_name(name: str) -> str:
    """Return the normalized new name or explain why it is unusable."""
    candidate = (name or '').strip()
    if not candidate:
        raise VMRenameError('New VM name must not be empty.')
    if not VM_NAME_PATTERN.match(candidate):
        raise VMRenameError(
            f'Invalid VM name {candidate!r}. Use 1-63 characters starting '
            'with a letter or digit, then letters, digits, underscore, dot, '
            'or hyphen. The name is also a path component and a systemd unit '
            'suffix, so it cannot contain anything needing escaping.'
        )
    return candidate


def _domain_is_running(name: str) -> bool:
    code, state, _err = _get_vm_state(name)
    if code != 0:
        return False
    return state.strip().lower() not in {'shut off', 'shutoff', ''}


def _persistent_replay_artifacts(cfg: AgentVMConfig) -> list[str]:
    """Return installed root-owned replay artifacts naming this VM."""
    from ..attachments.persistent.manifest import (
        PERSISTENT_ATTACHMENT_HOST_REPLAY_SERVICE_PREFIX,
        _persistent_host_replay_manifest_path,
    )

    found: list[str] = []
    manifest = _persistent_host_replay_manifest_path(cfg)
    if manifest.exists():
        found.append(str(manifest))
    unit = Path('/etc/systemd/system') / (
        f'{PERSISTENT_ATTACHMENT_HOST_REPLAY_SERVICE_PREFIX}-'
        f'{cfg.vm.name}.service'
    )
    if unit.exists():
        found.append(str(unit))
    return found


def _renamed_cfg(cfg: AgentVMConfig, new_name: str) -> AgentVMConfig:
    return replace(cfg, vm=replace(cfg.vm, name=new_name))


@dataclass(frozen=True)
class _Move:
    source: Path
    destination: Path
    label: str


def _moves(
    scope: StoreScope, cfg: AgentVMConfig, new_name: str, principal_id: str
) -> list[_Move]:
    """Return every filesystem move, in the order to make them."""
    old_name = cfg.vm.name
    old, new = _paths(cfg), _paths(_renamed_cfg(cfg, new_name))
    moves = [
        # Files named after the VM move first, while their directory still
        # has its old name.
        _Move(
            old['img_dir'] / f'{old_name}.qcow2',
            old['img_dir'] / f'{new_name}.qcow2',
            'VM disk',
        ),
        _Move(
            old['ci_dir'] / f'{old_name}-seed.iso',
            old['ci_dir'] / f'{new_name}-seed.iso',
            'cloud-init seed',
        ),
        _Move(old['base_dir'], new['base_dir'], 'AIVM-managed VM storage'),
        _Move(old['state_dir'], new['state_dir'], 'per-user VM cache'),
    ]
    moves += [
        _Move(source, destination, label)
        for (source, label), (destination, _label) in zip(
            credential_key_dirs(old_name, principal_id),
            credential_key_dirs(new_name, principal_id),
            strict=True,
        )
    ]
    if scope.is_machine:
        layout = scope.machine_layout
        assert layout is not None
        moves += [
            _Move(
                layout.vm_state_dir(old_name),
                layout.vm_state_dir(new_name),
                'machine VM state',
            ),
            _Move(
                bootstrap_identity_paths(old_name, layout=layout).directory,
                bootstrap_identity_paths(new_name, layout=layout).directory,
                'bootstrap identity',
            ),
        ]
    return moves


def _current_principal_id(scope: StoreScope, reg: Store, vm_name: str) -> str:
    if not scope.is_machine:
        return ''
    principal = find_principal_for_host_identity(
        reg, vm_name=vm_name, identity=current_host_identity()
    )
    return principal.id if principal is not None else ''


def _export_mounts(cfg: AgentVMConfig) -> tuple[list[str], list[str]]:
    """Return (attachment binds, unrecognized mounts) under the VM's storage."""
    exports = (persistent_root_host_dir(cfg), shared_root_host_dir(cfg))
    binds: list[str] = []
    unknown: list[str] = []
    for target in mounts_below(_paths(cfg)['base_dir']):
        managed = any(root in Path(target).parents for root in exports)
        (binds if managed else unknown).append(target)
    return binds, unknown


def _rename_problems(
    scope: StoreScope, cfg: AgentVMConfig, reg: Store, new_name: str
) -> Iterator[str]:
    old_name = cfg.vm.name
    if any(item.name == new_name for item in reg.vms):
        yield f'The machine store already has a VM named {new_name!r}.'
    if _domain_is_running(old_name):
        yield (
            f'VM {old_name!r} is running, and its disk cannot move while in '
            'use. Run `aivm vm down` first.'
        )
    if _get_vm_state(new_name)[0] == 0:
        yield f'A libvirt domain named {new_name!r} already exists.'

    principal_id = _current_principal_id(scope, reg, old_name)
    foreign = credentials_owned_by_others(reg, old_name, principal_id)
    if foreign:
        yield (
            'Other users of this VM have repository credentials, whose keys '
            f'are in their own accounts and cannot be moved for them: '
            f'{", ".join(foreign)}. They must revoke them first with '
            '`aivm vm creds revoke`.'
        )
    for move in _moves(scope, cfg, new_name, principal_id):
        if _exists(move.destination, move.label):
            yield (
                f'The new location for {move.label} already exists: '
                f'{move.destination}'
            )
        if _exists(move.source, move.label) and os.path.islink(move.source):
            yield f'The {move.label} is a symlink: {move.source}'
    if _exists(_paths(cfg)['base_dir'], 'VM storage'):
        _binds, unknown = _export_mounts(cfg)
        if unknown:
            yield (
                'Mounts that AIVM did not make are in the way under the VM '
                'storage: ' + ', '.join(unknown)
            )
    # The store is written after everything has moved, so prove now that the
    # result will be accepted.
    try:
        parse_store_toml(
            '\n'.join(
                render_split_fragments(
                    _renamed_store(reg, old_name, new_name)
                ).values()
            )
        )
    except (ValueError, TypeError, KeyError) as ex:
        yield f'The renamed config would be invalid: {ex}'


def preflight_rename(
    scope: StoreScope, cfg: AgentVMConfig, reg: Store, new_name: str
) -> None:
    """Refuse every condition a rename cannot handle, before any mutation.

    All of them are reported together, so that fixing one does not merely
    reveal the next.
    """
    if new_name == cfg.vm.name:
        raise VMRenameError(
            f'VM is already named {new_name!r}; nothing to rename.'
        )
    problems = list(_rename_problems(scope, cfg, reg, new_name))
    if problems:
        raise VMRenameError(
            f'Cannot rename VM {cfg.vm.name!r} to {new_name!r} yet. Nothing '
            'was changed.\n' + '\n'.join(f'  - {item}' for item in problems)
        )


def _renamed_store(reg: Store, old_name: str, new_name: str) -> Store:
    """Return the store with every reference to ``old_name`` repointed.

    Principal and credential ids are deliberately left alone. They are only
    *seeded* from the VM name and are opaque afterwards. Recomputing them here
    would orphan attachments that refer to a principal, and deploy keys
    already installed in the guest under a credential's id.
    """
    has_credentials = old_name in {
        *(item.vm_name for item in reg.credentials),
        *(item.vm_name for item in reg.agent_credentials),
    }
    return replace(
        reg,
        schema_version=max(
            reg.schema_version,
            STABLE_CREDENTIAL_ID_SCHEMA_VERSION if has_credentials else 0,
        ),
        active_vm=new_name if reg.active_vm == old_name else reg.active_vm,
        vms=[
            # Both names, or the leftover one reads as a request to rename
            # the VM back.
            replace(
                item,
                name=new_name,
                cfg=replace(item.cfg, vm=replace(item.cfg.vm, name=new_name)),
            )
            if item.name == old_name
            else item
            for item in reg.vms
        ],
        attachments=[
            replace(item, vm_name=new_name)
            if item.vm_name == old_name
            else item
            for item in reg.attachments
        ],
        credentials=[
            replace(item, vm_name=new_name)
            if item.vm_name == old_name
            else item
            for item in reg.credentials
        ],
        agent_credentials=[
            replace(item, vm_name=new_name)
            if item.vm_name == old_name
            else item
            for item in reg.agent_credentials
        ],
        principals=[
            replace(item, vm_name=new_name)
            if item.vm_name == old_name
            else item
            for item in reg.principals
        ],
    )



def _exists(path: Path, label: str) -> bool:
    """Return whether ``path`` exists, refusing to guess when it is hidden."""
    found = _sudo_path_exists(path)
    if found is None:
        raise _undetermined_existence_error(path, label)
    return found


def _needs_root(path: Path) -> bool:
    """True when the caller cannot move the artifact without root."""
    layout = machine_store_layout()
    try:
        path.resolve().relative_to(layout.root.resolve())
    except ValueError:
        return path_needs_sudo(path.parent)
    return True


@dataclass
class _Rollback:
    """Reversals of completed steps, run newest first after a failure."""

    steps: list[tuple[str, Callable[[], object]]] = field(default_factory=list)

    def add(self, label: str, undo: Callable[[], object]) -> None:
        self.steps.append((label, undo))

    def run(self) -> None:
        failed: list[str] = []
        for label, undo in reversed(self.steps):
            # Later reversals do not depend on the user's answer to this one,
            # and stopping early strands the VM between two names. The
            # original exception, refusals included, is re-raised afterwards.
            try:
                undo()
            except Exception as ex:
                log.error('Could not {}: {}', label, ex)
                failed.append(label)
        if failed:
            log.error(
                'The rename was only partly reversed. Still to do by hand: {}',
                '; '.join(failed),
            )
        elif self.steps:
            log.warning(
                'The rename failed and was reversed; the VM has its old name.'
            )


def _modify(mgr: CommandManager, cmd: list[str], sudo: bool, why: str) -> None:
    """Run one step now; a queued one has not happened and cannot be undone."""
    mgr.run(
        cmd, sudo=sudo, role='modify', check=True, capture=True, summary=why
    )


def _move(
    mgr: CommandManager, rollback: _Rollback, move: _Move
) -> None:
    if not _exists(move.source, move.label):
        return
    if not move.destination.parent.exists():
        move.destination.parent.mkdir(mode=0o700, parents=True)

    def run(source: Path, destination: Path) -> None:
        _modify(
            mgr,
            ['mv', '--no-target-directory', str(source), str(destination)],
            _needs_root(source),
            f'Move {move.label} to {destination}',
        )

    run(move.source, move.destination)
    rollback.add(
        f'move {move.destination} back to {move.source}',
        lambda: run(move.destination, move.source),
    )


def _rename_domain(
    mgr: CommandManager, rollback: _Rollback, old_name: str, new_name: str
) -> None:
    def run(source: str, destination: str) -> None:
        _modify(
            mgr,
            virsh_cmd('domrename', source, destination),
            virsh_needs_sudo(),
            f'Rename libvirt domain {source} to {destination}',
        )

    run(old_name, new_name)
    rollback.add(
        f'rename libvirt domain {new_name} back to {old_name}',
        lambda: run(new_name, old_name),
    )


def _define_domain(mgr: CommandManager, name: str, xml: str) -> None:
    fd, tmp = tempfile.mkstemp(suffix='.xml', prefix=f'aivm-{name}-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as file:
            file.write(xml)
        _modify(
            mgr,
            virsh_cmd('define', tmp),
            virsh_needs_sudo(),
            f'Update storage paths of libvirt domain {name}',
        )
    finally:
        Path(tmp).unlink(missing_ok=True)


def _repoint_domain(
    mgr: CommandManager,
    rollback: _Rollback,
    cfg: AgentVMConfig,
    new_name: str,
) -> None:
    """Point the renamed domain and its disk overlays at the moved storage."""
    old_base = str(_paths(cfg)['base_dir'])
    new_base = str(_paths(_renamed_cfg(cfg, new_name))['base_dir'])
    files = {
        f'{old_base}/images/{cfg.vm.name}.qcow2': (
            f'{new_base}/images/{new_name}.qcow2'
        ),
        f'{old_base}/cloud-init/{cfg.vm.name}-seed.iso': (
            f'{new_base}/cloud-init/{new_name}-seed.iso'
        ),
    }

    def moved(path: str) -> str:
        if path in files:
            return files[path]
        if path == old_base or path.startswith(old_base + '/'):
            return new_base + path[len(old_base) :]
        return path

    original = mgr.run(
        virsh_cmd('dumpxml', new_name, '--security-info'),
        sudo=virsh_needs_sudo(),
        check=True,
        capture=True,
        role='read',
        summary=f'Read domain XML for {new_name}',
    ).stdout
    root = ET.fromstring(original)
    changed = False
    for element in root.iter():
        for key, value in element.attrib.items():
            if moved(value) != value:
                element.set(key, moved(value))
                changed = True
        text = element.text or ''
        if moved(text) != text:
            element.text = moved(text)
            changed = True

    for disk in root.findall('./devices/disk'):
        driver, source = disk.find('driver'), disk.find('source')
        if driver is None or source is None or driver.get('type') != 'qcow2':
            continue
        overlay = Path(source.get('file') or '')
        if Path(new_base) in overlay.parents:
            _repoint_backing_file(mgr, rollback, overlay, moved)

    if changed:
        _define_domain(mgr, new_name, ET.tostring(root, encoding='unicode'))
        rollback.add(
            f'restore the storage paths of libvirt domain {new_name}',
            lambda: _define_domain(mgr, new_name, original),
        )


def _repoint_backing_file(
    mgr: CommandManager,
    rollback: _Rollback,
    overlay: Path,
    moved: Callable[[str], str],
) -> None:
    """Update the base-image path stored inside a qcow2 overlay.

    The VM disk is an overlay on a base image in the same directory, and
    records that image's absolute path. Without this the VM cannot boot.
    """
    if not _exists(overlay, 'VM disk'):
        return
    info = json.loads(
        mgr.run(
            ['qemu-img', 'info', '--output=json', str(overlay)],
            sudo=path_read_needs_sudo(overlay),
            role='read',
            check=True,
            capture=True,
            summary=f'Read the base image of {overlay.name}',
        ).stdout
    )
    old_backing = str(info.get('backing-filename') or '')
    if not old_backing or moved(old_backing) == old_backing:
        return
    backing_format = str(info.get('backing-filename-format') or 'qcow2')

    def rebase(backing: str) -> None:
        # ``-u`` rewrites only the recorded path; the data is unchanged.
        _modify(
            mgr,
            ['qemu-img', 'rebase', '-u', '-f', 'qcow2', '-F', backing_format,
             '-b', backing, str(overlay)],
            path_needs_sudo(overlay),
            f'Point {overlay.name} at its base image {backing}',
        )

    rebase(moved(old_backing))
    rollback.add(
        f'point {overlay} back at base image {old_backing}',
        lambda: rebase(old_backing),
    )


def _reinstall_replay(
    cfg: AgentVMConfig, cfg_path: Path, new_name: str, artifacts: list[str]
) -> None:
    """Replace the old name's root replay artifacts with the new name's."""
    from ..attachments.persistent import (
        _cleanup_persistent_host_replay_artifacts,
        _install_persistent_host_bind_replay,
        _sync_persistent_attachment_manifest_on_host,
        _sync_persistent_host_replay_manifest,
    )

    new_cfg = _renamed_cfg(cfg, new_name)
    try:
        _sync_persistent_attachment_manifest_on_host(
            new_cfg, cfg_path, dry_run=False
        )
        if not artifacts:
            return
        if any(item.endswith('.service') for item in artifacts):
            _install_persistent_host_bind_replay(
                new_cfg, cfg_path, dry_run=False
            )
        else:
            _sync_persistent_host_replay_manifest(
                new_cfg, cfg_path, dry_run=False
            )
        _cleanup_persistent_host_replay_artifacts(
            cfg, cfg_path, dry_run=False, force=True
        )
    except CommandControlError:
        _warn_replay_not_reinstalled(new_name, artifacts)
        raise
    except Exception as ex:
        log.warning('{}', ex)
        _warn_replay_not_reinstalled(new_name, artifacts)


def _warn_replay_not_reinstalled(new_name: str, artifacts: list[str]) -> None:
    log.warning(
        'The VM was renamed, but its attachment replay files were not fully '
        'replaced. Run `aivm vm install_persistent_host_replay_service --vm '
        '{}`, then remove any that remain: {}',
        new_name,
        ', '.join(artifacts) or '(none)',
    )


def check_rename(
    scope: StoreScope, cfg: AgentVMConfig, cfg_path: Path, new_name: str
) -> str:
    """Return the usable new name, or raise with every reason to refuse."""
    new_name = validate_vm_name(new_name)
    preflight_rename(scope, cfg, load_store(cfg_path), new_name)
    return new_name


def rename_managed_vm(
    scope: StoreScope,
    cfg: AgentVMConfig,
    cfg_path: Path,
    new_name: str,
    *,
    dry_run: bool = False,
) -> None:
    """Rename ``cfg.vm.name`` to ``new_name`` across every owned artifact."""
    if not scope.is_machine:
        _rename_locked(scope, cfg, cfg_path, new_name, dry_run=dry_run)
        return
    assert scope.machine_layout is not None
    with machine_resource_locks(
        scope.machine_layout,
        group_gid=current_machine_group_gid(scope.machine_layout),
        include_store=True,
        vms=[cfg.vm.name, validate_vm_name(new_name)],
    ):
        _rename_locked(scope, cfg, cfg_path, new_name, dry_run=dry_run)


def _rename_locked(
    scope: StoreScope,
    cfg: AgentVMConfig,
    cfg_path: Path,
    new_name: str,
    *,
    dry_run: bool,
) -> None:
    new_name = check_rename(scope, cfg, cfg_path, new_name)
    old_name = cfg.vm.name
    reg = load_store(cfg_path)
    principal_id = _current_principal_id(scope, reg, old_name)
    moves = _moves(scope, cfg, new_name, principal_id)
    binds: list[str] = []
    if _exists(_paths(cfg)['base_dir'], 'VM storage'):
        binds, _unknown = _export_mounts(cfg)
    artifacts = _persistent_replay_artifacts(cfg)

    if dry_run:
        print(f'DRYRUN: rename VM {old_name} -> {new_name}')
        for target in binds:
            print(f'DRYRUN: unmount attachment bind {target}')
        for move in moves:
            if _exists(move.source, move.label):
                print(
                    f'DRYRUN: move {move.label}: {move.source} -> '
                    f'{move.destination}'
                )
        print(f'DRYRUN: point the domain and its disk at {new_name}')
        for item in artifacts:
            print(f'DRYRUN: replace replay file {item}')
        print(f'DRYRUN: rewrite store records naming {old_name}')
        return

    mgr = CommandManager.current()
    rollback = _Rollback()
    with mgr.intent(
        f'Rename VM {old_name} to {new_name}',
        why=(
            'The VM name identifies the domain, its storage tree, its '
            'machine state, and every store record that refers to it; all of '
            'them move together or the VM becomes unmanageable.'
        ),
        role='modify',
    ):
        try:
            # First, because libvirt has refusals of its own (snapshots, a
            # saved state) that cost nothing to hit here.
            domain_exists = vm_exists(cfg)
            if domain_exists:
                _rename_domain(mgr, rollback, old_name, new_name)
            # Deepest first. These are not remounted on failure: starting the
            # VM does that, exactly as after a host reboot.
            for target in sorted(binds, reverse=True):
                _modify(
                    mgr,
                    ['umount', '--', target],
                    True,
                    f'Unmount attachment bind {target}',
                )
            stop_agent(old_name, principal_id, manager=mgr)
            for move in moves:
                _move(mgr, rollback, move)
            if domain_exists:
                _repoint_domain(mgr, rollback, cfg, new_name)
            save_scope_store(
                scope,
                _renamed_store(reg, old_name, new_name),
                reason=(
                    f'Rename VM {old_name} to {new_name} across VM, '
                    'attachment, credential, and principal records.'
                ),
            )
        except BaseException:
            rollback.run()
            raise

        if scope.is_machine and scope.profile_path is not None:
            profile = load_scope_profile(scope)
            if profile.active_vm == old_name:
                profile.active_vm = new_name
                save_user_profile(profile, scope.profile_path)
        if artifacts or any(
            item.vm_name == old_name
            and item.mode == ATTACHMENT_MODE_PERSISTENT
            for item in reg.attachments
        ):
            _reinstall_replay(cfg, cfg_path, new_name, artifacts)

    print(
        f'Renamed VM {old_name} -> {new_name}. Start it with `aivm vm up`.\n'
        f"The guest's own hostname is still {old_name!r}. AIVM does not "
        'manage it after creation -- cloud-init applies `local-hostname` on '
        'first boot only -- so change it inside the guest if you want it to '
        f'match:\n    sudo hostnamectl set-hostname {new_name}'
    )
    others = sorted(
        item.host_user
        for item in reg.principals
        if item.vm_name == old_name and item.id != principal_id
    )
    if others:
        print(
            'Other users of this VM need the new name: ' + ', '.join(others)
        )
