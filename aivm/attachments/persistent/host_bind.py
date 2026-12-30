"""Host-side bind reconcile + replay-service install for persistent attachments."""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

from loguru import logger as log

from ...commands import CommandError, CommandManager
from ...config import AgentVMConfig
from ...fs_identity import FilesystemIdentity
from ...persistent_replay import (
    PERSISTENT_ATTACHMENT_HOST_REPLAY_BIN,
    PERSISTENT_BIND_TOKEN_PATTERN,
    PERSISTENT_REPLAY_DEGRADED_EXIT,
    PERSISTENT_ROOT_VIRTIOFS_TAG,
    persistent_host_replay_python,
    persistent_host_replay_service_unit,
)
from ...privilege import path_needs_sudo
from ...vm import attach_vm_share, vm_share_mappings
from ...vm.paths import persistent_root_host_dir as _persistent_root_host_dir
from ..shared_root import _needs_mkdir
from . import manifest, transport

_TOKEN_RE = re.compile(PERSISTENT_BIND_TOKEN_PATTERN)
_PROC_MOUNTINFO = Path('/proc/self/mountinfo')


@dataclass(frozen=True)
class _HostExportReconcileResult:
    unavailable: tuple[tuple[str, str, str], ...]
    records: tuple[manifest.PersistentAttachmentRecord, ...]

    @property
    def enabled_tokens(self) -> frozenset[str]:
        return frozenset(
            record.shared_root_token for record in self.records if record.enabled
        )

    @property
    def unavailable_tokens(self) -> frozenset[str]:
        return frozenset(item[0] for item in self.unavailable)


def _ensure_persistent_root_parent_dir(
    cfg: AgentVMConfig,
    *,
    dry_run: bool,
) -> None:
    """Create the trusted export root before it is attached to a VM."""
    target = _persistent_root_host_dir(cfg)
    if not _needs_mkdir(target):
        return
    if dry_run:
        print(f'DRYRUN: would create persistent-root parent directory {target}')
        return
    mgr = CommandManager.current()
    with mgr.step(
        'Prepare persistent-root parent directory',
        why=(
            'Create the host-side export directory that contains only '
            'descriptor-pinned persistent bind targets.'
        ),
        approval_scope=f'persistent-root-parent:{cfg.vm.name}',
    ):
        mgr.submit(
            ['mkdir', '-p', str(target)],
            ownership='tool',
            sudo=path_needs_sudo(target),
            role='modify',
            summary='Create persistent-root parent directory',
            detail=f'target={target}',
        )


def _ensure_persistent_host_replay_helper(*, dry_run: bool) -> bool:
    """Install the one privileged descriptor-pinned bind primitive."""
    return transport._install_host_text_if_changed(
        Path(PERSISTENT_ATTACHMENT_HOST_REPLAY_BIN),
        persistent_host_replay_python(),
        '0755',
        label='persistent host replay helper',
        dry_run=dry_run,
    )


def _approved_binds_already_applied(
    approved_manifest: Path,
    export_root: Path,
    *,
    mountinfo: Path | None = None,
    only_guest_dst: str = '',
) -> bool:
    """True when the live export root already matches the approved manifest.

    The replay helper needs root, and on a shared machine the manifest spans
    *every* principal's persistent attachments. Submitting it unconditionally
    meant that any caller starting the VM -- including one who owns none of
    those attachments and has no sudo -- had to escalate merely to re-assert
    binds that were already in place. The privilege model gates on the
    command, so the fix is not to run the command when there is nothing for
    it to do.

    Every check here is an unprivileged ``stat``-family call, and every
    uncertainty answers False, because a wrong "converged" leaves a guest
    with a silently missing bind. In particular a target that cannot be
    read, a manifest that cannot be parsed, and a source whose identity no
    longer matches all fall through to the privileged helper.

    The identity test is the load-bearing one: a bind target *is* the source
    directory, so ``lstat`` of the target returning the approved
    ``(dev, ino)`` proves both that the bind exists and that it still points
    at the approved object -- without needing any access to the source
    itself, which on a shared machine usually lives in another user's home.

    What is *mounted* is read from the kernel's mount table rather than
    inferred, which matters most for the leftovers of a detach: see
    :func:`_mounted_child_names`.
    """
    mounted = _mounted_child_names(export_root, mountinfo=mountinfo)
    if mounted is None:
        return False
    try:
        payload = json.loads(approved_manifest.read_text(encoding='utf-8'))
        records = payload['records']
    except (OSError, ValueError, KeyError, TypeError):
        return False
    if not isinstance(records, list):
        return False
    if only_guest_dst:
        scoped = [
            record
            for record in records
            if isinstance(record, dict)
            and str(record.get('guest_dst') or '').strip() == only_guest_dst
        ]
        if len(scoped) != 1:
            return False
        records = scoped

    desired_tokens: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            return False
        token = str(record.get('shared_root_token') or '')
        if not bool(record.get('enabled', True)):
            if token:
                # Removal must quarantine even an unmounted token
                # directory, not leave an empty export visible to the guest.
                try:
                    (export_root / token).lstat()
                except FileNotFoundError:
                    pass
                except OSError:
                    return False
                else:
                    return False
                if token in mounted:
                    return False
            continue
        if not token:
            return False
        desired_tokens.add(token)
        if token not in mounted:
            return False
        target = export_root / token
        try:
            info = target.lstat()
        except OSError:
            return False
        if not stat.S_ISDIR(info.st_mode):
            # A symlink or file standing in for the bind target. The helper
            # opens these with O_NOFOLLOW for exactly this reason.
            return False
        if (int(info.st_dev), int(info.st_ino)) != (
            int(record.get('source_dev', -1)),
            int(record.get('source_ino', -1)),
        ):
            return False
        if not _bind_access_matches(target, str(record.get('access') or 'rw')):
            return False

    if only_guest_dst:
        return True

    # A detached or disabled record leaves a mount only the privileged helper
    # can prune, and deciding "nothing to do" here is what lets the detach
    # flow go on to delete the record and the manifest. Miss one and the host
    # folder stays exported to the guest with the durable state that would
    # have retried the cleanup already gone. Scoped to the names the helper
    # itself acts on, so an unrelated mount it would skip cannot leave this
    # permanently unconverged.
    stale = {
        name for name in mounted - desired_tokens if _TOKEN_RE.fullmatch(name)
    }
    return not stale


def _mounted_child_names(
    export_root: Path, *, mountinfo: Path | None = None
) -> set[str] | None:
    """Direct children of ``export_root`` the kernel reports as mount points.

    Read from ``/proc/self/mountinfo`` rather than inferred, because
    inference gets this wrong in the ordinary case.
    :meth:`pathlib.Path.is_mount` decides by comparing a path's ``st_dev``
    with its parent's, and a bind mount whose source shares a filesystem
    with the export root -- both on the host root filesystem, which is the
    normal AIVM layout -- produces no such change. It reports False for a
    perfectly live bind. The privileged replay helper already consults the
    kernel mount IDs through held descriptors; this is the path-based,
    unprivileged equivalent.

    Returns None when the table cannot be read, which every caller must
    treat as "assume there is work to do".
    """
    source = mountinfo or _PROC_MOUNTINFO
    try:
        root = Path(os.path.realpath(export_root))
        text = source.read_text(encoding='utf-8')
    except OSError:
        return None
    names: set[str] = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        target = Path(_unescape_mountinfo_field(fields[4]))
        if target.parent == root:
            names.add(target.name)
    return names


def _unescape_mountinfo_field(text: str) -> str:
    """Decode the octal escapes the kernel writes into mountinfo paths.

    Space, tab, newline and backslash arrive as ``\\040``-style triples, so a
    path containing any of them will not match a real one until decoded.
    """
    out: list[str] = []
    index = 0
    while index < len(text):
        chunk = text[index + 1 : index + 4]
        if text[index] == '\\' and len(chunk) == 3 and chunk.isdigit():
            out.append(chr(int(chunk, 8)))
            index += 4
        else:
            out.append(text[index])
            index += 1
    return ''.join(out)


def _bind_access_matches(target: Path, access: str) -> bool:
    """Compare a mounted bind's read-only flag against the approved access.

    ``statvfs`` reports the mount's own ``ST_RDONLY``, which is what the
    helper's ``remount,bind,ro`` sets, so this needs neither ``findmnt`` nor
    root.
    """
    try:
        flags = os.statvfs(target).f_flag
    except OSError:
        return False
    read_only = bool(flags & os.ST_RDONLY)
    return read_only == (access.strip() == 'ro')


def _source_unavailable_diagnostics(
    stderr: str,
) -> tuple[tuple[str, str, str], ...]:
    """Parse machine-readable degraded-source diagnostics from the helper."""
    prefix = 'AIVM_PERSISTENT_SOURCE_UNAVAILABLE '
    found: list[tuple[str, str, str]] = []
    for line in stderr.splitlines():
        if not line.startswith(prefix):
            continue
        try:
            payload = json.loads(line[len(prefix) :])
            token = str(payload['token'])
            source_dir = str(payload['source_dir'])
            detail = str(payload['detail'])
        except (ValueError, KeyError, TypeError):
            continue
        found.append((token, source_dir, detail))
    return tuple(found)


def _probe_persistent_source_identity_as_root(
    path: Path,
) -> FilesystemIdentity:
    """Read one no-symlink source identity through the installed root helper."""
    cmd = [PERSISTENT_ATTACHMENT_HOST_REPLAY_BIN, '--probe-source', str(path)]
    mgr = CommandManager.current()
    with mgr.step(
        'Inspect persistent source identity as root',
        why=(
            'An administrative reauthorization may target another account\'s '
            'private path, so read only its descriptor-pinned filesystem '
            'identity through the same no-symlink helper used for replay.'
        ),
        approval_scope='persistent-source-identity-probe',
    ):
        handle = mgr.submit(
            cmd,
            sudo=True,
            role='read',
            capture=True,
            summary='Inspect persistent source filesystem identity',
            detail=f'source={path}',
        )
    result = handle.result()
    try:
        payload = json.loads(result.stdout)
        dev = int(payload['dev'])
        ino = int(payload['ino'])
    except (ValueError, KeyError, TypeError) as ex:
        raise RuntimeError(
            f'Could not parse privileged source identity for {path}: '
            f'{result.stdout!r}'
        ) from ex
    if dev < 0 or ino <= 0:
        raise RuntimeError(
            f'Privileged source identity was invalid for {path}: dev={dev} ino={ino}'
        )
    return FilesystemIdentity(dev=dev, ino=ino)


def _requested_persistent_export_is_ready(
    cfg: AgentVMConfig,
    cfg_path: Path,
    only_guest_dst: str,
) -> bool:
    """Verify one live export against the root-approved manifest, not the VM.

    A foreground session must not install the *global* replay manifest just
    because an unrelated owner registered a failed or stale attachment. Only
    use this read-only fast path for a previously approved, pinned, live bind.
    Real changes to the requested attachment still take the privileged path.
    """
    approved = manifest._persistent_host_replay_manifest_path(cfg)
    try:
        if not manifest._approved_host_replay_manifest_is_trusted(approved):
            return False
        payload = json.loads(approved.read_text(encoding='utf-8'))
        if payload['vm_name'] != cfg.vm.name or payload['schema_version'] != 2:
            return False
        records = payload['records']
        if not isinstance(records, list):
            return False
        approved_records = [
            record for record in records
            if isinstance(record, dict)
            and record.get('guest_dst') == only_guest_dst
        ]
        desired = manifest._persistent_attachment_records_for_vm(
            cfg, cfg_path, only_guest_dst=only_guest_dst
        )
        if len(desired) != 1 or not desired[0].enabled:
            return False
        expected: dict[str, object] = {**asdict(desired[0])}
        # JSON turns the canonical tuple of aliases into a list.
        expected['host_lexical_paths'] = list(desired[0].host_lexical_paths)
        if approved_records != [expected]:
            return False
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return False
    return _approved_binds_already_applied(
        approved,
        _persistent_root_host_dir(cfg),
        only_guest_dst=only_guest_dst,
    )


def _run_persistent_host_replay(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    dry_run: bool,
    prune_stale: bool = True,
    only_guest_dst: str = '',
    preserve_live_binds: bool = False,
    summarize_tokens: frozenset[str] = frozenset(),
) -> tuple[tuple[str, str, str], ...]:
    """Apply the approved manifest through the privileged pinned-FD helper.

    ``summarize_tokens`` affects diagnostics only, never replay scope. A cold
    foreground session still needs full host replay, but unrelated degraded
    sources need not each occupy a warning line. Explicit maintenance and
    scoped replay keep all diagnostics visible.
    """
    if (
        not dry_run
        and preserve_live_binds
        and only_guest_dst
        and _requested_persistent_export_is_ready(cfg, cfg_path, only_guest_dst)
    ):
        log.debug(
            'Requested persistent export {} is already approved and mounted; '
            'skipping global manifest changes for VM {}.',
            only_guest_dst, cfg.vm.name,
        )
        return ()
    approved_manifest = manifest._sync_persistent_host_replay_manifest(
        cfg, cfg_path, dry_run=dry_run
    )
    helper_changed = _ensure_persistent_host_replay_helper(dry_run=dry_run)
    if dry_run:
        print(
            'DRYRUN: would replay approved persistent host bind manifest '
            f'{approved_manifest}'
        )
        return ()
    if not helper_changed and _approved_binds_already_applied(
        approved_manifest,
        _persistent_root_host_dir(cfg),
        only_guest_dst=only_guest_dst,
    ):
        log.debug(
            'Persistent host binds already match the approved manifest; '
            'skipping the privileged replay for VM {}.',
            cfg.vm.name,
        )
        return ()
    cmd = [
        PERSISTENT_ATTACHMENT_HOST_REPLAY_BIN,
        '--manifest',
        str(approved_manifest),
        '--export-root',
        str(_persistent_root_host_dir(cfg)),
        '--vm-name',
        cfg.vm.name,
    ]
    if only_guest_dst:
        cmd.extend(['--only-guest-dst', only_guest_dst])
        if preserve_live_binds:
            cmd.append('--preserve-live-binds')
    elif prune_stale:
        cmd.append('--prune-stale')
    mgr = CommandManager.current()
    with mgr.step(
        'Reconcile persistent host binds',
        why=(
            'Open approved source and target directories without following '
            'symlinks, bind through held descriptors, and prune stale mounts.'
        ),
        approval_scope=f'persistent-host-replay:{cfg.vm.name}',
    ):
        handle = mgr.submit(
            cmd,
            sudo=True,
            role='modify',
            check=False,
            capture=True,
            summary='Replay approved persistent host bind manifest',
            detail=f'manifest={approved_manifest}',
        )
    result = handle.result()
    if result.code not in {0, PERSISTENT_REPLAY_DEGRADED_EXIT}:
        raise CommandError(cmd, result)

    unavailable = _source_unavailable_diagnostics(result.stderr)
    if result.code == PERSISTENT_REPLAY_DEGRADED_EXIT and not unavailable:
        raise RuntimeError(
            'Persistent host replay reported degraded source state without '
            'identifying the affected attachment.'
        )
    unrelated = 0
    for token, source_dir, detail in unavailable:
        aggregate = (
            result.code == PERSISTENT_REPLAY_DEGRADED_EXIT
            and token in summarize_tokens
            and not only_guest_dst
            and not preserve_live_binds
        )
        emit = log.debug if aggregate else log.warning
        if aggregate:
            unrelated += 1
        if preserve_live_binds:
            emit(
                'Persistent attachment could not be reconciled without '
                'disturbing live state; existing export was left untouched '
                'when present: source={} token={} detail={}',
                source_dir,
                token,
                detail,
            )
        else:
            emit(
                'Persistent attachment source is unavailable or no longer '
                'matches its approved identity; left unmounted: source={} '
                'token={} detail={}',
                source_dir,
                token,
                detail,
            )
    if unrelated:
        log.warning(
            'VM {}: {} unrelated persistent host export(s) could not be '
            'replayed and were left unmounted. Review: {} (full details at -vv).',
            cfg.vm.name,
            unrelated,
            shlex.join([
                'aivm', 'list', '--section', 'folders', '--config', str(cfg_path),
            ]),
        )
    if unavailable and not preserve_live_binds and not summarize_tokens:
        log.warning(
            'To accept the filesystem objects currently present at your saved '
            'paths, review and run: aivm vm persistent-host-replay --vm {} '
            '--trust_current_paths',
            cfg.vm.name,
        )
    elif unavailable and not preserve_live_binds and not unrelated:
        log.warning(
            'Review saved attachment sources before reauthorizing any identity: {}',
            shlex.join([
                'aivm', 'list', '--section', 'folders', '--config', str(cfg_path),
            ]),
        )
    return unavailable


def _install_persistent_host_bind_replay(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    dry_run: bool,
) -> bool:
    if not manifest._persistent_host_replay_state_needed(cfg, cfg_path):
        log.info(
            'No persistent attachments recorded for VM {}; not installing '
            'the host replay service.',
            cfg.vm.name,
        )
        return False
    approved_manifest_path = manifest._sync_persistent_host_replay_manifest(
        cfg, cfg_path, dry_run=dry_run
    )
    helper_changed = _ensure_persistent_host_replay_helper(dry_run=dry_run)
    service_name = manifest._persistent_host_replay_service_name(cfg.vm.name)
    unit_changed = transport._install_host_text_if_changed(
        Path('/etc/systemd/system') / service_name,
        persistent_host_replay_service_unit(
            vm_name=cfg.vm.name,
            manifest_path=str(approved_manifest_path),
            export_root=str(_persistent_root_host_dir(cfg)),
        ),
        '0644',
        label='persistent host replay unit',
        dry_run=dry_run,
    )
    if dry_run:
        return helper_changed or unit_changed
    mgr = CommandManager.current()
    with mgr.step(
        'Enable persistent host replay service',
        why='Ensure the host-side persistent bind replay service is available after reboot.',
        approval_scope=f'persistent-host-replay-service:{cfg.vm.name}',
    ):
        if unit_changed:
            mgr.submit(
                ['systemctl', 'daemon-reload'],
                sudo=True,
                role='modify',
                summary='Reload systemd after persistent host replay unit changes',
                detail=f'service={service_name}',
            )
        mgr.submit(
            ['systemctl', 'enable', service_name],
            sudo=True,
            role='modify',
            summary='Enable persistent host replay service',
            detail=f'service={service_name}',
        )
    return helper_changed or unit_changed


def _cleanup_persistent_host_replay_artifacts(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    dry_run: bool,
    force: bool = False,
) -> bool:
    """Disable and remove per-VM host replay artifacts when no longer needed."""
    records = manifest._persistent_attachment_records_for_vm(cfg, cfg_path)
    if records and not force:
        return False
    service_name = manifest._persistent_host_replay_service_name(cfg.vm.name)
    unit_path = Path('/etc/systemd/system') / service_name
    approved_manifest = manifest._persistent_host_replay_manifest_path(cfg)
    if dry_run:
        print(
            'DRYRUN: would disable and remove persistent host replay artifacts '
            f'for VM {cfg.vm.name}'
        )
        return True
    mgr = CommandManager.current()
    with mgr.step(
        'Remove persistent host replay artifacts',
        why=(
            'No persistent attachment remains, so the per-VM root replay unit '
            'and approved manifest must not outlive their desired state.'
        ),
        approval_scope=f'persistent-host-replay-cleanup:{cfg.vm.name}',
    ):
        mgr.submit(
            ['systemctl', 'disable', '--now', service_name],
            sudo=True,
            role='modify',
            check=False,
            summary='Disable persistent host replay service',
            detail=f'service={service_name}',
        )
        mgr.submit(
            ['rm', '-f', '--', str(unit_path), str(approved_manifest)],
            sudo=True,
            role='modify',
            summary='Remove persistent host replay unit and manifest',
            detail=f'unit={unit_path} manifest={approved_manifest}',
        )
        mgr.submit(
            ['systemctl', 'daemon-reload'],
            sudo=True,
            role='modify',
            summary='Reload systemd after replay cleanup',
        )
    return True


def _reconcile_persistent_host_exports(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    dry_run: bool,
    only_guest_dst: str = '',
    preserve_live_binds: bool = False,
    foreground_token: str = '',
) -> _HostExportReconcileResult:
    """Converge descriptor-pinned host exports without touching VM state."""
    records = manifest._persistent_attachment_records_for_vm(
        cfg,
        cfg_path,
        only_guest_dst=only_guest_dst,
    )
    # Aggregate only evidence about known *other* enabled records. If the
    # foreground record cannot be identified, preserve the full diagnostics.
    enabled_tokens = frozenset(
        record.shared_root_token for record in records if record.enabled
    )
    summarize_tokens = (
        enabled_tokens - {foreground_token}
        if foreground_token in enabled_tokens and not only_guest_dst
        else frozenset()
    )
    unavailable: tuple[tuple[str, str, str], ...] = ()
    if records or manifest._persistent_host_replay_state_needed(cfg, cfg_path):
        unavailable = _run_persistent_host_replay(
            cfg,
            cfg_path,
            dry_run=dry_run,
            prune_stale=not bool(only_guest_dst),
            only_guest_dst=only_guest_dst,
            preserve_live_binds=preserve_live_binds,
            summarize_tokens=summarize_tokens,
        )
    return _HostExportReconcileResult(
        unavailable=unavailable,
        records=tuple(records),
    )


def _reconcile_persistent_host_binds(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    dry_run: bool,
    vm_running: bool | None = None,
    only_guest_dst: str = '',
    preserve_live_binds: bool = False,
) -> tuple[tuple[str, str, str], ...]:
    """Converge host exports and the VM's persistent-root mapping.

    ``only_guest_dst`` scopes foreground attachment operations to the one
    path the user asked for. Full replay remains the boot/maintenance path
    and is the only mode that prunes unrelated stale exports.
    """
    export_result = _reconcile_persistent_host_exports(
        cfg,
        cfg_path,
        dry_run=dry_run,
        only_guest_dst=only_guest_dst,
        preserve_live_binds=preserve_live_binds,
    )
    if export_result.enabled_tokens:
        _ensure_persistent_root_vm_mapping(
            cfg, dry_run=dry_run, vm_running=vm_running
        )
    return export_result.unavailable


def _ensure_persistent_root_vm_mapping(
    cfg: AgentVMConfig,
    *,
    dry_run: bool,
    vm_running: bool | None = None,
) -> None:
    source = str(_persistent_root_host_dir(cfg))
    tag = PERSISTENT_ROOT_VIRTIOFS_TAG
    if dry_run:
        # CommandManager deliberately does not fabricate results for reads in
        # dry-run mode. Describe the conditional mapping without a dumpxml
        # result or an attempted mutation.
        print(
            f'DRYRUN: would inspect VM {cfg.vm.name} and ensure virtiofs '
            f'mapping {source} -> {tag} if missing'
        )
        return
    # vm_share_mappings escalates to sudo internally only when the
    # unprivileged read fails, so one call covers both cases.
    mappings = vm_share_mappings(cfg, use_sudo=True)
    if any(src == source and t == tag for src, t in mappings):
        return
    attach_vm_share(
        cfg,
        source,
        tag,
        dry_run=dry_run,
        vm_running=vm_running,
    )


def _prepare_persistent_attachment_host_and_vm(
    cfg: AgentVMConfig,
    attachment: object,
    *,
    dry_run: bool,
    vm_running: bool | None,
) -> None:
    """Prepare only the VM mapping; binds require a persisted approved record.

    The actual host bind is intentionally deferred until after the attachment
    record and approved manifest exist, when ``_reconcile_persistent_host_binds``
    invokes the descriptor-pinned privileged helper.
    """
    del cfg, attachment, dry_run, vm_running
    # Host preparation starts only after the owner-scoped record is persisted.
