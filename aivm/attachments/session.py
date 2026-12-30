"""Session/reconcile helpers: attachment saving, VM reconciliation, and session preparation."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from loguru import logger

from ..commands import CommandManager, SudoUnavailableError
from ..config import AgentVMConfig
from ..config_store import (
    AttachmentEntry,
    Store,
    find_attachment_for_vm,
    find_attachments_for_vm,
    load_store,
    inspect_store_for_preview,
    remove_attachment,
    update_store,
    upsert_attachment,
    upsert_network,
    upsert_vm_with_network,
)
from ..errors import AIVMError, CommandControlError
from ..firewall import ensure_firewall_ready
from ..fs_identity import FilesystemIdentity, directory_identity
from ..host import HostCapability, ensure_host_capability
from ..net import ensure_network
from ..scoped_store import resolve_store_scope
from ..services import (
    PreparedSession,
    maybe_offer_create_ssh_identity,
    record_vm,
    resolve_context_for_code,
)
from ..status import (
    probe_network,
    probe_ssh_ready,
)
from ..util import CmdError
from ..vm import (
    attach_vm_share,
    create_or_start_vm,
    ensure_share_mounted,
    get_ip_cached,
    vm_has_virtiofs_shared_memory,
    vm_share_mappings,
    vm_exists,
    wait_for_ip,
    wait_for_ssh,
)
from ..vm.drift import (
    attachment_has_mapping as drift_attachment_has_mapping,
)
from ..vm.drift import (
    hardware_drift_report,
)
from ..vm.share import SHARED_ROOT_VIRTIOFS_TAG, ResolvedAttachment
from ..vm.share import (
    align_attachment_tag_with_mappings as drift_align_attachment_tag_with_mappings,
)
from .guest import (
    _apply_guest_derived_symlinks,
    _ensure_attachment_available_in_guest,
    _ensure_git_clone_attachment,
)
from .ownership import attachment_owner_for_context
from .persistent import (
    PERSISTENT_ROOT_VIRTIOFS_TAG,
    _prepare_persistent_attachment_host_and_vm,
    _reconcile_persistent_attachments_in_guest,
    _reconcile_persistent_host_exports,
)
from .resolve import (
    ATTACHMENT_ACCESS_RO,
    ATTACHMENT_MODE_DIRECT_VIRTIOFS,
    ATTACHMENT_MODE_PERSISTENT,
    ATTACHMENT_MODE_SHARED_ROOT,
    _normalize_attachment_mode,
    _resolve_attachment,
)
from ..attachment_schema import MIRROR_HOME_AUTO, resolve_mirror_home_enabled
from .shared_root import (
    _ensure_shared_root_host_bind,
    _ensure_shared_root_parent_dir,
    _ensure_shared_root_vm_mapping,
    _shared_root_host_dir,
)

log = logger


@dataclass(frozen=True)
class ReconcilePolicy:
    ensure_firewall_opt: bool
    recreate_if_needed: bool
    dry_run: bool
    yes: bool


@dataclass(frozen=True)
class ReconcileResult:
    attachment: ResolvedAttachment
    cached_ip: str | None
    cached_ssh_ok: bool
    shared_root_host_side_ready: bool = False
    vm_was_running: bool = False
    persistent_host_export_identity: tuple[int, int] | None = None


def _missing_virtiofs_dir_from_error(ex: Exception) -> str | None:
    text = str(ex)
    if isinstance(ex, CmdError):
        text = f'{ex.result.stderr}\n{ex.result.stdout}\n{text}'
    m = re.search(r"virtiofs export directory '([^']+)' does not exist", text)
    return m.group(1) if m else None


def _maybe_warn_hardware_drift(cfg: AgentVMConfig) -> None:
    """Warn about hardware drift using the shared drift report."""
    report = hardware_drift_report(cfg, use_sudo=True)
    if not report.available or report.ok is True:
        return

    print(
        f'⚠️ VM {cfg.vm.name} is already defined and differs from config for hardware settings.'
    )
    for item in report.items:
        if item.key == 'cpus':
            print(f'  - cpus: current={item.actual} desired={item.expected}')
        elif item.key == 'ram_mb':
            print(f'  - ram_mb: current={item.actual} desired={item.expected}')
    print('Suggested non-destructive apply commands:')
    print(f'  sudo virsh shutdown {cfg.vm.name}   # if VM is running')
    for item in report.items:
        if item.key == 'cpus':
            print(
                f'  sudo virsh setvcpus {cfg.vm.name} {item.expected} --config'
            )
        elif item.key == 'ram_mb':
            kib = int(str(item.expected)) * 1024
            print(f'  sudo virsh setmaxmem {cfg.vm.name} {kib} --config')
            print(f'  sudo virsh setmem {cfg.vm.name} {kib} --config')
    print(
        'These updates preserve VM disk/state. Recreate is only needed for definition-level changes that cannot be edited in place.'
    )


def _resolve_ip_for_ssh_ops(
    cfg: AgentVMConfig, *, yes: bool, purpose: str
) -> str:
    ip = get_ip_cached(cfg)
    if ip:
        ssh_ok = bool(probe_ssh_ready(cfg, ip).ok)
        if ssh_ok:
            return ip
    mgr = CommandManager.current()
    with mgr.intent(
        f'Resolve IP for VM {cfg.vm.name}',
        why=purpose,
        role='read',
    ):
        ip = wait_for_ip(cfg, timeout_s=360, dry_run=False)
        wait_for_ssh(cfg, ip, timeout_s=300, dry_run=False)
        return ip


def _record_attachment(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    host_src: Path,
    mode: str,
    access: str,
    guest_dst: str,
    tag: str,
    owner_principal_id: str = '',
    mirror_home: str = MIRROR_HOME_AUTO,
    source_identity: FilesystemIdentity | None = None,
    authorize_source_change: bool = False,
) -> Path:
    """Persist one owner-scoped attachment under the store lock.

    Existing persistent source pins may change only on explicit attach, not
    incidental registration during ssh/code session preparation.
    """
    lexical_str = str(host_src.expanduser().absolute())
    resolved_str = str(host_src.resolve())
    owner = str(owner_principal_id or '').strip()
    source_dev = 0
    source_ino = 0
    if mode == ATTACHMENT_MODE_PERSISTENT:
        identity = (
            source_identity
            if source_identity is not None
            else directory_identity(resolved_str)
        )
        source_dev = identity.dev
        source_ino = identity.ino

    def mutate(reg: Store) -> None:
        existing = find_attachment_for_vm(
            reg,
            host_src,
            cfg.vm.name,
            owner_principal_id=(owner if owner else None),
        )
        aliases = list(existing.host_lexical_paths or []) if existing else []
        if existing is not None and mode == ATTACHMENT_MODE_PERSISTENT:
            if existing.state != 'active':
                raise AIVMError(
                    f'Attachment {existing.host_path} is still detaching. '
                    f'Run aivm detach {host_src} before attaching again.'
                )
            changed = (
                existing.host_path != resolved_str
                or (existing.source_dev, existing.source_ino) != (source_dev, source_ino)
            )
            if changed and not authorize_source_change:
                raise AIVMError(
                    f'Persistent attachment source changed: {existing.host_path} '
                    f'-> {resolved_str}. Run aivm attach {host_src} to explicitly '
                    'authorize the current directory before opening a session.'
                )
            if changed:
                if any(
                    item is not existing and item.vm_name == cfg.vm.name
                    and item.owner_principal_id == owner
                    and item.host_path == resolved_str
                    for item in reg.attachments
                ):
                    raise AIVMError(
                        f'Cannot relocate attachment: {resolved_str} already has a record.'
                    )
                logger.warning(
                    'Explicit attach reauthorizes persistent source {} -> {}',
                    existing.host_path, resolved_str,
                )
                if existing.host_path != resolved_str and existing.host_path not in aliases:
                    aliases.append(existing.host_path)
                # Keep the selected record's identity and avoid a duplicate
                # under the new canonical path when upsert replaces it.
                existing.host_path = resolved_str
        if lexical_str != resolved_str and lexical_str not in aliases:
            aliases.append(lexical_str)
        upsert_network(reg, network=cfg.network, firewall=cfg.firewall)
        upsert_vm_with_network(reg, cfg, network_name=cfg.network.name)
        upsert_attachment(
            reg,
            host_path=resolved_str,
            vm_name=cfg.vm.name,
            owner_principal_id=owner,
            mode=mode,
            access=access,
            guest_dst=guest_dst,
            tag=tag,
            mirror_home=mirror_home,
            source_dev=source_dev,
            source_ino=source_ino,
            host_lexical_paths=aliases,
        )
        return None

    update_store(
        mutate,
        cfg_path,
        skip_if_unchanged=True,
        reason=(
            f'Persist attachment record for {host_src} on VM {cfg.vm.name} '
            f'(owner={owner or "legacy"}, mode={mode}, access={access}, '
            f'guest_dst={guest_dst}'
            + (
                f', mirror_home={mirror_home}'
                if str(mirror_home) != MIRROR_HOME_AUTO
                else ''
            )
            + ').'
        ),
    )
    return cfg_path


def _discard_unrealized_persistent_attachment(
    cfg: AgentVMConfig,
    cfg_path: Path,
    attachment: ResolvedAttachment,
    *,
    expected_record: AttachmentEntry,
) -> bool:
    """Undo a new registration only when no approved or live export owns it.

    A host-sudo denial during the first manifest install must not leave a new
    active record that makes every other principal's next session need sudo.
    Do not remove recovery coordinates after a *partial* success: the approved
    manifest or a live host bind may already expose the source. An uncertain
    inspection is also a reason to preserve the record for admin cleanup.
    """
    from .persistent import host_bind, manifest

    approved = manifest._persistent_host_replay_manifest_path(cfg)
    try:
        if approved.is_symlink():
            return False
        if approved.exists():
            if not manifest._approved_host_replay_manifest_is_trusted(approved):
                return False
            records = json.loads(approved.read_text(encoding='utf-8'))['records']
            if not isinstance(records, list) or any(
                not isinstance(record, dict)
                or record.get('shared_root_token') == attachment.tag
                or record.get('guest_dst') == attachment.guest_dst
                for record in records
            ):
                return False
        mounted = host_bind._mounted_child_names(
            host_bind._persistent_root_host_dir(cfg)
        )
        if mounted is None or attachment.tag in mounted:
            return False
    except (OSError, ValueError, KeyError, TypeError):
        return False

    removed = False

    def mutate(reg: Store) -> None:
        nonlocal removed
        for item in reg.attachments:
            if (
                item.vm_name == cfg.vm.name
                and item.owner_principal_id == attachment.owner_principal_id
                and item.host_path == attachment.source_dir
                and item.mode == ATTACHMENT_MODE_PERSISTENT
                and item.state == 'active'
                and item.tag == attachment.tag
                and item.guest_dst == attachment.guest_dst
                and item.access == attachment.access
                and item == expected_record
            ):
                removed = remove_attachment(
                    reg,
                    host_path=item.host_path,
                    vm_name=item.vm_name,
                    owner_principal_id=item.owner_principal_id,
                )
                break

    update_store(
        mutate,
        cfg_path,
        skip_if_unchanged=True,
        reason=(
            'Discard a new persistent attachment registration after sudo '
            f'denial, with no approved or mounted host export: {attachment.source_dir}'
        ),
    )
    if removed:
        log.warning(
            'Discarded unrealized persistent attachment {} after host sudo '
            'was denied. Previously working attachments are unchanged.',
            attachment.source_dir,
        )
    return removed


def _saved_vm_attachments(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    primary_attachment: ResolvedAttachment | None = None,
    owner_principal_id: str = '',
) -> list[ResolvedAttachment]:
    """Return persisted share-like attachments that should be present for this VM.

    ``aivm code`` and related entry points restore the current working folder
    first and then best-effort restore any other saved shared or shared-root
    attachments for the same VM. This helper assembles that restore set while
    de-duplicating by resolved source path and skipping missing or non-directory
    host paths.
    """
    reg = load_store(cfg_path)
    attachments: list[ResolvedAttachment] = []
    seen_sources: set[str] = set()
    missing = 0
    not_directory = 0
    if primary_attachment is not None:
        primary_source = str(Path(primary_attachment.source_dir).resolve())
        attachments.append(primary_attachment)
        seen_sources.add(primary_source)

    # Restore any other folders already associated with this VM so a rebooted
    # guest comes back with the broader working set the user previously chose.
    for att in find_attachments_for_vm(
        reg,
        cfg.vm.name,
        owner_principal_id=(owner_principal_id or None),
    ):
        mode = _normalize_attachment_mode(att.mode)
        if mode not in {
            ATTACHMENT_MODE_PERSISTENT,
            ATTACHMENT_MODE_DIRECT_VIRTIOFS,
            ATTACHMENT_MODE_SHARED_ROOT,
        }:
            continue
        host_src = Path(att.host_path).expanduser()
        try:
            source_dir = str(host_src.resolve())
        except Exception:
            source_dir = str(host_src.absolute())
        if source_dir in seen_sources:
            continue
        if not host_src.exists():
            missing += 1
            log.debug(
                'Skipping saved attachment for VM {} because host path is unavailable: {}',
                cfg.vm.name,
                host_src,
            )
            continue
        if not host_src.is_dir():
            not_directory += 1
            log.debug(
                'Skipping saved attachment for VM {} because host path is not a directory: {}',
                cfg.vm.name,
                host_src,
            )
            continue
        attachments.append(
            _resolve_attachment(
                cfg,
                cfg_path,
                host_src,
                '',
                owner_principal_id=owner_principal_id,
            )
        )
        seen_sources.add(source_dir)
    if missing or not_directory:
        log.warning(
            'VM {}: skipped {} saved attachment(s) during restore '
            '({} unavailable host paths, {} not directories). Review: {} '
            '(full details at -vv).',
            cfg.vm.name,
            missing + not_directory,
            missing,
            not_directory,
            shlex.join([
                'aivm', 'list', '--section', 'folders', '--config', str(cfg_path),
            ]),
        )
    return attachments


def _restore_saved_vm_attachments(
    cfg: AgentVMConfig,
    cfg_path: Path,
    *,
    ip: str,
    primary_attachment: ResolvedAttachment | None,
    yes: bool,
    user_mirror_home_policy: str = MIRROR_HOME_AUTO,
    mirror_home: bool | None = None,
    owner_principal_id: str = '',
) -> None:
    """Best-effort restore saved non-primary attachments after VM startup.

    Session preparation calls this only when the VM was not already live at the
    start of the foreground operation.  ``aivm code``/``ssh`` against an
    already-running VM are attachment-local and must not disturb unrelated
    work.  After a start/recovery, this helper walks the other persisted
    attachments for the VM and attempts to make them available inside the
    guest again. Standard shared attachments are
    restored by ensuring the virtiofs mapping exists and then mounting it in the
    guest. Shared-root attachments reuse the shared-root reconciliation path but
    disable disruptive host-side rebinds, because automatic restore should not
    tear down an unexpected active mount.

    This is the call site that previously logged warnings like
    "Refusing to replace existing shared-root host bind mount during automatic
    restore" and then left guest paths empty after a reboot. The relaxed
    SOURCE-matching logic in ``_ensure_shared_root_host_bind`` allows valid
    existing host binds to pass through here so guest-side rebind repair can
    continue.
    """
    saved_attachments = _saved_vm_attachments(
        cfg,
        cfg_path,
        primary_attachment=primary_attachment,
        owner_principal_id=owner_principal_id,
    )
    if len(saved_attachments) <= 1:
        return

    secondary_attachments = saved_attachments[1:]
    persistent_secondary = (
        primary_attachment is None
        or primary_attachment.mode != ATTACHMENT_MODE_PERSISTENT
    ) and any(
        att.mode == ATTACHMENT_MODE_PERSISTENT for att in secondary_attachments
    )
    if persistent_secondary:
        try:
            _reconcile_persistent_attachments_in_guest(
                cfg,
                cfg_path,
                ip,
                dry_run=False,
                continue_on_error=True,
            )
        # A declined prompt is the user answering the question, not a step
        # that went wrong. Best-effort recovery must not continue past it.
        except CommandControlError:
            raise
        except Exception as ex:
            log.warning(
                'persistent-restore: VM {} replay failed during restore: {}',
                cfg.vm.name,
                ex,
            )

    # Build a map from resolved source_dir -> list of lexical host paths so
    # restore can recreate companion guest symlinks when the original
    # attachment was made through one or more host symlinks. Each attachment
    # may carry several aliases since schema 7.
    _restore_reg = load_store(cfg_path)
    _lexical_by_source: dict[str, list[str]] = {
        e.host_path: list(e.host_lexical_paths)
        for e in find_attachments_for_vm(
            _restore_reg,
            cfg.vm.name,
            owner_principal_id=(owner_principal_id or None),
        )
        if e.host_lexical_paths
    }
    shared_secondary = [
        att
        for att in secondary_attachments
        if att.mode == ATTACHMENT_MODE_DIRECT_VIRTIOFS
    ]
    mappings: list[tuple[str, str]] = []
    if shared_secondary:
        # vm_share_mappings escalates to sudo internally only when the
        # unprivileged read fails, so one call covers both cases.
        mappings = vm_share_mappings(cfg, use_sudo=True)

    restored = 0
    for att in secondary_attachments:
        effective_mirror_home = (
            bool(mirror_home)
            if mirror_home is not None
            else resolve_mirror_home_enabled(
                att.mirror_home,
                user_mirror_home_policy,
                cfg.vm.mirror_shared_home_folders,
            )
        )
        if att.mode == ATTACHMENT_MODE_PERSISTENT:
            continue
        if att.mode == ATTACHMENT_MODE_SHARED_ROOT:
            aligned = att
            _lx = _lexical_by_source.get(aligned.source_dir) or []
            _restore_src = Path(_lx[0]) if _lx else Path(aligned.source_dir)
            try:
                _ensure_attachment_available_in_guest(
                    cfg,
                    _restore_src,
                    aligned,
                    ip,
                    yes=bool(yes),
                    dry_run=False,
                    ensure_shared_root_host_side=True,
                    allow_disruptive_shared_root_rebind=False,
                    mirror_home=effective_mirror_home,
                    host_lexical_paths=_lx,
                )
                _record_attachment(
                    cfg,
                    cfg_path,
                    host_src=_restore_src,
                    mode=aligned.mode,
                    access=aligned.access,
                    guest_dst=aligned.guest_dst,
                    tag=aligned.tag,
                    owner_principal_id=aligned.owner_principal_id,
                    mirror_home=aligned.mirror_home,
                )
                restored += 1
            except CommandControlError:
                raise
            except Exception as ex:
                if (
                    isinstance(ex, RuntimeError)
                    and 'Refusing to replace existing shared-root host bind mount during automatic restore'
                    in str(ex)
                ):
                    log.warning(
                        'Skipping saved shared-root attachment restore for VM {} to avoid disrupting an active mount: source={} guest_dst={} token={} detail={}',
                        cfg.vm.name,
                        aligned.source_dir,
                        aligned.guest_dst,
                        aligned.tag,
                        ex,
                    )
                    continue
                log.warning(
                    'Could not restore shared-root attachment for VM {}: source={} guest_dst={} token={} err={}',
                    cfg.vm.name,
                    aligned.source_dir,
                    aligned.guest_dst,
                    aligned.tag,
                    ex,
                )
            continue

        _lx = _lexical_by_source.get(att.source_dir) or []
        _restore_src = Path(_lx[0]) if _lx else Path(att.source_dir)
        aligned = drift_align_attachment_tag_with_mappings(
            att, Path(att.source_dir), mappings
        )
        if not drift_attachment_has_mapping(cfg, aligned, mappings):
            try:
                attach_vm_share(
                    cfg,
                    aligned.source_dir,
                    aligned.tag,
                    dry_run=False,
                    read_only=(aligned.access == ATTACHMENT_ACCESS_RO),
                )
            except CommandControlError:
                raise
            except Exception as ex:
                log.warning(
                    'Could not restore saved attachment for VM {}: source={} guest_dst={} tag={} err={}',
                    cfg.vm.name,
                    aligned.source_dir,
                    aligned.guest_dst,
                    aligned.tag,
                    ex,
                )
                continue
            mappings = vm_share_mappings(cfg, use_sudo=True)
            aligned = drift_align_attachment_tag_with_mappings(
                aligned, Path(aligned.source_dir), mappings
            )
            if not drift_attachment_has_mapping(cfg, aligned, mappings):
                log.warning(
                    'Saved attachment still missing after restore attempt for VM {}: source={} guest_dst={} tag={}',
                    cfg.vm.name,
                    aligned.source_dir,
                    aligned.guest_dst,
                    aligned.tag,
                )
                continue

        try:
            ensure_share_mounted(
                cfg,
                ip,
                guest_dst=aligned.guest_dst,
                tag=aligned.tag,
                read_only=(aligned.access == ATTACHMENT_ACCESS_RO),
                dry_run=False,
            )
            _apply_guest_derived_symlinks(
                cfg,
                ip,
                _restore_src,
                aligned,
                mirror_home=effective_mirror_home,
            )
            _record_attachment(
                cfg,
                cfg_path,
                host_src=_restore_src,
                mode=aligned.mode,
                access=aligned.access,
                guest_dst=aligned.guest_dst,
                tag=aligned.tag,
                owner_principal_id=aligned.owner_principal_id,
                mirror_home=aligned.mirror_home,
            )
            restored += 1
        except CommandControlError:
            raise
        except Exception as ex:
            log.warning(
                'Could not remount saved attachment inside guest for VM {}: source={} guest_dst={} tag={} err={}',
                cfg.vm.name,
                aligned.source_dir,
                aligned.guest_dst,
                aligned.tag,
                ex,
            )
    if restored:
        log.info(
            'Restored {} saved attachment(s) for VM {}',
            restored,
            cfg.vm.name,
        )


def _virtiofs_mapping_for_attachment(
    cfg: AgentVMConfig, attachment: ResolvedAttachment
) -> tuple[str, str] | None:
    if attachment.mode == ATTACHMENT_MODE_DIRECT_VIRTIOFS:
        return attachment.source_dir, attachment.tag
    if attachment.mode in {
        ATTACHMENT_MODE_SHARED_ROOT,
        ATTACHMENT_MODE_PERSISTENT,
    }:
        if attachment.mode == ATTACHMENT_MODE_PERSISTENT:
            from .persistent import _persistent_root_host_dir

            return str(
                _persistent_root_host_dir(cfg)
            ), PERSISTENT_ROOT_VIRTIOFS_TAG
        return str(_shared_root_host_dir(cfg)), SHARED_ROOT_VIRTIOFS_TAG
    return None


def _probe_vm_running_nonsudo(vm_name: str) -> bool | None:
    """Probe whether a VM is running without requiring sudo.

    Returns:
        True if the VM is running, False if not defined/running,
        None if the probe is inconclusive (e.g., permission denied).
    """
    from ..runtime import pin_locale, virsh_cmd

    # Both the inconclusive-permission stderr match and the running-state
    # match below read English text, so the probe pins the C locale.
    res = CommandManager.current().run(
        pin_locale(virsh_cmd('domstate', vm_name)),
        role='read',
        sudo=False,
        check=False,
        capture=True,
    )
    if res.code != 0:
        raw_detail = (res.stderr or res.stdout or '').strip().lower()
        if (
            'permission denied' in raw_detail
            or 'authentication failed' in raw_detail
        ):
            return None
        return False
    state = res.stdout.strip().lower()
    return 'running' in state


def _reconcile_attached_vm(
    cfg: AgentVMConfig,
    host_src: Path,
    attachment: ResolvedAttachment,
    *,
    policy: ReconcilePolicy,
    config_store_path: Path | None = None,
) -> ReconcileResult:
    """Reconcile VM/network/firewall/share state before code/ssh-style sessions.

    This function is the orchestration pivot for "one-command" UX. It tries to
    preserve an existing running VM when safe, and only escalates to recreate or
    privileged host changes when required for correctness.
    """
    mgr = CommandManager.current()
    with mgr.intent(
        f'Prepare attached session for VM {cfg.vm.name}',
        why=(
            'Reconcile network, firewall, VM power state, and host-share '
            'availability before opening an attached SSH or editor session.'
        ),
        role='modify',
    ):
        cached_ip = get_ip_cached(cfg) if not policy.dry_run else None
        cached_ssh_ok = False
        if cached_ip:
            cached_ssh_ok = bool(probe_ssh_ready(cfg, cached_ip).ok)
        vm_running_probe = (
            _probe_vm_running_nonsudo(cfg.vm.name)
            if not policy.dry_run
            else None
        )
        vm_was_running = bool(cached_ssh_ok or vm_running_probe is True)

        net_probe = probe_network(cfg, use_sudo=False).ok
        need_network_ensure = (net_probe is False) and (not cached_ssh_ok)
        if need_network_ensure:
            ensure_network(cfg, recreate=False, dry_run=policy.dry_run)

        if not cached_ssh_ok:
            ensure_firewall_ready(
                cfg,
                dry_run=policy.dry_run,
                requested=policy.ensure_firewall_opt,
            )

        recreate = False
        vm_running = vm_running_probe
        mappings: list[tuple[str, str]] = []
        has_share = False
        shared_root_host_side_ready = False
        persistent_host_export_identity: tuple[int, int] | None = None
        virtiofs_mapping = _virtiofs_mapping_for_attachment(cfg, attachment)
        if vm_running is None and cached_ssh_ok:
            vm_running = True
        if (
            virtiofs_mapping is not None
            and not policy.dry_run
            and vm_running is True
        ):
            mappings = vm_share_mappings(cfg, use_sudo=False)
            if attachment.mode == ATTACHMENT_MODE_DIRECT_VIRTIOFS:
                attachment = drift_align_attachment_tag_with_mappings(
                    attachment, host_src, mappings
                )
                virtiofs_mapping = _virtiofs_mapping_for_attachment(
                    cfg, attachment
                )
            if virtiofs_mapping is not None:
                req_src, req_tag = virtiofs_mapping
                has_share = any(
                    src == req_src and tag == req_tag for src, tag in mappings
                )

        need_vm_start_or_create = policy.dry_run or (vm_running is not True)
        if need_vm_start_or_create:
            vm_is_defined = (
                False if policy.dry_run else vm_exists(cfg, dry_run=False)
            )
            if not vm_is_defined:
                ensure_host_capability(
                    HostCapability.VM_LIFECYCLE,
                    yes=bool(policy.yes),
                    dry_run=bool(policy.dry_run),
                )
            if attachment.mode in {
                ATTACHMENT_MODE_SHARED_ROOT,
                ATTACHMENT_MODE_PERSISTENT,
            }:
                if not policy.dry_run:
                    if attachment.mode == ATTACHMENT_MODE_PERSISTENT:
                        from .persistent import (
                            _ensure_persistent_root_parent_dir,
                        )

                        _ensure_persistent_root_parent_dir(cfg, dry_run=False)
                        if config_store_path is not None:
                            export_result = _reconcile_persistent_host_exports(
                                cfg, config_store_path, dry_run=False,
                                foreground_token=attachment.tag,
                            )
                            for record in export_result.records:
                                if (
                                    record.enabled
                                    and record.shared_root_token == attachment.tag
                                    and record.guest_dst == attachment.guest_dst
                                    and record.source_dir == attachment.source_dir
                                    and record.access == attachment.access
                                    and record.shared_root_token
                                    not in export_result.unavailable_tokens
                                ):
                                    persistent_host_export_identity = (
                                        record.source_dev,
                                        record.source_ino,
                                    )
                                    break
                    else:
                        _ensure_shared_root_parent_dir(cfg, dry_run=False)
            try:
                create_or_start_vm(
                    cfg,
                    dry_run=policy.dry_run,
                    recreate=False,
                    config_store_path=config_store_path,
                    share_source_dir=(
                        virtiofs_mapping[0] if virtiofs_mapping else ''
                    ),
                    share_tag=(virtiofs_mapping[1] if virtiofs_mapping else ''),
                    ensure_firewall=policy.ensure_firewall_opt,
                )
            except CommandControlError:
                raise
            except Exception as ex:
                missing_virtiofs_dir = _missing_virtiofs_dir_from_error(ex)
                if not policy.dry_run and missing_virtiofs_dir is not None:
                    log.warning(
                        'VM {} has stale virtiofs source {}; recreating VM definition',
                        cfg.vm.name,
                        missing_virtiofs_dir,
                    )
                    ensure_host_capability(
                        HostCapability.VM_LIFECYCLE,
                        yes=bool(policy.yes),
                        dry_run=False,
                    )
                    create_or_start_vm(
                        cfg,
                        dry_run=False,
                        recreate=True,
                        config_store_path=config_store_path,
                        share_source_dir=(
                            virtiofs_mapping[0] if virtiofs_mapping else ''
                        ),
                        share_tag=(
                            virtiofs_mapping[1] if virtiofs_mapping else ''
                        ),
                        ensure_firewall=policy.ensure_firewall_opt,
                    )
                else:
                    raise
            vm_running = (
                True
                if policy.dry_run
                else _probe_vm_running_nonsudo(cfg.vm.name)
            )
            if (
                virtiofs_mapping is not None
                and not policy.dry_run
                and vm_running is True
            ):
                mappings = vm_share_mappings(cfg, use_sudo=False)
                if attachment.mode == ATTACHMENT_MODE_DIRECT_VIRTIOFS:
                    attachment = drift_align_attachment_tag_with_mappings(
                        attachment, host_src, mappings
                    )
                    virtiofs_mapping = _virtiofs_mapping_for_attachment(
                        cfg, attachment
                    )
                if virtiofs_mapping is not None:
                    req_src, req_tag = virtiofs_mapping
                    has_share = any(
                        src == req_src and tag == req_tag
                        for src, tag in mappings
                    )

        if (
            virtiofs_mapping is not None
            and not policy.dry_run
            and vm_running is True
            and not has_share
        ):
            vm_has_shared_mem = vm_has_virtiofs_shared_memory(
                cfg, use_sudo=False
            )
            if vm_has_shared_mem is False and not policy.recreate_if_needed:
                raise AIVMError(
                    'Existing VM cannot accept virtiofs attachments because its domain '
                    'definition lacks required shared-memory backing (memfd/shared).\n'
                    f'VM: {cfg.vm.name}\n'
                    f'Requested: source={virtiofs_mapping[0]} tag={virtiofs_mapping[1]} '
                    f'guest_dst={attachment.guest_dst}\n'
                    'Next steps:\n'
                    '  - Re-run with --recreate_if_needed to rebuild the VM definition '
                    'with virtiofs shared-memory support.\n'
                    '  - Or destroy and recreate the VM with the desired share mapping.'
                )
            if policy.recreate_if_needed:
                recreate = True
            else:
                try:
                    if attachment.mode in {
                        ATTACHMENT_MODE_SHARED_ROOT,
                        ATTACHMENT_MODE_PERSISTENT,
                    }:
                        with mgr.intent(
                            'Attach and reconcile {attachment.mode!r} mapping',
                            why='Ensure the requested host folder is exposed to the running VM before guest-side bind reconciliation.',
                            role='modify',
                        ):
                            if attachment.mode == ATTACHMENT_MODE_PERSISTENT:
                                _prepare_persistent_attachment_host_and_vm(
                                    cfg,
                                    attachment,
                                    dry_run=False,
                                    vm_running=True,
                                )
                            else:
                                _ensure_shared_root_host_bind(
                                    cfg,
                                    attachment,
                                    yes=bool(policy.yes),
                                    dry_run=False,
                                )
                                _ensure_shared_root_vm_mapping(
                                    cfg,
                                    yes=bool(policy.yes),
                                    dry_run=False,
                                    vm_running=True,
                                )
                        shared_root_host_side_ready = True
                    else:
                        attach_vm_share(
                            cfg,
                            virtiofs_mapping[0],
                            virtiofs_mapping[1],
                            dry_run=False,
                            vm_running=True,
                            read_only=(
                                attachment.access == ATTACHMENT_ACCESS_RO
                            ),
                        )
                    has_share = True
                except CommandControlError:
                    raise
                except Exception as ex:
                    current_maps = mappings or vm_share_mappings(
                        cfg, use_sudo=False
                    )
                    requested_tag = virtiofs_mapping[1]
                    if current_maps:
                        found = '\n'.join(
                            f'  - source={src or "(none)"} tag={tag or "(none)"}'
                            for src, tag in current_maps
                        )
                    else:
                        # An unprivileged dumpxml can fail (not in the
                        # libvirt group) and is indistinguishable from a
                        # genuinely empty device list here; do not claim
                        # certainty we do not have.
                        found = (
                            '  - none detected (or the unprivileged domain '
                            'XML read failed; check with `aivm status --sudo`)'
                        )
                    next_steps = []
                    if 'virtiofsd-wrapper-' in str(ex):
                        # attach-device --config re-validates the whole
                        # persistent definition, so a legacy AIVM-generated
                        # virtiofsd wrapper left in the VM XML by an older
                        # version fails *new* attaches. Drift reconciliation
                        # removes it; recreating the VM is not needed.
                        next_steps.append(
                            '  - The VM definition references a legacy AIVM '
                            'virtiofsd wrapper script (removed in newer '
                            'versions). Run `aivm vm update` to strip it '
                            'from the VM XML, then retry.'
                        )
                    next_steps.extend(
                        [
                            '  - Re-run with --recreate_if_needed to rebuild the VM definition with the new share.',
                            '  - Or use a VM already defined with this share mapping.',
                        ]
                    )
                    next_steps_text = '\n'.join(next_steps)
                    raise AIVMError(
                        'Existing VM does not include requested share mapping, and live attach failed.\n'
                        f'VM: {cfg.vm.name}\n'
                        f'Requested: source={virtiofs_mapping[0]} tag={requested_tag} guest_dst={attachment.guest_dst}\n'
                        'Current VM filesystem mappings:\n'
                        f'{found}\n'
                        f'Live attach error: {ex}\n'
                        'Next steps:\n'
                        f'{next_steps_text}'
                    )

        if recreate:
            ensure_host_capability(
                HostCapability.VM_LIFECYCLE,
                yes=bool(policy.yes),
                dry_run=bool(policy.dry_run),
            )
            create_or_start_vm(
                cfg,
                dry_run=policy.dry_run,
                recreate=True,
                config_store_path=config_store_path,
                share_source_dir=(
                    virtiofs_mapping[0] if virtiofs_mapping else ''
                ),
                share_tag=(virtiofs_mapping[1] if virtiofs_mapping else ''),
                ensure_firewall=policy.ensure_firewall_opt,
            )

        return ReconcileResult(
            attachment=attachment,
            cached_ip=cached_ip,
            cached_ssh_ok=cached_ssh_ok,
            shared_root_host_side_ready=shared_root_host_side_ready,
            vm_was_running=vm_was_running,
            persistent_host_export_identity=persistent_host_export_identity,
        )


def _prepare_attached_session(
    *,
    config_opt: str | None,
    vm_opt: str,
    host_src: Path,
    guest_dst_opt: str,
    attach_mode_opt: str = '',
    attach_access_opt: str = '',
    recreate_if_needed: bool,
    ensure_firewall_opt: bool,
    dry_run: bool,
    yes: bool,
    bootstrap_missing_vm: Callable[[RuntimeError], None] | None = None,
) -> PreparedSession:
    """Prepare a ready-to-use VM session rooted at a host folder attachment.

    If no VM context exists and ``bootstrap_missing_vm`` is provided, it is
    invoked (the CLI layer supplies the ``config init`` + ``vm create``
    consent flow) and config resolution is retried; without a bootstrap
    callback the resolution error propagates. Then continues with
    attachment, IP/SSH readiness, and in-guest mount reconciliation.
    """
    if not host_src.exists():
        raise FileNotFoundError(f'Host source path does not exist: {host_src}')
    if not host_src.is_dir():
        raise AIVMError(f'Host source path is not a directory: {host_src}')

    # Run the sensitive-path guard before we resolve config or potentially
    # bootstrap a brand-new VM — refusing here avoids creating a VM only to
    # block on the attachment. Overlap checks run later, once we know which
    # VM and store we're targeting.
    from .safety import attachment_safety_preflight, warn_shared_home_attachment

    ok, _report = attachment_safety_preflight(
        host_src,
        yes=bool(yes),
        dry_run=bool(dry_run),
    )
    if not ok:
        raise AIVMError(
            f'Aborted: declined to attach sensitive path {host_src}.'
        )

    # The normal context loader takes a writable store lock, including on a
    # missing store. Preview a first VM before entering that path so resolving
    # a missing VM cannot create a configuration directory or lock file.
    if dry_run and bootstrap_missing_vm is not None:
        preview_scope = resolve_store_scope(config_opt)
        preview_store = inspect_store_for_preview(preview_scope.store_path)
        if not preview_store.vms:
            bootstrap_missing_vm(
                RuntimeError(
                    f'No VM definitions found in config store: '
                    f'{preview_scope.store_path}. Run `aivm config init` '
                    'then `aivm vm create` first.'
                )
            )

    try:
        context, cfg_path = resolve_context_for_code(
            config_opt=config_opt,
            vm_opt=vm_opt,
            host_src=host_src,
        )
        cfg = context.effective_cfg
    except RuntimeError as ex:
        if (
            'No VM definitions found in config store' not in str(ex)
            or bootstrap_missing_vm is None
        ):
            raise
        bootstrap_missing_vm(ex)
        context, cfg_path = resolve_context_for_code(
            config_opt=config_opt,
            vm_opt=vm_opt,
            host_src=host_src,
        )
        cfg = context.effective_cfg

    owner_principal_id = attachment_owner_for_context(context, cfg_path)
    existing_store = load_store(cfg_path)
    warn_shared_home_attachment(
        host_src,
        shared_vm=(
            sum(
                1
                for item in existing_store.principals
                if item.vm_name == cfg.vm.name
            )
            > 1
        ),
    )
    ok, _report = attachment_safety_preflight(
        host_src,
        existing_attachments=existing_store.attachments,
        vm_name=cfg.vm.name,
        yes=bool(yes),
        dry_run=bool(dry_run),
    )
    if not ok:
        raise AIVMError(
            f'Aborted: declined to add overlapping attachment {host_src} to VM {cfg.vm.name}.'
        )

    if attach_mode_opt or attach_access_opt:
        attachment = _resolve_attachment(
            cfg,
            cfg_path,
            host_src,
            guest_dst_opt,
            attach_mode_opt,
            attach_access_opt,
            owner_principal_id=owner_principal_id,
        )
    else:
        attachment = _resolve_attachment(
            cfg,
            cfg_path,
            host_src,
            guest_dst_opt,
            owner_principal_id=owner_principal_id,
        )
    reconcile = _reconcile_attached_vm(
        cfg,
        host_src,
        attachment,
        policy=ReconcilePolicy(
            ensure_firewall_opt=bool(ensure_firewall_opt),
            recreate_if_needed=bool(recreate_if_needed),
            dry_run=bool(dry_run),
            yes=bool(yes),
        ),
        config_store_path=cfg_path,
    )
    attachment = reconcile.attachment
    cached_ip = reconcile.cached_ip

    if (not dry_run) and maybe_offer_create_ssh_identity(
        cfg,
        yes=bool(yes),
        prompt_reason=(
            'Generate a dedicated SSH keypair so aivm can open SSH/VS Code '
            'sessions and provision the guest.'
        ),
    ):
        record_vm(
            cfg,
            cfg_path,
            reason=(
                f'Persist newly generated SSH identity paths for VM '
                f'{cfg.vm.name} before preparing the attached session.'
            ),
        )
        # The profile snapshot predates key creation; reload the persisted
        # principal/profile context rather than synthesizing a legacy identity.
        from ..services import load_vm_context_with_path

        context, _ = load_vm_context_with_path(
            str(cfg_path), vm_opt=cfg.vm.name, host_src=host_src
        )
        cfg = context.effective_cfg
        owner_principal_id = attachment_owner_for_context(context, cfg_path)

    if dry_run:
        return PreparedSession(
            context=context,
            cfg_path=cfg_path,
            host_src=host_src,
            attachment_mode=attachment.mode,
            share_source_dir=attachment.source_dir,
            share_tag=attachment.tag,
            share_guest_dst=attachment.guest_dst,
            ip=None,
            reg_path=None,
            meta_path=None,
        )

    # A new persistent record is staged before privileged replay so the
    # manifest has durable recovery coordinates. If sudo is denied before it
    # takes effect, we can discard only that unused registration.
    had_attachment = find_attachment_for_vm(
        load_store(cfg_path),
        host_src,
        cfg.vm.name,
        owner_principal_id=(owner_principal_id or None),
    ) is not None
    reg_path = _record_attachment(
        cfg,
        cfg_path,
        host_src=host_src,
        mode=attachment.mode,
        access=attachment.access,
        guest_dst=attachment.guest_dst,
        tag=attachment.tag,
        owner_principal_id=attachment.owner_principal_id,
        mirror_home=attachment.mirror_home,
    )

    ip = cached_ip if cached_ip else get_ip_cached(cfg)
    if ip:
        ssh_ok = bool(probe_ssh_ready(cfg, ip).ok)
    else:
        ssh_ok = False
    if not ssh_ok:
        ip = wait_for_ip(cfg, timeout_s=360, dry_run=False)
        wait_for_ssh(cfg, ip, timeout_s=300, dry_run=False)
    if not ip:
        raise RuntimeError('Could not resolve VM IP address.')
    mirror_home = resolve_mirror_home_enabled(
        attachment.mirror_home,
        context.profile.mirror_shared_home_folders,
        cfg.vm.mirror_shared_home_folders,
    )
    vm_was_running = bool(getattr(reconcile, 'vm_was_running', False))
    if attachment.mode in {
        ATTACHMENT_MODE_PERSISTENT,
        ATTACHMENT_MODE_DIRECT_VIRTIOFS,
        ATTACHMENT_MODE_SHARED_ROOT,
    }:
        _reg_for_aliases = load_store(cfg_path)
        _saved = find_attachment_for_vm(
            _reg_for_aliases,
            host_src,
            cfg.vm.name,
            owner_principal_id=(owner_principal_id or None),
        )
        _primary_aliases = list(_saved.host_lexical_paths) if _saved else []
        # Keep alias planning local; the persistent foreground inspector can
        # verify all derived links and the workspace in the same guest call.
        inspection_plan: list[tuple[str, str, bool]] | None = (
            [] if vm_was_running and attachment.mode == ATTACHMENT_MODE_PERSISTENT else None
        )
        _ensure_attachment_available_in_guest(
            cfg,
            host_src,
            attachment,
            ip,
            yes=bool(yes),
            dry_run=False,
            ensure_shared_root_host_side=(
                attachment.mode
                in {ATTACHMENT_MODE_SHARED_ROOT, ATTACHMENT_MODE_PERSISTENT}
                and not reconcile.shared_root_host_side_ready
            ),
            mirror_home=mirror_home,
            host_lexical_paths=_primary_aliases,
            inspection_plan=inspection_plan,
        )
        if attachment.mode == ATTACHMENT_MODE_PERSISTENT:
            host_exports_ready = False
            if reconcile.persistent_host_export_identity is not None:
                current_identity = directory_identity(str(host_src.resolve()))
                host_exports_ready = (
                    current_identity.dev, current_identity.ino
                ) == reconcile.persistent_host_export_identity
            try:
                _reconcile_persistent_attachments_in_guest(
                    cfg,
                    cfg_path,
                    ip,
                    dry_run=False,
                    host_exports_ready=host_exports_ready,
                    only_guest_dst=attachment.guest_dst,
                    preserve_live_mounts=vm_was_running,
                    symlink_checks=inspection_plan,
                )
            except SudoUnavailableError:
                if not had_attachment:
                    if _saved is not None:
                        _discard_unrealized_persistent_attachment(
                            cfg, cfg_path, attachment, expected_record=_saved
                        )
                raise
        if not vm_was_running:
            _restore_saved_vm_attachments(
                cfg,
                cfg_path,
                ip=ip,
                primary_attachment=attachment,
                yes=bool(yes),
                user_mirror_home_policy=context.profile.mirror_shared_home_folders,
                owner_principal_id=owner_principal_id,
            )
    else:
        _ensure_git_clone_attachment(
            cfg,
            host_src,
            attachment,
            ip,
            yes=bool(yes),
            dry_run=False,
        )
        # Apply companion-symlink and mirror-home behavior for git mode too.
        # The git clone creates the primary destination; symlinks come after.
        _apply_guest_derived_symlinks(
            cfg,
            ip,
            host_src,
            attachment,
            mirror_home=mirror_home,
        )
        if not vm_was_running:
            _restore_saved_vm_attachments(
                cfg,
                cfg_path,
                ip=ip,
                primary_attachment=None,
                yes=bool(yes),
                user_mirror_home_policy=context.profile.mirror_shared_home_folders,
                owner_principal_id=owner_principal_id,
            )
    return PreparedSession(
        context=context,
        cfg_path=cfg_path,
        host_src=host_src,
        attachment_mode=attachment.mode,
        share_source_dir=attachment.source_dir,
        share_tag=attachment.tag,
        share_guest_dst=attachment.guest_dst,
        ip=ip,
        reg_path=reg_path,
        meta_path=None,
    )
