"""Guest-side attachment helpers: symlinks, git clone, and SSH config management."""

from __future__ import annotations

import hashlib
import re
import shlex
from pathlib import Path, PurePosixPath

from loguru import logger

from aivm.config_scopes import guest_transport_from_effective_cfg

from ..attachment_schema import MIRROR_HOME_NO
from ..commands import CommandManager, Elided
from ..config import AgentVMConfig
from ..errors import AIVMError
from ..persistent_replay import GUEST_SYMLINK_BIN, attachment_symlink_python
from ..runtime import require_ssh_identity, ssh_base_args
from ..util import ensure_dir
from ..vm import ensure_share_mounted
from ..vm import ssh_config as mk_ssh_config
from ..vm.share import ResolvedAttachment
from .persistent import _prepare_persistent_attachment_host_and_vm
from .persistent.transport import (
    _guest_text_hash_check_script,
    _guest_text_sha256,
    _install_guest_text_if_changed,
)
from .resolve import (
    ATTACHMENT_ACCESS_RO,
    ATTACHMENT_MODE_DIRECT_VIRTIOFS,
    ATTACHMENT_MODE_PERSISTENT,
    ATTACHMENT_MODE_SHARED_ROOT,
    _compute_mirror_home_symlink,
    _default_primary_guest_dst,
    _host_symlink_lexical_path,
)
from .shared_root import (
    _ensure_shared_root_guest_bind,
    _ensure_shared_root_host_bind,
    _ensure_shared_root_vm_mapping,
)

log = logger


def _ensure_guest_symlink(
    cfg: AgentVMConfig,
    ip: str,
    *,
    symlink_path: str,
    target_path: str,
) -> None:
    """Safely ensure a symlink exists at symlink_path pointing to target_path on the guest.

    Safety rules:
    - path does not exist: create symlink
    - already a correct symlink (including an equivalent chain): no-op
    - empty directory: remove and replace with symlink
    - non-empty directory: warn and skip
    - regular file: warn and skip
    - symlink to wrong target: warn and skip
    """
    context = guest_transport_from_effective_cfg(cfg)
    ident = require_ssh_identity(context.ssh_identity_file)
    helper = GUEST_SYMLINK_BIN
    source = attachment_symlink_python()
    command = shlex.join([
        'sudo', '-n', helper, '--link', symlink_path, '--target', target_path,
    ])
    base = [
        'ssh',
        *ssh_base_args(ident, strict_host_key_checking='accept-new'),
        context.ssh_target(ip),
    ]
    mgr = CommandManager.current()
    # Check content and link in one read-only SSH round trip. Missing/outdated
    # helpers take the visible install path; healthy links never request repair.
    hash_check = _guest_text_hash_check_script(helper, _guest_text_sha256(source))
    with mgr.step(
        'Inspect guest attachment symlink',
        why='Verify the installed helper and link target before deciding whether repair is needed.',
    ):
        # SSH joins remote arguments with spaces. Keep these two short,
        # inspectable commands separate rather than eliding a long argument.
        res = mgr.run(
            [*base, hash_check + ' &&', command + ' --check'],
            sudo=False, role='read', check=False, capture=True,
            summary=f'Inspect guest symlink {symlink_path}',
        )
    if res.code == 1:
        _install_guest_text_if_changed(
            cfg, ip, target=helper, text=source,
            mode='0755', label='guest attachment symlink helper', dry_run=False,
        )
        res = mgr.run(
            [*base, command + ' --check'], sudo=False, role='read',
            check=False, capture=True,
            summary=f'Inspect guest symlink {symlink_path}',
        )
    if res.code == 10:
        with mgr.step(
            'Reconcile guest attachment symlink',
            why=f'Ensure {symlink_path} points to the attached path {target_path}.',
            approval_scope=f'guest-attachment-symlink:{cfg.vm.name}:{symlink_path}',
        ):
            res = mgr.run(
                [*base, command], sudo=False, role='modify',
                check=False, capture=True,
                summary=f'Reconcile guest symlink {symlink_path}',
            )
    if res.code not in (0, 3, 4, 5):
        log.warning(
            'Guest symlink setup failed for {} -> {}: {}',
            symlink_path,
            target_path,
            (res.stderr or res.stdout or '').strip(),
        )
        return
    stderr = (res.stderr or '').strip()
    if stderr and 'aivm-symlink-warn' in stderr:
        log.warning('{}', stderr.replace('aivm-symlink-warn: ', ''))


def _remove_guest_symlink_if_target(
    cfg: AgentVMConfig,
    ip: str,
    *,
    symlink_path: str,
    target_path: str,
) -> None:
    """Remove one AIVM-derived guest symlink only when it still matches.

    A read-only probe keeps the common already-absent case free of mutation
    approval.  The removal script rechecks the target immediately before
    unlinking so a changed/user-owned path is preserved.
    """
    context = guest_transport_from_effective_cfg(cfg)
    ident = require_ssh_identity(context.ssh_identity_file)
    link_q = shlex.quote(symlink_path)
    target_q = shlex.quote(target_path)
    mgr = CommandManager.current()
    base = [
        'ssh',
        *ssh_base_args(
            ident,
            strict_host_key_checking='accept-new',
        ),
        context.ssh_target(ip),
    ]
    probe_script = f'if [ -L {link_q} ]; then readlink -- {link_q}; fi'
    with mgr.intent(
        f'Inspect mirror-home symlink {symlink_path}',
        why='Remove only an AIVM-derived mirror that still points at this attachment.',
        role='read',
    ):
        probe = mgr.run(
            [*base, probe_script],
            sudo=False,
            role='read',
            check=False,
            capture=True,
        )
    if probe.code != 0 or (probe.stdout or '').strip() != target_path:
        return

    remove_script = (
        f'if [ -L {link_q} ] && [ "$(readlink -- {link_q})" = {target_q} ]; '
        f'then sudo -n rm -- {link_q}; fi'
    )
    with mgr.intent(
        f'Remove disabled mirror-home symlink {symlink_path}',
        why='Converge an explicit per-attachment mirror_home=no policy without touching unrelated guest paths.',
        role='modify',
    ):
        result = mgr.run(
            [*base, remove_script],
            sudo=False,
            role='modify',
            check=False,
            capture=True,
        )
    if result.code != 0:
        log.warning(
            'Guest mirror-home symlink cleanup failed for {} -> {}: {}',
            symlink_path,
            target_path,
            (result.stderr or result.stdout or '').strip(),
        )


def _mirror_home_symlink_paths(
    cfg: AgentVMConfig,
    host_src: Path,
    attachment: ResolvedAttachment,
) -> list[str]:
    """Return the unique mirror-home paths derived for one attachment."""
    guest_dst = attachment.guest_dst
    is_default_dst = guest_dst == _default_primary_guest_dst(host_src)
    if not is_default_dst:
        return []

    paths: list[str] = []
    lexical_mirror = _compute_mirror_home_symlink(
        cfg, host_src, guest_dst, is_default_dst=True
    )
    if lexical_mirror is not None:
        paths.append(lexical_mirror)

    current_lexical = _host_symlink_lexical_path(host_src)
    if current_lexical is not None:
        try:
            resolved_src = host_src.resolve()
        except OSError:
            return paths
        resolved_mirror = _compute_mirror_home_symlink(
            cfg, resolved_src, guest_dst, is_default_dst=True
        )
        if resolved_mirror is not None and resolved_mirror not in paths:
            paths.append(resolved_mirror)
    return paths


def _apply_guest_derived_symlinks(
    cfg: AgentVMConfig,
    ip: str,
    host_src: Path,
    attachment: ResolvedAttachment,
    *,
    mirror_home: bool,
    extra_lexical_paths: list[str] | tuple[str, ...] = (),
    inspection_plan: list[tuple[str, str, bool]] | None = None,
) -> None:
    """Create companion and mirror-home symlinks in the guest after attachment.

    Three cases are handled:

    1. Companion symlinks: for ``host_src`` itself (when its lexical form
       differs from the resolved guest_dst) and for every additional alias
       supplied via ``extra_lexical_paths`` (typically the persisted
       ``host_lexical_paths`` list from the attachment record). Each becomes
       a guest symlink at the lexical path pointing to the resolved guest_dst.
    2. Mirror-home (lexical): if mirror_home is enabled and the lexical host
       path is under the host home, create a symlink under the guest home at
       the same relative position.
    3. Mirror-home (resolved): when host_src is symlinked, also apply the
       mirror-home rule independently to the resolved host path, so both the
       lexical and resolved relative paths under the guest home point to guest_dst.

    Stale aliases are detected on a best-effort basis: when a recorded
    lexical path no longer resolves to the same canonical host_path, a
    warning is emitted and the symlink is still created at the lexical
    location. The mount itself stays correct (it lives at the canonical
    location); the alias may surface unexpected contents on the host if the
    symlink chain was rewired post-attach.

    Supplying inspection_plan collects (link, target, remove) operations for
    the shared foreground batch instead of contacting the guest here.
    """
    guest_dst = attachment.guest_dst
    canonical_host = str(host_src.resolve()) if host_src else ''

    def ensure_link(link: str, *, remove: bool = False) -> None:
        if inspection_plan is not None:
            inspection_plan.append((link, guest_dst, remove))
        else:
            action = _remove_guest_symlink_if_target if remove else _ensure_guest_symlink
            action(cfg, ip, symlink_path=link, target_path=guest_dst)

    # Build the unique set of lexical aliases to materialize. We start from
    # any caller-supplied list (the persisted aliases) and fold in the
    # current host_src's lexical form when it differs from the guest_dst.
    aliases: list[str] = []
    seen: set[str] = set()

    def _add_alias(p: str) -> None:
        if not p or p == guest_dst or p in seen:
            return
        seen.add(p)
        aliases.append(p)

    for alias in extra_lexical_paths or ():
        _add_alias(str(alias))
    current_lexical = _host_symlink_lexical_path(host_src)
    if current_lexical is not None:
        _add_alias(current_lexical)

    for alias in aliases:
        # Drift check: warn (but still create) if the recorded lexical alias
        # no longer resolves to the canonical host path. Mount itself remains
        # correct; the guest symlink may surface different host contents if
        # the link chain was rewired since the alias was recorded.
        if canonical_host:
            try:
                alias_resolved = str(Path(alias).resolve())
            except OSError:
                alias_resolved = ''
            if alias_resolved and alias_resolved != canonical_host:
                log.warning(
                    'Recorded lexical alias {} no longer resolves to '
                    'canonical host_path {} (now resolves to {}). Guest '
                    'symlink will still be created, but content under '
                    'this alias on the host has drifted.',
                    alias,
                    canonical_host,
                    alias_resolved,
                )
        ensure_link(alias)

    mirror_paths = _mirror_home_symlink_paths(cfg, host_src, attachment)
    if not mirror_home:
        # Explicit per-attachment opt-out owns cleanup of the derived links it
        # may have created while previously enabled. Inherited ``auto`` false
        # remains a no-op so the default path does not add SSH round trips.
        if attachment.mirror_home == MIRROR_HOME_NO:
            for mirror_path in mirror_paths:
                ensure_link(mirror_path, remove=True)
        return

    # 2/3. Mirror-home for the lexical and, when distinct, resolved host path.
    for mirror_path in mirror_paths:
        ensure_link(mirror_path)


def _upsert_ssh_config_entry(
    cfg: AgentVMConfig,
    *,
    dry_run: bool = False,
    yes: bool = False,
    forward_agent_socket: str = '',
) -> tuple[Path, bool]:
    cfg = cfg.expanded_paths()
    ssh_dir = Path.home() / '.ssh'
    ssh_cfg = ssh_dir / 'config'
    block_name = cfg.vm.name
    new_block = (
        f'# >>> aivm:{block_name} >>>\n'
        f'{mk_ssh_config(cfg, forward_agent_socket=forward_agent_socket).rstrip()}\n'
        f'# <<< aivm:{block_name} <<<\n'
    )
    if dry_run:
        log.info(
            'DRYRUN: update SSH config block for host {} in {}',
            block_name,
            ssh_cfg,
        )
        return ssh_cfg, False
    ensure_dir(ssh_dir)
    existing = ssh_cfg.read_text(encoding='utf-8') if ssh_cfg.exists() else ''
    pattern = re.compile(
        rf'(?ms)^# >>> aivm:{re.escape(block_name)} >>>\n.*?^# <<< aivm:{re.escape(block_name)} <<<\n?'
    )
    if pattern.search(existing):
        updated = pattern.sub(new_block, existing)
    else:
        sep = '' if not existing or existing.endswith('\n') else '\n'
        updated = f'{existing}{sep}{new_block}'
    if updated == existing:
        log.debug(
            "SSH config entry for host '{}' already up to date in {}",
            block_name,
            ssh_cfg,
        )
        return ssh_cfg, False
    CommandManager.current().confirm_file_update(
        yes=bool(yes),
        path=ssh_cfg,
        purpose=f"Update SSH config entry for host '{block_name}'.",
    )
    log.info('Writing SSH config entry to {}', ssh_cfg)
    ssh_cfg.write_text(updated, encoding='utf-8')
    return ssh_cfg, True


def _ensure_attachment_available_in_guest(
    cfg: AgentVMConfig,
    host_src: Path,
    attachment: ResolvedAttachment,
    ip: str,
    *,
    yes: bool,
    dry_run: bool,
    ensure_shared_root_host_side: bool,
    allow_disruptive_shared_root_rebind: bool = True,
    mirror_home: bool = False,
    host_lexical_paths: list[str] | tuple[str, ...] = (),
    inspection_plan: list[tuple[str, str, bool]] | None = None,
) -> None:
    """Make an attachment available at its guest destination for a running VM.

    This dispatcher hides the mode-specific reconciliation details from higher
    level workflows such as ``aivm attach``, ``aivm ssh``, and ``aivm code``.
    Depending on the attachment mode it will:

    * ensure a standard virtiofs share is mounted in the guest,
    * reconcile shared-root host and guest bind mounts, or
    * prepare guest-local Git plumbing for a git-mode attachment.

    The shared-root flags allow callers to distinguish between explicit attach
    flows, where disruptive host-side repair is acceptable, and automatic
    restore flows, where we prefer non-disruptive verification before touching
    an existing bind mount.

    If ``mirror_home`` is True and behavior conditions are met, a companion
    symlink under the guest home mirroring the host-home-relative path is created.
    """
    mgr = CommandManager.current()
    if attachment.mode == ATTACHMENT_MODE_DIRECT_VIRTIOFS:
        ensure_share_mounted(
            cfg,
            ip,
            guest_dst=attachment.guest_dst,
            tag=attachment.tag,
            read_only=(attachment.access == ATTACHMENT_ACCESS_RO),
            dry_run=dry_run,
        )
    elif attachment.mode == ATTACHMENT_MODE_PERSISTENT:
        with mgr.intent(
            'Prepare persistent-root mapping',
            why='Ensure the persistent-root host export and VM virtiofs device are ready before replaying guest-visible persistent mounts.',
            role='modify',
        ):
            if ensure_shared_root_host_side:
                _prepare_persistent_attachment_host_and_vm(
                    cfg,
                    attachment,
                    dry_run=dry_run,
                    vm_running=True,
                )
    elif attachment.mode == ATTACHMENT_MODE_SHARED_ROOT:
        with mgr.intent(
            f'Attach and reconcile {attachment.mode.value!r} mapping',
            why='Ensure the requested host folder is exposed to the VM and bound to the requested guest destination.',
            role='modify',
        ):
            if ensure_shared_root_host_side:
                _ensure_shared_root_host_bind(
                    cfg,
                    attachment,
                    yes=bool(yes),
                    dry_run=dry_run,
                    allow_disruptive_rebind=allow_disruptive_shared_root_rebind,
                )
                _ensure_shared_root_vm_mapping(
                    cfg,
                    yes=bool(yes),
                    dry_run=dry_run,
                    vm_running=True,
                )
            _ensure_shared_root_guest_bind(
                cfg,
                ip,
                attachment,
                dry_run=dry_run,
            )
    else:
        _ensure_git_clone_attachment(
            cfg,
            host_src,
            attachment,
            ip,
            yes=bool(yes),
            dry_run=dry_run,
        )

    if dry_run:
        return

    # After primary attachment is ready, create companion and mirror-home symlinks.
    _apply_guest_derived_symlinks(
        cfg,
        ip,
        host_src,
        attachment,
        mirror_home=mirror_home,
        extra_lexical_paths=host_lexical_paths,
        inspection_plan=inspection_plan,
    )


def _git_repo_context(host_src: Path) -> tuple[Path, Path]:
    probe = CommandManager.current().run(
        ['git', '-C', str(host_src), 'rev-parse', '--show-toplevel'],
        role='read',
        sudo=False,
        check=False,
        capture=True,
    )
    if probe.code != 0:
        raise AIVMError(
            f'Git attachment mode requires a Git worktree: {host_src}'
        )
    repo_root = Path((probe.stdout or '').strip()).resolve()
    rel = host_src.resolve().relative_to(repo_root)
    return repo_root, rel


def _guest_repo_root_for_attachment(
    attachment: ResolvedAttachment, repo_rel: Path
) -> str:
    guest_target = PurePosixPath(attachment.guest_dst)
    guest_root = guest_target
    for _ in repo_rel.parts:
        guest_root = guest_root.parent
    return str(guest_root)


def _git_attachment_remote_name(cfg: AgentVMConfig, repo_root: Path) -> str:
    stem = re.sub(r'[^a-z0-9]+', '-', cfg.vm.name.lower()).strip('-') or 'vm'
    digest = hashlib.sha1(str(repo_root).encode('utf-8')).hexdigest()[:8]
    return f'aivm-{stem}-{digest}'


def _upsert_host_git_remote(
    repo_root: Path,
    *,
    remote_name: str,
    remote_url: str,
) -> tuple[Path, bool]:
    """Ensure a host Git remote exists with the requested URL.

    "Upsert" means insert+update: update if the remote already exists,
    otherwise register it.  Returns ``(git_config_path, changed)`` where
    ``changed`` is ``True`` only when this function adds or updates the remote
    entry.
    """
    mgr = CommandManager.current()
    git_dir_probe = mgr.run(
        [
            'git',
            '-C',
            str(repo_root),
            'rev-parse',
            '--path-format=absolute',
            '--git-common-dir',
        ],
        role='read',
        sudo=False,
        check=False,
        capture=True,
    )
    if git_dir_probe.code != 0:
        msg = (git_dir_probe.stderr or git_dir_probe.stdout).strip()
        raise RuntimeError(
            'Could not locate Git config for host repository.\n'
            f'Repo: {repo_root}\n'
            f'Git said: {msg}'
        )
    git_cfg = Path((git_dir_probe.stdout or '').strip()) / 'config'
    probe = mgr.run(
        ['git', '-C', str(repo_root), 'remote', 'get-url', remote_name],
        role='read',
        sudo=False,
        check=False,
        capture=True,
    )
    existing_url = (probe.stdout or '').strip() if probe.code == 0 else ''
    if existing_url == remote_url:
        return git_cfg, False
    if existing_url:
        purpose = (
            f"Update Git remote '{remote_name}' URL from '{existing_url}' to "
            f"'{remote_url}'."
        )
        cmd = [
            'git',
            '-C',
            str(repo_root),
            'remote',
            'set-url',
            remote_name,
            remote_url,
        ]
    else:
        purpose = (
            f"Register Git remote '{remote_name}' with URL '{remote_url}'."
        )
        cmd = [
            'git',
            '-C',
            str(repo_root),
            'remote',
            'add',
            remote_name,
            remote_url,
        ]
    # The command carries the consent: `git remote` writes the user's repo
    # config, so the write guard already confirms it. Calling
    # confirm_file_update here as well would ask twice for one action. The
    # path and reason move into the preview so nothing is lost by having one
    # prompt instead of two.
    mgr.run(
        cmd,
        sudo=False,
        role='modify',
        check=True,
        capture=True,
        summary=purpose,
        detail=f'writes {git_cfg}',
    )
    return git_cfg, True


def _ensure_guest_git_repo(
    cfg: AgentVMConfig,
    guest_repo_root: str,
) -> None:
    context = guest_transport_from_effective_cfg(cfg)
    ident = require_ssh_identity(context.ssh_identity_file)
    root_q = shlex.quote(guest_repo_root)
    user_q = shlex.quote(context.guest_user)
    # Use sudo to create the full repo root path in case the parent dirs are
    # outside the guest home and not user-writable (e.g. /home/joncrall/code/repo).
    # Only chown the repo root leaf itself — never recursively chown parent trees.
    script = (
        f'if ! mkdir -p {root_q} 2>/dev/null; then '
        f'sudo -n mkdir -p {root_q} && sudo -n chown {user_q}:{user_q} {root_q}; fi && '
        f'if [ ! -d {shlex.quote(guest_repo_root + "/.git")} ]; then '
        f'git init {root_q} >/dev/null; '
        f'fi && '
        f'git -C {root_q} config receive.denyCurrentBranch updateInstead'
    )
    res = CommandManager.current().run(
        [
            'ssh',
            *ssh_base_args(ident, strict_host_key_checking='accept-new'),
            cfg.vm.name,
            script,
        ],
        sudo=False,
        role='modify',
        check=False,
        capture=True,
    )
    if res.code != 0:
        raise RuntimeError(
            'Failed to prepare guest Git repo for attachment.\n'
            f'Guest repo: {guest_repo_root}\n'
            f'Error: {(res.stderr or res.stdout).strip()}'
        )


def _ensure_git_clone_attachment(
    cfg: AgentVMConfig,
    host_src: Path,
    attachment: ResolvedAttachment,
    ip: str,
    *,
    yes: bool,
    dry_run: bool,
) -> tuple[Path, str, str]:
    del ip
    repo_root, repo_rel = _git_repo_context(host_src)
    guest_repo_root = _guest_repo_root_for_attachment(attachment, repo_rel)
    remote_name = _git_attachment_remote_name(cfg, repo_root)
    remote_url = f'{cfg.vm.name}:{guest_repo_root}'
    ssh_cfg, _ = _upsert_ssh_config_entry(cfg, dry_run=dry_run, yes=yes)
    git_cfg, _ = _upsert_host_git_remote(
        repo_root,
        remote_name=remote_name,
        remote_url=remote_url,
    )
    if dry_run:
        return repo_root, ssh_cfg.as_posix(), git_cfg.as_posix()

    _ensure_guest_git_repo(cfg, guest_repo_root)
    return repo_root, str(ssh_cfg), str(git_cfg)
