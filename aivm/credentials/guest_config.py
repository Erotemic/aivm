"""Shared guest-side file/config transport for repository credentials.

This module contains no credential authority or key-lifecycle policy.  It
provides a neutral transport seam for credential subsystems that need to
install derived guest files through AIVM SSH/Git include points.
"""

from __future__ import annotations

import hashlib
import shlex
from pathlib import Path

from aivm.config_scopes import guest_transport_from_effective_cfg

from ..commands import CommandExecution, CommandManager, CommandResult, Elided
from ..config import AgentVMConfig
from ..errors import AIVMError
from ..runtime import (
    require_ssh_identity,
    ssh_base_args,
    ssh_forward_agent_socket_args,
)

_SSH_INCLUDE = 'Include ~/.ssh/aivm.d/*.conf'
_CHECK_FRAME = 'AIVM-GUEST-CHECKS-V1:'
# Keep the generated remote command well below Linux's per-argument limit,
# including SSH's remote shell invocation. Large inventories use serial checks.
_MAX_BATCH_BYTES = 64 * 1024


def guest_ssh_command(
    cfg: AgentVMConfig,
    ip: str,
    script: str,
    *,
    forward_agent_socket: Path | str | None = None,
) -> list[str]:
    """Build an SSH command to the guest, optionally forwarding one agent.

    The VM login key and repository agent remain separate capabilities even
    though OpenSSH requires the forwarded socket to be selected as its local
    ``IdentityAgent`` before it will request forwarding.  The centralized
    forwarding args force ``AddKeysToAgent=no`` and callers use an explicit VM
    ``IdentityFile`` with ``IdentitiesOnly=yes``, so the dedicated agent is
    transported without absorbing or offering the VM login identity.
    """
    context = guest_transport_from_effective_cfg(cfg)
    ident = require_ssh_identity(context.ssh_identity_file)
    args: list[str] = ['ssh']
    if forward_agent_socket is not None:
        args.extend(ssh_forward_agent_socket_args(str(forward_agent_socket)))
    args.extend(
        ssh_base_args(
            ident,
            strict_host_key_checking='accept-new',
            connect_timeout=15,
            batch_mode=True,
        )
    )
    args.extend([context.ssh_target(ip), script])
    return args


def submit_guest(
    cfg: AgentVMConfig,
    ip: str,
    *,
    script: str,
    manager: CommandManager,
    role: str,
    summary: str,
    input_text: str | None = None,
    check: bool = True,
    forward_agent_socket: Path | str | None = None,
) -> CommandExecution:
    return manager.submit(
        guest_ssh_command(
            cfg,
            ip,
            script,
            forward_agent_socket=forward_agent_socket,
        ),
        sudo=False,
        role='read' if role == 'read' else 'modify',
        check=check,
        capture=True,
        input_text=input_text,
        summary=summary,
    )


def run_guest(
    cfg: AgentVMConfig,
    ip: str,
    *,
    script: str,
    manager: CommandManager,
    role: str,
    summary: str,
    input_text: str | None = None,
    check: bool = True,
    forward_agent_socket: Path | str | None = None,
) -> CommandResult:
    return submit_guest(
        cfg,
        ip,
        script=script,
        manager=manager,
        role=role,
        summary=summary,
        input_text=input_text,
        check=check,
        forward_agent_socket=forward_agent_socket,
    ).result()


def inspect_guest_checks(
    cfg: AgentVMConfig,
    ip: str,
    *,
    checks: tuple[str, ...],
    manager: CommandManager,
) -> tuple[bool, ...] | None:
    """Run read-only shell checks over one SSH connection.

    Each check runs in its own shell so ``exit``, variables and ``set -e``
    retain their standalone semantics. A completed nonzero check is not a
    successful observation. Missing, duplicate or malformed replies and SSH
    failures abort inspection, rather than authorizing a repair. ``None``
    means the command would be too large and should be inspected serially.
    """
    if not checks:
        return ()
    commands = ['set -eu; statuses="";']
    for check_script in checks:
        commands.append(
            f'if sh -c {shlex.quote(check_script)}; '
            'then statuses="$statuses ok"; '
            'else statuses="$statuses drift"; fi;'
        )
    commands.append(f'printf "{_CHECK_FRAME}%s\\n" "$statuses"')
    script = ' '.join(commands)
    if len(script.encode('utf-8')) > _MAX_BATCH_BYTES:
        return None
    result = run_guest(
        cfg,
        ip,
        script=Elided(script, 'guest credential routing inspection script'),
        manager=manager,
        role='read',
        summary=f'Inspect guest credential routing ({len(checks)} checks)',
        check=False,
    )
    if result.code != 0:
        raise AIVMError(
            'Guest credential routing inspection failed '
            f'(exit {result.code}); retry after checking SSH connectivity.'
        )
    # Shell startup chatter is not a check result. Require exactly one complete
    # frame and reject partial/duplicate frames instead of guessing at drift.
    frames = [
        line.removeprefix(_CHECK_FRAME)
        for line in result.stdout.splitlines()
        if line.startswith(_CHECK_FRAME)
    ]
    if len(frames) == 1:
        statuses = frames[0].split()
        if len(statuses) == len(checks) and all(
            status in {'ok', 'drift'} for status in statuses
        ):
            return tuple(status == 'ok' for status in statuses)
    raise AIVMError(
        'Guest credential routing inspection returned an invalid result; '
        'retry with -vv to inspect the SSH command.'
    )


def install_guest_file(
    cfg: AgentVMConfig,
    ip: str,
    *,
    relpath: str,
    text: str,
    mode: str,
    manager: CommandManager,
    label: str,
) -> None:
    rel_q = shlex.quote(relpath)
    mode_q = shlex.quote(mode)
    script = (
        'set -eu; umask 077; '
        f'target="$HOME"/{rel_q}; '
        'mkdir -p "$(dirname "$target")"; '
        'tmp="$(mktemp)"; '
        'cat > "$tmp"; '
        f'chmod {mode_q} "$tmp"; '
        'mv "$tmp" "$target"'
    )
    submit_guest(
        cfg,
        ip,
        script=script,
        manager=manager,
        role='modify',
        summary=f'Install guest {label}',
        input_text=text,
    )


def guest_file_check_script(*, relpath: str, text: str, mode: str) -> str:
    """Inspect a derived guest file's content and mode without changing it."""
    rel_q = shlex.quote(relpath)
    mode_q = shlex.quote(mode)
    digest = hashlib.sha256(text.encode('utf-8')).hexdigest()
    digest_q = shlex.quote(digest)
    return (
        'set -eu; '
        f'target="$HOME"/{rel_q}; '
        '[ -f "$target" ] || exit 1; '
        f'[ "$(stat -c %a "$target")" = {mode_q} ] || exit 1; '
        f'printf "%s  %s\n" {digest_q} "$target" '
        '| sha256sum --check --status -'
    )


def install_guest_file_if_changed(
    cfg: AgentVMConfig,
    ip: str,
    *,
    relpath: str,
    text: str,
    mode: str,
    manager: CommandManager,
    label: str,
) -> bool:
    """Install one derived guest file when its content or mode drifts."""
    check_script = guest_file_check_script(
        relpath=relpath, text=text, mode=mode,
    )
    check = run_guest(
        cfg,
        ip,
        script=check_script,
        manager=manager,
        role='read',
        summary=f'Check guest {label} content and mode',
        check=False,
    )
    if check.code == 0:
        return False
    install_guest_file(
        cfg,
        ip,
        relpath=relpath,
        text=text,
        mode=mode,
        manager=manager,
        label=label,
    )
    return True


def guest_managed_includes_check_script(*, git_include: str) -> str:
    """Inspect the shared SSH include and the subsystem's own Git include."""
    ssh_include_q = shlex.quote(_SSH_INCLUDE)
    git_include_q = shlex.quote(git_include)
    return (
        'set -eu; '
        'ssh_config="$HOME/.ssh/config"; '
        f'grep -Fqx {ssh_include_q} "$ssh_config" 2>/dev/null; '
        'git config --global --get-all include.path 2>/dev/null '
        f'| grep -Fqx {git_include_q}'
    )


def ensure_guest_managed_includes(
    cfg: AgentVMConfig,
    ip: str,
    *,
    git_include: str,
    manager: CommandManager,
) -> None:
    """Ensure one credential system's managed SSH/Git config is included.

    SSH uses the shared ``~/.ssh/aivm.d/*.conf`` wildcard, while each
    credential subsystem owns a distinct Git include file.
    """
    check_script = guest_managed_includes_check_script(git_include=git_include)
    ready = run_guest(
        cfg,
        ip,
        script=check_script,
        manager=manager,
        role='read',
        summary='Check AIVM-managed SSH and Git credential includes',
        check=False,
    )
    if ready.code == 0:
        return
    ssh_include_q = shlex.quote(_SSH_INCLUDE)
    git_include_q = shlex.quote(git_include)
    script = (
        'set -eu; umask 077; '
        'mkdir -p "$HOME/.ssh/aivm.d" "$HOME/.config/aivm"; '
        'ssh_config="$HOME/.ssh/config"; '
        'if [ -L "$ssh_config" ]; then '
        f'if ! grep -Fqx {ssh_include_q} "$ssh_config" 2>/dev/null; then '
        'printf "%s\\n" '
        '"AIVM refuses to replace symlinked ~/.ssh/config; add the exact managed include to its target or replace the symlink." >&2; '
        'exit 78; fi; '
        'elif [ -e "$ssh_config" ] && [ ! -f "$ssh_config" ]; then '
        'printf "%s\\n" '
        '"AIVM requires ~/.ssh/config to be a regular file." >&2; '
        'exit 78; '
        'else '
        'touch "$ssh_config"; chmod 600 "$ssh_config"; '
        f'if ! grep -Fqx {ssh_include_q} "$ssh_config"; then '
        'tmp="$(mktemp)"; '
        f'printf "%s\\n" {ssh_include_q} > "$tmp"; '
        'cat "$ssh_config" >> "$tmp"; '
        'mv "$tmp" "$ssh_config"; chmod 600 "$ssh_config"; fi; '
        'fi; '
        'if ! git config --global --get-all include.path 2>/dev/null '
        f'| grep -Fqx {git_include_q}; then '
        f'git config --global --add include.path {git_include_q}; fi'
    )
    submit_guest(
        cfg,
        ip,
        script=script,
        manager=manager,
        role='modify',
        summary='Enable AIVM-managed SSH and Git credential includes',
    )
