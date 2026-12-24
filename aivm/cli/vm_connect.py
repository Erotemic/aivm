"""VM SSH/code connection CLI command implementations."""

from __future__ import annotations

import json
import os
import shlex
import socket
import sys
from functools import partial
from pathlib import Path
from typing import Any, Literal

import kwconf
from loguru import logger as log

from ..attachments.guest import _upsert_ssh_config_entry
from ..attachments.persistent.transport import _install_guest_text_if_changed
from ..attachments.resolve import logical_absolute_path
from ..attachments.session import _prepare_attached_session
from ..commands import CommandManager, shell_join
from ..config import default_host_label, default_vm_name
from ..config_scopes import ResolvedVMContext
from ..config_store import (
    find_principal,
    inspect_store_for_preview,
    load_store,
)
from ..credentials.agent_transport import (
    AgentForwarding,
    prepare_agent_forwarding,
)
from ..errors import AIVMError
from ..host import HostCapability, ensure_host_capability
from ..runtime import (
    require_ssh_identity,
    ssh_base_args,
    ssh_forward_agent_socket_args,
)
from ..scoped_store import load_scope_store, resolve_store_scope
from ..services import PreparedSession, cfg_path, load_cfg
from ..tunnel_helper import (
    DEFAULT_TMUX_SESSION,
    TUNNEL_HELPER_PATH,
    tunnel_helper_source,
)
from ..util import which
from ..vm import create_ops, wait_for_ip
from ..vm import ssh_config as mk_ssh_config
from ..vm.provision import provision_guest_requirements
from ._common import _BaseCommand


class _FirstRunPreviewComplete(Exception):
    """A first-run launcher preview finished without creating a VM context."""


def _bootstrap_vm_for_folder(
    ex: RuntimeError,
    *,
    config_opt: str | None,
    vm_opt: str,
    host_src: Path,
    guest_dst_opt: str,
    attach_mode_opt: str,
    attach_access_opt: str,
    yes: bool,
    dry_run: bool,
) -> None:
    """Consent flow for ``aivm code``/``ssh`` hitting a store with no VMs.

    Offers (or, with ``--yes``, performs) ``config init`` + ``vm create`` so
    the folder-oriented entry points can bootstrap a first VM. Passed into
    :func:`_prepare_attached_session` as its ``bootstrap_missing_vm`` hook;
    ``ex`` is the resolution error that triggered the bootstrap.
    """
    msg = str(ex)
    prefix = 'No VM definitions found in config store: '
    missing_store_path = cfg_path(config_opt)
    if msg.startswith(prefix):
        tail = msg[len(prefix) :]
        # Avoid brittle regex parsing: split at our known guidance suffix.
        store_str = tail.split('. Run `aivm config init`', 1)[0].strip()
        if store_str:
            missing_store_path = Path(store_str).expanduser().resolve()
    missing_store = (
        inspect_store_for_preview(missing_store_path)
        if dry_run else load_store(missing_store_path)
    )
    need_init = missing_store.defaults is None
    if dry_run:
        vm_name = (
            vm_opt
            or (
                missing_store.defaults.vm.name
                if missing_store.defaults is not None
                else ''
            )
            or default_vm_name()
        )
        print(f'DRYRUN: no managed VM exists in {missing_store_path}.')
        if need_init:
            if config_opt is None:
                print(
                    'DRYRUN: would choose the initial machine-store scope '
                    '(shared by default with --yes), prepare host permissions, '
                    'and initialize configuration and an SSH identity if needed.'
                )
            else:
                print(
                    'DRYRUN: would initialize configuration defaults and '
                    'an SSH identity if needed.'
                )
        print(
            f'DRYRUN: would check VM lifecycle prerequisites and create '
            f'VM {vm_name!r} from configuration defaults.'
        )
        print(
            f'DRYRUN: would attach {host_src} to the new VM '
            f'(mode={attach_mode_opt or "default"}, '
            f'access={attach_access_opt or "default"}, '
            f'guest path={guest_dst_opt or str(host_src)}).'
        )
        print(
            'DRYRUN: prerequisites have not been verified; no changes made. '
            'Run without --dry-run to perform these steps.'
        )
        raise _FirstRunPreviewComplete
    if not yes:
        if not sys.stdin.isatty():
            raise AIVMError(
                'No managed VM found for this folder. Re-run with --yes to create one automatically.'
            ) from ex
        print('No managed VM found for this folder.')
        if need_init:
            prompt = 'Run `aivm config init` and `aivm vm create` now? [Y/n]: '
        else:
            prompt = 'Run `aivm vm create` now using existing config defaults? [Y/n]: '
        ans = input(prompt).strip().lower()
        if ans not in {'', 'y', 'yes'}:
            raise AIVMError('Aborted by user.') from ex
    # The first-VM bootstrap is one composite transaction.  Prepare its host
    # capability before config init performs the unmanaged-domain collision
    # check, which itself requires the libvirt client.  ``vm create`` repeats
    # this idempotent precondition so it remains safe when called directly.
    ensure_host_capability(
        HostCapability.VM_LIFECYCLE,
        yes=yes,
        dry_run=dry_run,
    )
    if need_init:
        from .config.init import initialize_config_defaults

        init_rc = initialize_config_defaults(
            # Preserve the caller's original selection.  Passing the currently
            # resolved missing path would freeze a fresh implicit install onto
            # the personal fallback before config init can ask shared vs
            # personal.
            config_opt=config_opt,
            yes=yes,
            defaults=yes,
            force=False,
            standalone_guidance=False,
        )
        if init_rc != 0:
            raise AIVMError(
                'Could not initialize config defaults for VM creation.'
            ) from ex
        # The first init may have established the shared root, changing the
        # implicit store resolution.  Creation must consume the authority init
        # actually selected, not the pre-init fallback path from the error.
        missing_store_path = cfg_path(config_opt)
    create_ops.create_vm_from_defaults(
        missing_store_path,
        vm_override=vm_opt if vm_opt else None,
        set_default=False,
        force=False,
        dry_run=dry_run,
        yes=yes,
        configuration_reviewed=need_init and not yes,
        initial_attachment_host_src=host_src,
        initial_attachment_guest_dst=guest_dst_opt,
        initial_attachment_mode=attach_mode_opt,
        initial_attachment_access=attach_access_opt,
    )


class VMWaitIPCLI(_BaseCommand):
    """Wait for and print the VM IPv4 address."""

    timeout: int = kwconf.Value(360, parser=int, help='Timeout seconds.')
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg = load_cfg(args.config)
        mgr = CommandManager.current()
        with mgr.intent(
            f'Wait for IP for {cfg.vm.name}',
            why='Inspect the VM networking state until an IPv4 address is available.',
            role='read',
        ):
            print(
                wait_for_ip(
                    cfg,
                    timeout_s=args.timeout,
                    dry_run=args.dry_run,
                )
            )
        return 0


class VMSshConfigCLI(_BaseCommand):
    """Print an SSH config stanza for easy VM access."""

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        print(mk_ssh_config(load_cfg(args.config)))
        return 0


def _vscode_can_open_locally() -> tuple[bool, str | None]:
    """Decide whether launching VS Code locally with ``code --remote`` makes sense.

    Returns ``(True, None)`` when we should run the local ``code`` binary.
    Returns ``(False, reason)`` when the launch would either fail or open a
    window on the wrong machine — in that case the CLI prints a connection
    recipe instead so the user can connect from their actual workstation.

    Rule:
      * ``SSH_CONNECTION`` set means this process is running on a remote
        machine. Even when ``VSCODE_IPC_HOOK_CLI`` is also set, the target VM
        is usually behind libvirt NAT on that remote host, so a local
        ``ssh-remote+<vm>`` connection from the user's workstation probably
        cannot reach the VM IP or the remote host's SSH config entry. Skip the
        direct launch and print tunnel / ProxyJump guidance instead.
      * Otherwise, missing ``code`` on PATH: nothing to launch. Skip.
      * Otherwise: assume local desktop; launch.
    """
    if os.environ.get('SSH_CONNECTION'):
        return False, 'running in an SSH session (SSH_CONNECTION set)'
    if which('code') is None:
        return False, 'VS Code CLI `code` not found on PATH'
    return True, None


def _remote_tunnel_name(cfg: Any) -> str:
    """Return a stable VS Code tunnel name for a VM on this hypervisor."""
    safe_host = default_host_label(socket.gethostname())
    vm_name = str(cfg.vm.name or '').strip() or 'aivm'
    # New default VM names already include the host label, which also keeps the
    # guest hostname and SSH alias canonical. Preserve that name instead of
    # doubling the host suffix in VS Code Remote Tunnels.
    if vm_name.endswith(f'-{safe_host}'):
        return vm_name
    return f'{vm_name}-{safe_host}'


_TUNNEL_TMUX_SESSION = DEFAULT_TMUX_SESSION


def _ensure_guest_tunnel_helper(
    context: ResolvedVMContext,
    ip: str,
) -> None:
    """Install the inspectable guest tunnel helper when its content changed."""
    _install_guest_text_if_changed(
        context.effective_cfg,
        ip,
        target=TUNNEL_HELPER_PATH,
        text=tunnel_helper_source(),
        mode='0755',
        label='VS Code tunnel helper',
        dry_run=False,
    )


def _remote_tunnel_missing_commands(
    context: ResolvedVMContext,
    ip: str,
) -> tuple[str, ...]:
    """Return missing guest commands required by ``code --tunnel``."""
    ident = require_ssh_identity(context.profile.ssh_identity_file)
    remote = f'{shlex.quote(TUNNEL_HELPER_PATH)} check'
    result = CommandManager.current().run(
        [
            'ssh',
            *ssh_base_args(ident),
            context.ssh_target(ip),
            remote,
        ],
        sudo=False,
        role='read',
        user_driven=True,
        check=True,
        capture=True,
        summary='Check VS Code tunnel prerequisites',
        detail=f'guest_helper={TUNNEL_HELPER_PATH}',
    )
    try:
        payload = json.loads(result.stdout.strip())
        missing_raw = payload['missing']
        if not isinstance(missing_raw, list):
            raise TypeError('missing is not a list')
        missing = tuple(str(name) for name in missing_raw)
    except (json.JSONDecodeError, KeyError, TypeError) as ex:
        raise AIVMError(
            'Guest VS Code tunnel helper returned an invalid prerequisite report.'
        ) from ex
    unexpected = sorted(set(missing) - {'tmux', 'code'})
    if unexpected:
        raise AIVMError(
            'Guest VS Code tunnel helper reported unknown prerequisite(s): '
            + ', '.join(unexpected)
        )
    return missing


def _ensure_remote_tunnel_prerequisites(
    context: ResolvedVMContext,
    ip: str,
) -> None:
    """One-shot provision only what the requested tunnel workflow is missing."""
    missing = _remote_tunnel_missing_commands(context, ip)
    if not missing:
        return

    cfg = context.effective_cfg
    if not cfg.provision.enabled:
        raise AIVMError(
            'VS Code tunnel prerequisites are missing in the guest ('
            + ', '.join(missing)
            + '), but guest provisioning is disabled. Install them manually '
            'or enable [provision].enabled.'
        )

    log.info(
        'VS Code tunnel prerequisites missing in guest: {}. Installing them '
        'for this tunnel request.',
        ', '.join(missing),
    )
    provision_guest_requirements(
        cfg,
        ip,
        packages=('tmux',) if 'tmux' in missing else (),
        tools=('code',) if 'code' in missing else (),
        dry_run=False,
    )
    remaining = _remote_tunnel_missing_commands(context, ip)
    if remaining:
        raise AIVMError(
            'VS Code tunnel prerequisites are still missing after install: '
            + ', '.join(remaining)
        )


def _start_remote_tunnel_session(
    context: ResolvedVMContext,
    ip: str,
    guest_path: str,
    tunnel_name: str,
) -> None:
    """Idempotently ensure prerequisites and start the guest tunnel session."""
    _ensure_guest_tunnel_helper(context, ip)
    _ensure_remote_tunnel_prerequisites(context, ip)
    ident = require_ssh_identity(context.profile.ssh_identity_file)
    remote = shell_join(
        [
            TUNNEL_HELPER_PATH,
            'start',
            '--guest-path',
            guest_path,
            '--name',
            tunnel_name,
            '--session',
            _TUNNEL_TMUX_SESSION,
        ]
    )
    cmd = [
        'ssh',
        *ssh_base_args(ident),
        context.ssh_target(ip),
        remote,
    ]
    CommandManager.current().run(
        cmd,
        sudo=False,
        user_driven=True,
        role='modify',
        check=True,
        capture=False,
        summary='Start VS Code tunnel session',
        detail=f'guest_helper={TUNNEL_HELPER_PATH} guest_path={guest_path}',
    )


def _attach_remote_tunnel_session(context: ResolvedVMContext, ip: str) -> int:
    """Interactively attach to the ``aivm-tunnel`` tmux session in the guest.

    Replaces the current process through :class:`CommandManager` so stdio,
    signals, and TTY handling match a plain ``ssh -t`` invocation.
    """
    ident = require_ssh_identity(context.profile.ssh_identity_file)
    cmd = [
        'ssh',
        '-t',
        *ssh_base_args(ident),
        context.ssh_target(ip),
        f'tmux attach -t {shlex.quote(_TUNNEL_TMUX_SESSION)}',
    ]
    CommandManager.current().replace_process(
        cmd,
        role='modify',
        summary='Attach to the guest VS Code tunnel session',
    )
    return 0


def _print_remote_session_recipe(
    context: ResolvedVMContext,
    session: Any,
    ssh_cfg: Any,
    ssh_cfg_updated: bool,
    reason: str,
) -> None:
    """Print a connect-from-workstation recipe in lieu of launching code."""
    cfg = context.effective_cfg
    vm_name = context.machine.vm.name
    guest_path = session.share_guest_dst
    tunnel_name = _remote_tunnel_name(cfg)
    tunnel_cmd = (
        f'cd {shlex.quote(guest_path)} && '
        f'code tunnel --name {shlex.quote(tunnel_name)} '
        '--accept-server-license-terms'
    )
    print()
    print(f'Skipping VS Code launch: {reason}.')
    print('The VM is up and the share is attached, but this shell appears to')
    print("be on a remote hypervisor. The VM IP is usually on that host's")
    print('private libvirt/NAT network, so a direct Remote-SSH connection from')
    print('your workstation may not be able to reach it.')
    print()
    print('Recommended: use a VS Code tunnel hosted from inside the VM.')
    print()
    print('  # Run this on the remote host to start the tunnel inside the VM:')
    print(f'  ssh {shlex.quote(vm_name)} {shlex.quote(tunnel_cmd)}')
    print()
    print('  # Then, on your local VS Code Desktop:')
    print('  #   1. Install/enable the Remote - Tunnels extension:')
    print('  #        code --install-extension ms-vscode.remote-server')
    print(
        '  #   2. Sign in with the same GitHub/Microsoft account used by the tunnel.'
    )
    print('  #   3. Open: Remote Explorer: Focus on Remotes (Tunnels/SSH) View')
    print(f'  #   4. Under Tunnels, connect to: {tunnel_name}')
    print()
    print('Alternative: Remote-SSH can work only if your workstation can reach')
    print(
        'the VM, for example with a local SSH config entry that uses ProxyJump'
    )
    print(
        'through this remote host. The plain VM IP below is normally reachable'
    )
    print('from the remote host, not directly from your workstation.')
    print()
    print('  # Plain SSH shell on the guest from this remote host:')
    print(f'  ssh {vm_name}')
    print()
    print(f'  VM:      {vm_name}')
    print(f'  Host:    {session.ip}')
    print(f'  User:    {context.guest_user}')
    print(f'  Path:    {guest_path}')
    print(f'  Tunnel:  {tunnel_name}')
    if ssh_cfg_updated:
        print(f'SSH entry updated on this host in {ssh_cfg}')
    print(f'Attachment configuration: {session.reg_path}')


def _prepare_foreground_agent_forwarding(
    session: PreparedSession,
) -> AgentForwarding | None:
    """Prepare the optional dedicated repository agent for this connection.

    The credential feature remains opt-in: sessions with no active
    ``agent_credentials`` records perform no agent-related guest work and
    forward nothing. Credential setup failures never block VM access.
    """
    if session.ip is None:
        return None
    try:
        store_path = session.reg_path
        if store_path is None:
            raise AIVMError(
                'Prepared foreground session has no persisted store path for '
                'ssh-agent credential forwarding.'
            )
        forwarding = prepare_agent_forwarding(
            session.context,
            Path(store_path),
            session.ip,
            manager=CommandManager.current(),
        )
    except Exception as ex:
        log.opt(exception=True).trace(
            'Repository ssh-agent preparation failed for foreground session'
        )
        log.warning(
            'Repository ssh-agent setup failed; continuing without credential '
            'forwarding: {}',
            ex,
        )
        return None
    if forwarding is not None:
        log.info(
            'Forwarding dedicated AIVM repository agent into {} '
            '(credentials={}, socket={})',
            session.context.effective_cfg.vm.name,
            forwarding.credential_count,
            forwarding.socket_path,
        )
    return forwarding


def _best_effort_upsert_ssh_config_entry(
    cfg: Any,
    *,
    yes: bool,
    forward_agent_socket: str = '',
) -> tuple[Path, bool]:
    """Update the managed SSH alias without making direct access depend on it."""
    try:
        return _upsert_ssh_config_entry(
            cfg,
            dry_run=False,
            yes=yes,
            forward_agent_socket=forward_agent_socket,
        )
    except Exception as ex:
        log.opt(exception=True).trace('Managed SSH config update failed')
        log.warning(
            'Could not update the managed SSH config entry for {}; '
            'continuing without it: {}',
            cfg.vm.name,
            ex,
        )
        return Path.home() / '.ssh' / 'config', False


def _prepare_foreground_session(args: Any) -> PreparedSession:
    """Run the one shared startup pipeline for SSH and editor sessions.

    ``aivm ssh`` and every ``aivm code`` launcher intentionally share this
    exact preparation path.  The launcher is the only behavior that differs
    after the VM, attachment, and live-state checks are complete.
    """
    host_src = logical_absolute_path(args.host_src)
    return _prepare_attached_session(
        config_opt=args.config,
        vm_opt=args.vm,
        host_src=host_src,
        guest_dst_opt=args.guest_dst,
        attach_mode_opt=args.mode,
        attach_access_opt=args.access,
        recreate_if_needed=args.recreate_if_needed,
        ensure_firewall_opt=args.ensure_firewall,
        dry_run=args.dry_run,
        yes=args.yes,
        bootstrap_missing_vm=partial(
            _bootstrap_vm_for_folder,
            config_opt=args.config,
            vm_opt=args.vm,
            host_src=host_src,
            guest_dst_opt=args.guest_dst,
            attach_mode_opt=args.mode,
            attach_access_opt=args.access,
            yes=args.yes,
            dry_run=args.dry_run,
        ),
    )


class VMCodeCLI(_BaseCommand):
    """Open a host project folder in VS Code attached to the VM via Remote-SSH."""

    host_src: str = kwconf.Value(
        '.',
        position=1,
        help='Host project directory to share and open (default: current directory).',
    )
    vm: str = kwconf.Value(
        '',
        help='VM name override.',
    )
    guest_dst: str = kwconf.Value(
        '',
        help='Guest mount path override (default: mirrors host_src path).',
    )
    mode: Literal['', 'direct-virtiofs', 'shared-root', 'persistent', 'git'] = (
        kwconf.Value(
            '',
            help=(
                'Override. Attachment mode: persistent, shared-root, git, or direct-virtiofs (default: saved mode or persistent; mode changes require detach+reattach). direct-virtiofs gives the folder its own virtiofs device and so consumes one of the guest PCIe slots -- prefer it only when a per-folder device is actually needed, such as when you have no host sudo.'
            ),
        )
    )
    access: Literal['', 'rw', 'ro'] = kwconf.Value(
        '',
        help=(
            'Override. Attachment access: rw or ro (default: saved access or rw). ro is supported for direct-virtiofs, shared-root, and persistent modes.'
        ),
    )
    recreate_if_needed: bool = kwconf.Flag(
        False,
        help='Recreate VM if existing definition lacks the requested share mapping.',
    )
    ensure_firewall: bool = kwconf.Flag(
        True,
        help='Apply firewall rules when firewall.enabled=true.',
    )
    tunnel: bool = kwconf.Flag(
        False,
        help=(
            'Start (if needed) a `code tunnel` inside the VM under tmux and '
            'attach so first-run device auth is interactive. Subsequent runs '
            'reconnect to the existing tunnel session.'
        ),
    )
    no_attach: bool = kwconf.Flag(
        False,
        help=(
            'With --tunnel, only ensure the tunnel session is running; do not '
            'attach. Useful for scripts / non-interactive callers.'
        ),
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        log.trace(
            'VMCodeCLI.main host_src={} vm={} guest_dst={} dry_run={} yes={} tunnel={}',
            args.host_src,
            args.vm,
            args.guest_dst,
            args.dry_run,
            args.yes,
            args.tunnel,
        )
        try:
            session = _prepare_foreground_session(args)
        except _FirstRunPreviewComplete:
            return 0
        except RuntimeError as ex:
            log.opt(exception=True).trace('Failed preparing code session')
            log.error(str(ex))
            return 1
        context = session.context
        cfg = context.effective_cfg
        if args.dry_run:
            if args.tunnel:
                print(
                    f'DRYRUN: would ensure `code tunnel` running under tmux '
                    f'session {_TUNNEL_TMUX_SESSION!r} in {cfg.vm.name} at '
                    f'{session.share_guest_dst}'
                )
            else:
                print(
                    f'DRYRUN: would open {session.share_guest_dst} in VS Code via host {cfg.vm.name}'
                )
            return 0
        ip = session.ip
        assert ip is not None
        # The VS Code launcher has no secrets-identity mode. Preserve its
        # existing optional repository SSH-agent forwarding independently of
        # the certificate-bound SSH launcher below.
        agent_forwarding = _prepare_foreground_agent_forwarding(session)

        forward_agent_socket = (
            str(agent_forwarding.socket_path) if agent_forwarding else ''
        )

        if args.tunnel:
            ssh_cfg, ssh_cfg_updated = _best_effort_upsert_ssh_config_entry(
                cfg,
                yes=args.yes,
                forward_agent_socket=forward_agent_socket,
            )
            if agent_forwarding is not None:
                log.warning(
                    'SSH-agent repository credentials are available only '
                    'while an AIVM-managed SSH/Remote-SSH connection is '
                    'forwarding the dedicated agent. Detached `code --tunnel` '
                    'work does not retain that SSH forwarding channel.'
                )
            tunnel_name = _remote_tunnel_name(cfg)
            _start_remote_tunnel_session(
                context, ip, session.share_guest_dst, tunnel_name
            )
            print(f'Tunnel name: {tunnel_name}')
            print(f'VM:          {cfg.vm.name}')
            print(f'Guest path:  {session.share_guest_dst}')
            print(
                f'Attach later with: ssh {cfg.vm.name} -t tmux attach -t '
                f'{_TUNNEL_TMUX_SESSION}'
            )
            print(
                'In VS Code Desktop, install the "Remote - Tunnels" extension '
                'and sign in with the same account used by the tunnel; the '
                'tunnel will then appear under Remote Explorer -> Tunnels.'
            )
            if ssh_cfg_updated:
                print(f'SSH entry updated in {ssh_cfg}')
            if args.no_attach:
                return 0
            # Replaces this process with `ssh -t` so the tmux UI is interactive
            # (device-code auth on first run; tunnel log thereafter).
            return _attach_remote_tunnel_session(context, ip)

        can_open_local, reason = _vscode_can_open_locally()
        if not can_open_local:
            ssh_cfg, ssh_cfg_updated = _best_effort_upsert_ssh_config_entry(
                cfg,
                yes=args.yes,
                forward_agent_socket=forward_agent_socket,
            )
            _print_remote_session_recipe(
                context, session, ssh_cfg, ssh_cfg_updated, reason or ''
            )
            return 0

        try:
            ssh_cfg, ssh_cfg_updated = _upsert_ssh_config_entry(
                cfg,
                dry_run=False,
                yes=args.yes,
                forward_agent_socket=forward_agent_socket,
            )
        except Exception as ex:
            log.opt(exception=True).trace(
                'Required VS Code Remote-SSH config update failed'
            )
            log.error(
                'Could not update the SSH config required for VS Code '
                'Remote-SSH: {}',
                ex,
            )
            return 1

        remote_target = f'ssh-remote+{cfg.vm.name}'
        CommandManager.current().run(
            ['code', '--remote', remote_target, session.share_guest_dst],
            sudo=False,
            user_driven=True,
            role='modify',
            check=True,
            capture=False,
        )
        print(
            f'Opened VS Code remote folder {session.share_guest_dst} on host {cfg.vm.name}'
        )
        if ssh_cfg_updated:
            print(f'SSH entry updated in {ssh_cfg}')
        print(f'Attachment configuration: {session.reg_path}')
        return 0


def _access_identity_still_usable(
    config_opt: str | None, session: PreparedSession
) -> bool:
    """Re-read the authoritative record of the identity a session runs as.

    A secret session's authority belongs to an access identity. It is
    checked once at session start; this is the question asked again while
    the session is open, so that disabling or removing the identity -- from
    any terminal, by its owner or an administrator -- ends the session's
    authority instead of merely preventing the next login.
    """
    principal = session.context.principal
    scope = resolve_store_scope(config_opt)
    if not scope.is_machine:
        # A single-user explicit store has no identity records to revoke.
        return True
    current = find_principal(
        load_scope_store(scope),
        vm_name=session.context.machine.vm.name,
        principal_id=principal.id,
    )
    return (
        current is not None
        and current.state == 'active'
        and current.host_uid == principal.host_uid
    )


class VMSSHCLI(_BaseCommand):
    """SSH into the VM and start a shell in the mapped guest directory."""

    host_src: str = kwconf.Value(
        '.',
        position=1,
        help='Host project directory to share and open (default: current directory).',
    )
    vm: str = kwconf.Value(
        '',
        help='VM name override.',
    )
    guest_dst: str = kwconf.Value(
        '',
        help='Guest mount path override (default: mirrors host_src path).',
    )
    mode: Literal['', 'direct-virtiofs', 'shared-root', 'persistent', 'git'] = (
        kwconf.Value(
            '',
            help=(
                'Override. Attachment mode: persistent, shared-root, git, or direct-virtiofs (default: saved mode or persistent; mode changes require detach+reattach). direct-virtiofs gives the folder its own virtiofs device and so consumes one of the guest PCIe slots -- prefer it only when a per-folder device is actually needed, such as when you have no host sudo.'
            ),
        )
    )
    access: Literal['', 'rw', 'ro'] = kwconf.Value(
        '',
        help=(
            'Override. Attachment access: rw or ro (default: saved access or rw). ro is supported for direct-virtiofs, shared-root, and persistent modes.'
        ),
    )
    recreate_if_needed: bool = kwconf.Flag(
        False,
        help='Recreate VM if existing definition lacks the requested share mapping.',
    )
    ensure_firewall: bool = kwconf.Flag(
        True,
        help='Apply firewall rules when firewall.enabled=true.',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    secrets_policy: str = kwconf.Value(
        '',
        help=(
            'Opt in to a foreground secret-use session using a host-only JSON '
            'policy. The service credential stays on the host; the guest gets '
            'a short-lived capability for the named operations only.'
        ),
    )
    secrets_token_file: str = kwconf.Value(
        '',
        help=(
            'Optional private host token file, used instead of the credential '
            'source the policy names.'
        ),
    )
    secrets_writes: Literal['deny', 'approve', 'allow'] = kwconf.Value(
        'deny',
        help=(
            'How this session treats policy-listed writes. deny: reads only. '
            'approve: each exact write waits for `aivm-secrets approve` on '
            'the host. allow: policy-listed writes proceed.'
        ),
    )
    secrets_identity_root: str = kwconf.Value(
        '',
        help=(
            'Explicitly select the enrolled certificate-bound identity mode '
            'using this protected host authority directory. Requires '
            '--secrets_policy; never forwards the unbound broker socket.'
        ),
    )
    secrets_oauth_vault: str = kwconf.Value(
        '',
        help=(
            'Explicitly use a host-encrypted OAuth credential vault for this '
            'bound VM. Requires --secrets_identity_root, --secrets_policy, '
            'and --secrets_oauth_provider_config; no token enters the guest.'
        ),
    )
    secrets_oauth_provider_config: str = kwconf.Value(
        '',
        help='Protected host OAuth provider profile for --secrets_oauth_vault.',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        if not args.secrets_policy and (
            args.secrets_token_file or args.secrets_writes != 'deny'
            or args.secrets_identity_root or args.secrets_oauth_vault
            or args.secrets_oauth_provider_config
        ):
            log.error('Secret credential/write options require --secrets_policy.')
            return 1
        if (bool(args.secrets_oauth_vault) !=
                bool(args.secrets_oauth_provider_config)):
            log.error('OAuth vault and provider profile must be specified together.')
            return 1
        if args.secrets_oauth_vault and (
            not args.secrets_identity_root or args.secrets_token_file
        ):
            log.error('OAuth credentials require bound identity mode and no token file.')
            return 1
        if args.secrets_policy and not args.dry_run:
            # An explicit experiment must not bootstrap/create/attach a VM and
            # only then discover that the optional broker is not installed.
            try:
                from aivm_secrets.errors import SecretsError
                from ..secrets_transport import interpreter_flags
                from importlib.util import find_spec

                if find_spec('cryptography') is None:
                    raise ModuleNotFoundError(name='cryptography')
                interpreter_flags()
            except ModuleNotFoundError as ex:
                if ex.name and ex.name.split('.')[0] in {
                    'aivm_secrets', 'cryptography'
                }:
                    log.error('Secret-use sessions require the separately '
                              'installed experimental aivm-secrets package '
                              '(e.g. pip install -e ../aivm-secrets).')
                    return 1
                raise
            except SecretsError as ex:
                log.error('Secret session host setup failed: {}', ex.for_operator())
                return 1
        log.trace(
            'VMSSHCLI.main host_src={} vm={} guest_dst={} dry_run={} yes={}',
            args.host_src,
            args.vm,
            args.guest_dst,
            args.dry_run,
            args.yes,
        )
        try:
            session = _prepare_foreground_session(args)
        except _FirstRunPreviewComplete:
            return 0
        except RuntimeError as ex:
            log.error(str(ex))
            return 1
        context = session.context
        cfg = context.effective_cfg
        if args.dry_run:
            print(
                f'DRYRUN: would SSH to {context.guest_user}@<ip> and cd {session.share_guest_dst}'
            )
            return 0

        ip = session.ip
        assert ip is not None
        # In certificate-bound mode do not implicitly add *another* secret
        # transport, even if this VM has an independent forwarded Git agent.
        agent_forwarding = (
            None if args.secrets_identity_root else
            _prepare_foreground_agent_forwarding(session)
        )
        ssh_cfg, ssh_cfg_updated = _best_effort_upsert_ssh_config_entry(
            cfg,
            yes=args.yes,
            forward_agent_socket=(
                str(agent_forwarding.socket_path) if agent_forwarding else ''
            ),
        )
        ident = require_ssh_identity(context.profile.ssh_identity_file)
        remote_cmd = (
            f'cd {shlex.quote(session.share_guest_dst)} && exec $SHELL -l'
        )
        ssh_cmd: list[str] = ['ssh']
        if agent_forwarding is not None:
            ssh_cmd.extend(
                ssh_forward_agent_socket_args(str(agent_forwarding.socket_path))
            )
        ssh_cmd.extend(
            [
                '-t',
                *ssh_base_args(
                    ident,
                    strict_host_key_checking='accept-new',
                ),
                context.ssh_target(ip),
                remote_cmd,
            ]
        )
        if args.secrets_policy:
            try:
                from aivm_secrets.errors import SecretsError
                from ..secrets_transport import run_secrets_ssh
            except ModuleNotFoundError as ex:
                if ex.name and ex.name.split('.')[0] in {'aivm_secrets', 'cryptography'}:
                    log.error('Secret-use sessions require the separately '
                              'installed experimental aivm-secrets package '
                              '(e.g. pip install -e ../aivm-secrets).')
                    return 1
                raise
            try:
                policy = Path(args.secrets_policy)
                token_file = (
                    Path(args.secrets_token_file)
                    if args.secrets_token_file else None
                )
                still_authorized = partial(
                    _access_identity_still_usable, args.config, session
                )
                if args.secrets_identity_root:
                    from ..secrets_identity_transport import run_bound_secrets_ssh

                    ssh_result = run_bound_secrets_ssh(
                        session, ssh_cmd, policy_path=policy,
                        identity_root=Path(args.secrets_identity_root),
                        token_file=token_file, writes=args.secrets_writes,
                        still_authorized=still_authorized,
                        oauth_vault=(Path(args.secrets_oauth_vault)
                                     if args.secrets_oauth_vault else None),
                        oauth_provider_config=(
                            Path(args.secrets_oauth_provider_config)
                            if args.secrets_oauth_provider_config else None),
                    )
                else:
                    ssh_result = run_secrets_ssh(
                        session, ssh_cmd, policy_path=policy,
                        token_file=token_file, writes=args.secrets_writes,
                        still_authorized=still_authorized,
                    )
            except SecretsError as ex:
                log.error('Secret session failed: {}', ex.for_operator())
                return 1
            except ModuleNotFoundError as ex:
                if ex.name and ex.name.split('.')[0] in {'aivm_secrets', 'cryptography'}:
                    log.error('Secret-use sessions require the separately '
                              'installed experimental aivm-secrets package '
                              '(e.g. pip install -e ../aivm-secrets).')
                    return 1
                raise
            except OSError:
                log.error('Secret session host or transport setup failed.')
                return 1
        else:
            ssh_result = CommandManager.current().run(
                ssh_cmd,
                sudo=False,
                user_driven=True,
                role='modify',
                check=False,
                capture=False,
            )
        if ssh_result.code == 255:
            # 255 is ssh's own exit status: the connection or transport
            # failed. Anything else is simply what the user's login shell
            # last returned (`exit` after a failed command propagates that
            # command's status) and is not aivm's error to report.
            log.error(
                'SSH connection to {}@{} failed; check that the VM is '
                'running and reachable (aivm status).',
                context.guest_user,
                ip,
            )
            return 1
        print(f'SSH session ended for {context.ssh_target(ip)}')
        if ssh_result.code:
            log.debug(
                'Interactive shell exited with status {}', ssh_result.code
            )
        if ssh_cfg_updated:
            print(f'SSH entry updated in {ssh_cfg}')
        print(f'Attachment configuration: {session.reg_path}')
        return 0
