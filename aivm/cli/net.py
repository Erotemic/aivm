"""CLI wrappers around managed libvirt network lifecycle operations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import kwconf

from aivm.config_store import Store

from ..commands import CommandError, CommandManager
from ..config import AgentVMConfig, FirewallConfig, NetworkConfig
from ..config_store import (
    load_store,
    network_users,
    remove_network,
    require_network,
    set_network_wan_blocked,
)
from ..errors import AIVMError
from ..firewall import (
    apply_firewall,
    effective_allow_ports,
    effective_allow_tcp_endpoints,
    probe_wan_block,
    read_firewall_live_state,
)
from ..machine_store import current_machine_group_gid, machine_resource_locks
from ..net import destroy_network, ensure_network, network_status
from ..operational_scope import announce_network_machine_impact
from ..scoped_store import (
    StoreScope,
    load_scope_profile,
    load_scope_store,
    resolve_store_scope,
    save_scope_store,
)
from ..services import cfg_path
from ._common import _BaseCommand


class NetCreateCLI(_BaseCommand):
    """Create or recreate the configured libvirt network."""

    network: str = kwconf.Value(
        '',
        position=1,
        help='Optional managed network name (positional).',
    )
    recreate: bool = kwconf.Flag(
        False, help='Destroy and recreate if it exists.'
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        store_fpath = cfg_path(args.config)
        cfg = _resolve_network_cfg(args.config, network_opt=args.network)
        announce_network_machine_impact(
            store_fpath, cfg.network.name, action='create or recreate'
        )
        mgr = CommandManager.current()
        with mgr.intent(
            f'Create/update network {cfg.network.name}',
            why='Prepare the managed libvirt network used by aivm VMs.',
            role='modify',
        ):
            ensure_network(cfg, recreate=args.recreate, dry_run=args.dry_run)
        return 0


class NetStatusCLI(_BaseCommand):
    """Print detailed status of the configured libvirt network."""

    network: str = kwconf.Value(
        '',
        position=1,
        help='Optional managed network name (positional).',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg = _resolve_network_cfg(args.config, network_opt=args.network)
        mgr = CommandManager.current()
        with mgr.intent(
            f'Inspect network {cfg.network.name}',
            why='Read the live libvirt network state for the managed bridge.',
            role='read',
        ):
            print(network_status(cfg))
        return 0


class NetDestroyCLI(_BaseCommand):
    """Destroy and undefine the configured libvirt network."""

    network: str = kwconf.Value(
        '',
        position=1,
        help='Optional managed network name (positional).',
    )
    force: bool = kwconf.Flag(
        False,
        short_alias=['f'],
        help='Allow destroying network even if referenced by managed VMs.',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        scope = resolve_store_scope(args.config)
        initial = load_scope_store(scope)
        initial_cfg = _resolve_network_cfg(
            args.config, network_opt=args.network, reg=initial
        )
        network_name = initial_cfg.network.name
        announce_network_machine_impact(
            scope.store_path, network_name, action='destroy'
        )

        def execute() -> None:
            # Reload beneath the authoritative lock.  The initial read above is
            # only for selecting which network lock to acquire.
            reg = load_scope_store(scope)
            cfg = _resolve_network_cfg(
                args.config, network_opt=network_name, reg=reg
            )
            users = network_users(reg, network_name)
            if users and not args.force and not args.dry_run:
                names = ', '.join(users)
                raise AIVMError(
                    f"Network '{network_name}' is referenced by managed VMs: "
                    f'{names}. Detach or destroy those VMs first, or use --force.'
                )
            destroy_network(cfg, dry_run=args.dry_run)
            if args.dry_run:
                return
            remove_network(reg, network_name)
            save_scope_store(
                scope,
                reg,
                reason=(
                    f'Remove network {network_name} after verified libvirt teardown.'
                ),
            )

        mgr = CommandManager.current()
        with mgr.intent(
            f'Destroy network {network_name}',
            why='Remove the managed libvirt network when it is no longer needed.',
            role='modify',
        ):
            _run_network_locked(
                scope, network_name, execute, dry_run=args.dry_run
            )
        return 0


class NetWanDownCLI(_BaseCommand):
    """Cut off internet access for every VM on a network, keeping SSH.

    Blocks all routed traffic and DNS, including connections already open.
    SSH from the host and shared folders keep working, as do host and LAN
    exceptions in the firewall config. Stays in force until `wan up`.
    """

    network: str = kwconf.Value(
        '',
        position=1,
        help='Optional managed network name (positional).',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        return _set_wan(
            args.config, args.network, blocked=True, dry_run=args.dry_run
        )


class NetWanUpCLI(_BaseCommand):
    """Restore internet access for every VM on a network."""

    network: str = kwconf.Value(
        '',
        position=1,
        help='Optional managed network name (positional).',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        return _set_wan(
            args.config, args.network, blocked=False, dry_run=args.dry_run
        )


class NetWanStatusCLI(_BaseCommand):
    """Check the WAN state against the live firewall rules.

    Exits 1 when the live rules disagree with the saved state or could not
    be read.
    """

    network: str = kwconf.Value(
        '',
        position=1,
        help='Optional managed network name (positional).',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg = _resolve_network_cfg(args.config, network_opt=args.network)
        reg = load_store(resolve_store_scope(args.config).store_path)
        name = cfg.network.name
        with CommandManager.current().intent(
            f'Inspect WAN state for network {name}',
            why='Compare the saved WAN state with the live nftables rules.',
            role='read',
        ):
            ok, text = _wan_status(cfg)
        print(f'WAN for network {name}: {text}')
        _print_network_vms(network_users(reg, name))
        if cfg.firewall.wan_blocked:
            _print_open_exceptions(cfg)
        return 0 if ok else 1


class NetWanModalCLI(kwconf.ModalCLI):
    """Turn internet access for a network's VMs off and on."""

    down = NetWanDownCLI
    up = NetWanUpCLI
    status = NetWanStatusCLI


class NetModalCLI(kwconf.ModalCLI):
    """Network subcommands."""

    create = NetCreateCLI
    status = NetStatusCLI
    destroy = NetDestroyCLI
    wan = NetWanModalCLI


def _run_network_locked(
    scope: StoreScope,
    network_name: str,
    execute: Callable[[], None],
    *,
    dry_run: bool,
) -> None:
    """Run a network mutation under the machine store's locks, if it has any."""
    if not scope.is_machine or dry_run:
        execute()
        return
    assert scope.machine_layout is not None
    with machine_resource_locks(
        scope.machine_layout,
        group_gid=current_machine_group_gid(scope.machine_layout),
        include_store=True,
        networks=(network_name,),
    ):
        execute()


def _set_wan(
    config_opt: str | None, network_opt: str, *, blocked: bool, dry_run: bool
) -> int:
    """Apply one WAN state to the live rules, then record and verify it."""
    scope = resolve_store_scope(config_opt)
    word = 'down' if blocked else 'up'
    name = _resolve_network_cfg(
        config_opt, network_opt=network_opt, reg=load_scope_store(scope)
    ).network.name
    announce_network_machine_impact(
        scope.store_path, name, action=f'take WAN {word} for'
    )
    result: dict[str, Any] = {}

    def execute() -> None:
        # Reload beneath the lock; the read above only chose the network.
        reg = load_scope_store(scope)
        cfg = _resolve_network_cfg(config_opt, network_opt=name, reg=reg)
        result.update(cfg=cfg, vms=network_users(reg, name))
        cfg.firewall.wan_blocked = blocked
        if cfg.firewall.enabled or blocked:
            # Raises when a block is requested but the firewall is disabled.
            apply_firewall(cfg, dry_run=dry_run)
        if dry_run:
            return
        # Rules first: loading them is atomic, so a declined or failed load
        # leaves both the live state and the record as they were.
        set_network_wan_blocked(reg, name, blocked)
        save_scope_store(
            scope, reg, reason=f'Set WAN {word} for network {name}.'
        )
        result['status'] = _wan_status(cfg)

    with CommandManager.current().intent(
        f'Take WAN {word} for network {name}',
        why=(
            'Block internet access from its VMs while keeping host SSH.'
            if blocked
            else 'Restore the normal firewall policy, which allows internet '
            'access from its VMs.'
        ),
        role='modify',
    ):
        _run_network_locked(scope, name, execute, dry_run=dry_run)

    if dry_run:
        print(f'DRYRUN: would take WAN {word} for network {name}')
        _print_network_vms(result['vms'])
        return 0
    ok, text = result['status']
    if not ok:
        raise AIVMError(
            f'The rules for WAN {word} on network {name} were loaded and '
            f'saved, but checking them failed: {text}. Do not rely on the '
            f'WAN being {word} until `aivm host net wan status {name}` '
            'confirms it.'
        )
    print(f'WAN for network {name}: {text}')
    _print_network_vms(result['vms'])
    if blocked:
        _print_open_exceptions(result['cfg'])
        _warn_configured_ssh_tunnels(result['vms'])
        print(f'Restore with: aivm host net wan up {name}')
    return 0


def _wan_status(cfg: AgentVMConfig) -> tuple[bool, str]:
    """Return (live state matches the saved state, description)."""
    if cfg.firewall.wan_blocked:
        if not cfg.firewall.enabled:
            return False, (
                'NOT BLOCKED (set to down, but the managed firewall is '
                'disabled)'
            )
        confirmed, detail = probe_wan_block(cfg, use_sudo=True)
        if confirmed:
            return True, 'DOWN (verified against live rules)'
        if confirmed is None:
            return False, f'UNKNOWN (set to down, not verified: {detail})'
        return False, f'NOT CONFIRMED DOWN (set to down, but {detail})'
    if not cfg.firewall.enabled:
        return True, 'UP (managed firewall disabled)'
    state, detail = read_firewall_live_state(cfg, use_sudo=True)
    if state is None:
        return False, f'UNKNOWN (set to up, not verified: {detail})'
    if state.wan_blocked:
        return False, 'DOWN (set to up, but live rules still block it)'
    if not state.present:
        return True, 'UP (managed firewall table is missing)'
    return True, 'UP'


def _print_network_vms(vm_names: list[str]) -> None:
    print(f'  VMs: {", ".join(vm_names) if vm_names else "(none)"}')


def _print_open_exceptions(cfg: AgentVMConfig) -> None:
    """List what guests can still reach, since a proxy there leads out."""
    tcp, udp = effective_allow_ports(cfg)
    still_open = [f'tcp/{port} on the host and LAN' for port in tcp]
    still_open += [f'udp/{port} on the host and LAN' for port in udp]
    still_open += [
        f'{address}:{port}'
        for address, port in effective_allow_tcp_endpoints(cfg)
    ]
    if not still_open:
        print('  Still reachable from the VMs: nothing on the host or LAN')
        return
    print('  Still reachable from the VMs (a proxy there could lead out):')
    for item in still_open:
        print(f'    - {item}')


def _warn_configured_ssh_tunnels(vm_names: list[str]) -> None:
    """Warn when the caller's own SSH config opens a tunnel back out.

    ``aivm ssh`` requests no reverse tunnel, but it does read the caller's
    ``~/.ssh/config``, and one configured there bypasses the firewall.
    """
    mgr = CommandManager.current()
    for vm_name in vm_names:
        with mgr.attempt(
            f'Check SSH config for reverse tunnels to {vm_name}',
            why='This only informs a warning; the WAN block does not need it.',
            catch=(CommandError, OSError),
        ) as checking:
            res = mgr.run(
                ['ssh', '-G', vm_name],
                sudo=False,
                role='read',
                check=False,
                capture=True,
                summary=f'Read effective SSH options for {vm_name}',
            )
        if checking.failed or res.code != 0:
            continue
        for line in res.stdout.splitlines():
            if line.lower().startswith('remoteforward '):
                print(
                    f'  WARNING: your SSH config sets "{line.strip()}" for '
                    f'{vm_name}; that tunnel bypasses the WAN block.'
                )


def _resolve_network_cfg(
    config_opt: str | None,
    *,
    network_opt: str = '',
    reg: Store | None = None,
) -> AgentVMConfig:
    scope = resolve_store_scope(config_opt)
    reg = reg if reg is not None else load_store(scope.store_path)
    net_name = str(network_opt or '').strip()
    if not net_name:
        active_vm = (
            load_scope_profile(scope).active_vm
            if scope.is_machine
            else reg.active_vm
        )
        if active_vm:
            vm = next((v for v in reg.vms if v.name == active_vm), None)
            if vm is not None:
                net_name = vm.network_name
        if not net_name and len(reg.networks) == 1:
            net_name = reg.networks[0].name
        if not net_name and len(reg.vms) == 1:
            net_name = reg.vms[0].network_name
    if not net_name:
        raise AIVMError(
            'Unable to resolve a managed network. Pass a network name explicitly.'
        )
    net = require_network(reg, net_name)
    cfg = AgentVMConfig()
    cfg.network = NetworkConfig(**net.network.__dict__)
    cfg.firewall = FirewallConfig(**net.firewall.__dict__)
    cfg.network.name = net.name
    return cfg
