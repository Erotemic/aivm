"""VM lifecycle CLI command implementations."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import kwconf
from loguru import logger as log

from ..attachments.persistent import (
    _ensure_persistent_root_vm_mapping,
    _reconcile_persistent_host_binds,
    _reconcile_persistent_host_exports,
    _sync_persistent_attachment_manifest_on_host,
)
from ..attachments.session import (
    _maybe_warn_hardware_drift,
    _resolve_ip_for_ssh_ops,
)
from ..commands import CommandManager
from ..firewall import ensure_firewall_ready
from ..host import HostCapability, ensure_host_capability
from ..operational_scope import announce_vm_machine_impact
from ..scoped_store import resolve_store_scope
from ..services import (
    cfg_path,
    load_cfg,
    load_cfg_with_path,
    record_vm,
    resolve_cfg_for_code,
)
from ..vm import (
    create_or_start_vm,
    provision,
    restart_vm,
    shutdown_vm,
    vm_status,
)
from ..vm.create_ops import create_vm_from_defaults
from ..vm.deletion import complete_missing_vm_deletion, delete_managed_vm
from ..vm.guest_tools import GUEST_TOOL_REGISTRY
from ..vm.provision import provision_guest_requirements
from ..vm.rename import check_rename, rename_managed_vm
from ..vm.tpm import TpmChoice
from ._common import _BaseCommand


PROVISION_TARGET_NAMES = ('docker', *GUEST_TOOL_REGISTRY.names())


class VMUpCLI(_BaseCommand):
    """Create the VM if needed, or start it if already defined."""

    recreate: bool = kwconf.Flag(
        False, help='Destroy and recreate if it exists.'
    )
    ensure_firewall: bool = kwconf.Flag(
        True,
        help='Verify (and repair) firewall rules when firewall.enabled=true.',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg, cfg_path = load_cfg_with_path(args.config)
        announce_vm_machine_impact(
            cfg_path, cfg.vm.name, action='start or reconcile'
        )
        ensure_host_capability(
            HostCapability.VM_LIFECYCLE,
            yes=args.yes,
            dry_run=args.dry_run,
        )
        host_exports = None
        if not args.dry_run and not args.recreate:
            # Stage saved host exports before a stopped VM can boot its guest
            # replay unit. This moves existing replay work earlier; it does not
            # add a second reconciliation pass after startup.
            host_exports = _reconcile_persistent_host_exports(
                cfg, cfg_path, dry_run=False
            )
        mgr = CommandManager.current()
        with mgr.intent(
            f'Create/start VM {cfg.vm.name}',
            why='Ensure the managed VM exists and is running with the configured resources.',
            role='modify',
        ):
            create_or_start_vm(
                cfg,
                dry_run=args.dry_run,
                recreate=args.recreate,
                config_store_path=cfg_path,
                ensure_firewall=args.ensure_firewall,
            )
        if not args.dry_run and not args.recreate:
            _maybe_warn_hardware_drift(cfg)
        if not args.dry_run:
            _sync_persistent_attachment_manifest_on_host(
                cfg,
                cfg_path,
                dry_run=False,
            )
            if host_exports is None:
                _reconcile_persistent_host_binds(
                    cfg,
                    cfg_path,
                    dry_run=False,
                    vm_running=True,
                )
            elif host_exports.enabled_tokens:
                _ensure_persistent_root_vm_mapping(
                    cfg, dry_run=False, vm_running=True
                )
            record_vm(cfg, cfg_path)
        return 0


class VMDownCLI(_BaseCommand):
    """Gracefully shut down the VM."""

    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg, cfg_path = load_cfg_with_path(args.config)
        announce_vm_machine_impact(cfg_path, cfg.vm.name, action='shut down')
        mgr = CommandManager.current()
        with mgr.intent(
            f'Shut down VM {cfg.vm.name}',
            why='Gracefully stop the VM by sending an ACPI shutdown signal to the guest OS.',
            role='modify',
        ):
            shutdown_vm(cfg, dry_run=args.dry_run)
        return 0


class VMRestartCLI(_BaseCommand):
    """Gracefully restart the VM (shutdown then start)."""

    ensure_firewall: bool = kwconf.Flag(
        True,
        help='Verify (and repair) firewall rules when firewall.enabled=true.',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg, cfg_path = load_cfg_with_path(args.config)
        announce_vm_machine_impact(cfg_path, cfg.vm.name, action='restart')
        ensure_firewall_ready(
            cfg, dry_run=args.dry_run, requested=args.ensure_firewall
        )
        mgr = CommandManager.current()
        with mgr.intent(
            f'Restart VM {cfg.vm.name}',
            why='Gracefully stop and then start the VM to apply changes or recover from transient issues.',
            role='modify',
        ):
            restart_vm(cfg, dry_run=args.dry_run)
        return 0


class VMCreateCLI(_BaseCommand):
    """Create a managed VM from config-store defaults and start it."""

    vm: str = kwconf.Value('', help='Optional VM name override.')
    tpm: TpmChoice | None = kwconf.Value(
        None, help='Virtual TPM: none or emulator (TPM 2.0); omitted uses config.',
    )
    set_default: bool = kwconf.Flag(
        False,
        help='Set the created VM as the active default VM.',
    )
    force: bool = kwconf.Flag(
        False,
        short_alias=['f'],
        help=(
            'Recreate a VM recorded in this store; never adopt an unmanaged '
            'libvirt domain.'
        ),
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        log.trace(
            'VMCreateCLI.main vm={} set_default={} force={} dry_run={} yes={}',
            args.vm,
            args.set_default,
            args.force,
            args.dry_run,
            args.yes,
        )
        store_fpath = cfg_path(args.config)
        return create_vm_from_defaults(
            store_fpath,
            vm_override=args.vm if args.vm else None,
            tpm_override=args.tpm or None,
            set_default=args.set_default,
            force=args.force,
            dry_run=args.dry_run,
            yes=args.yes,
        )


class VMStatusCLI(_BaseCommand):
    """Show VM lifecycle status and cached IP information."""

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg = load_cfg(args.config)
        mgr = CommandManager.current()
        with mgr.intent(
            f'Inspect VM {cfg.vm.name}',
            why='Read the live libvirt state and cached IP for this managed VM.',
            role='read',
        ):
            print(vm_status(cfg))
        return 0


class VMDeleteCLI(_BaseCommand):
    """Durably delete a managed VM and every AIVM-owned host artifact."""

    vm: str = kwconf.Value(
        '',
        position=1,
        help='Optional VM name override (positional).',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        requested_vm = str(args.vm or '').strip()
        if requested_vm and not args.dry_run:
            requested_path = resolve_store_scope(args.config).store_path
            requested_scope = resolve_store_scope(str(requested_path))
            completed = complete_missing_vm_deletion(
                requested_scope, requested_path, requested_vm
            )
            if completed is not None:
                print(
                    f'Completed deletion journal recovery for {requested_vm}; '
                    'the VM was already absent from the machine store.'
                )
                return 0
        cfg, cfg_path = load_cfg_with_path(args.config, vm_opt=args.vm)
        scope = resolve_store_scope(str(cfg_path))
        announce_vm_machine_impact(cfg_path, cfg.vm.name, action='delete')
        mgr = CommandManager.current()
        with mgr.approved_action(
            purpose=(
                f'Create or resume the deletion journal for VM {cfg.vm.name}, '
                'remove attachment exposure and host artifacts, delete the '
                'domain with verified storage cleanup, and finalize the store.'
            )
        ):
            delete_managed_vm(
                scope,
                cfg,
                cfg_path,
                dry_run=args.dry_run,
            )
        return 0


class VMProvisionCLI(_BaseCommand):
    """Provision configured components or one-shot named targets.

    With no positional names, this runs the configured full provisioning pass.
    With positional names, only those targets are provisioned. ``docker`` maps
    to its Ubuntu packages; other names use the registry-defined guest-tool
    installers. Version or channel pins remain config values; the registry
    supplies each one-shot tool default.
    """

    tools: list[str] = kwconf.Value(
        [],
        position=1,
        nargs='*',
        help=(
            'Names of additional targets to provision for this run. Known '
            'targets: ' + ', '.join(PROVISION_TARGET_NAMES) + '.'
        ),
    )
    vm: str = kwconf.Value(
        '',
        help='Optional VM name override.',
    )
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        if args.config is not None or cfg_path(None).exists():
            cfg = load_cfg(args.config)
        else:
            cfg, _ = resolve_cfg_for_code(
                config_opt=None,
                vm_opt=args.vm,
                host_src=Path.cwd(),
            )
        requested = list(args.tools or [])
        unknown = next(
            (name for name in requested if name not in PROVISION_TARGET_NAMES),
            None,
        )
        if unknown is not None:
            log.error(
                "Unknown provisioning target {!r}. Known targets: {}.",
                unknown,
                ', '.join(PROVISION_TARGET_NAMES),
            )
            return 2
        if requested:
            tool_names = tuple(name for name in requested if name != 'docker')
            package_names = (
                ('docker.io', 'docker-compose-v2')
                if 'docker' in requested
                else ()
            )
            ip = '0.0.0.0'
            if not args.dry_run:
                ip = _resolve_ip_for_ssh_ops(
                    cfg,
                    yes=args.yes,
                    purpose=(
                        'Query VM networking state before targeted SSH '
                        'provisioning.'
                    ),
                )
            provision_guest_requirements(
                cfg,
                ip,
                packages=package_names,
                tools=tool_names,
                dry_run=args.dry_run,
            )
            return 0

        if not args.dry_run:
            _resolve_ip_for_ssh_ops(
                cfg,
                yes=args.yes,
                purpose='Query VM networking state before SSH provisioning.',
            )
        provision(cfg, dry_run=args.dry_run)
        return 0


class VMListCLI(_BaseCommand):
    """List managed VM records (VM-focused view)."""

    section: Literal['all', 'vms', 'networks', 'folders'] = kwconf.Value(
        'vms',
        help='One of: all, vms, networks, folders (default: vms).',
    )
    json: bool = kwconf.Flag(
        False,
        help='Emit machine-readable JSON instead of the human-readable report.',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        from .main import ListCLI

        return ListCLI.main(
            argv=False,
            section=args.section,
            config=args.config,
            json=args.json,
        )


class VMRenameCLI(_BaseCommand):
    """Rename a managed VM and every AIVM-owned artifact naming it."""

    to: str = kwconf.Value(
        '',
        position=1,
        help='New VM name (positional).',
    )
    vm: str = kwconf.Value('', help='Optional VM name override.')
    dry_run: bool = kwconf.Flag(
        False, short_alias=['n'], help='Print actions without running.'
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg, cfg_path = load_cfg_with_path(args.config, vm_opt=args.vm)
        scope = resolve_store_scope(str(cfg_path))
        if args.dry_run:
            # A dry-run manager skips reads too, but the preview is made of
            # them. rename_managed_vm returns before its first change.
            CommandManager.current().dry_run = False
            rename_managed_vm(
                scope, cfg, cfg_path, str(args.to or ''), dry_run=True
            )
            return 0
        # Before asking for approval: do not ask about work that cannot run.
        new_name = check_rename(scope, cfg, cfg_path, str(args.to or ''))
        announce_vm_machine_impact(cfg_path, cfg.vm.name, action='rename')
        mgr = CommandManager.current()
        with mgr.approved_action(
            purpose=(
                f'Rename VM {cfg.vm.name} to {new_name}: move its storage '
                'tree, machine state, bootstrap identity, and your deploy '
                'keys, unmount its host-side attachment binds until the next '
                '`aivm vm up`, rename the libvirt domain and repoint its '
                'storage paths, rewrite every store record naming it, then '
                'replace its attachment replay service.'
            )
        ):
            rename_managed_vm(scope, cfg, cfg_path, new_name)
        return 0
