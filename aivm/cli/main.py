# PYTHON_ARGCOMPLETE_OK
"""Top-level CLI wiring and status entry points.

This module defines cross-group aliases and shared behaviors that should feel
consistent regardless of whether users enter through ``aivm vm ...`` or
top-level convenience commands.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Literal

import kwconf
from loguru import logger as log

from .. import __version__
from ..access_control import TRUST_MODE
from ..attachments.health import inspect_attachment_source
from ..attachments.ownership import attachment_owner_label
from ..commands import CommandManager
from ..config_store import InvalidConfigError, load_store
from ..errors import AIVMError, NoVMContextError
from ..services import cfg_path, load_cfg_with_path, resolve_cfg_for_code
from ..status import (
    anticipated_status_sudo_commands,
    render_global_status,
    render_status,
)
from ._common import _BaseCommand
from .config import ConfigModalCLI
from .help import HelpModalCLI
from .host import HostModalCLI
from .vm import VMSSHCLI, VMAttachCLI, VMCodeCLI, VMDetachCLI, VMModalCLI


class ListCLI(_BaseCommand):
    """List managed VMs, managed networks, and attached host folders."""

    section: Literal['all', 'vms', 'networks', 'folders'] = kwconf.Value(
        'all',
        help='One of: all, vms, networks, folders.',
    )
    json: bool = kwconf.Flag(
        False,
        help='Emit machine-readable JSON instead of the human-readable report.',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        want = str(args.section or 'all').strip().lower()
        allowed = {'all', 'vms', 'networks', 'folders'}
        if want not in allowed:
            raise AIVMError(
                f'--section must be one of: {", ".join(sorted(allowed))}'
            )

        reg_path = cfg_path(args.config)
        reg = load_store(reg_path)

        # Build the per-section records once so the human report and the
        # machine-readable JSON view render from identical data. Only the
        # selected sections are computed, so ``--section vms`` never pays for
        # attachment source inspection.
        vm_records: list[dict[str, Any]] | None = None
        network_records: list[dict[str, Any]] | None = None
        folder_records: list[dict[str, Any]] | None = None

        if want in {'all', 'vms'}:
            by_net = {n.name: n for n in reg.networks}
            vm_records = []
            for vm in sorted(reg.vms, key=lambda x: x.name):
                strict = (
                    by_net[vm.network_name].firewall.enabled
                    if vm.network_name in by_net
                    else False
                )
                identities = [
                    item
                    for item in reg.principals
                    if item.vm_name == vm.name
                ]
                active_identities = sum(
                    1
                    for item in identities
                    if item.state in {'active', 'legacy'}
                )
                vm_records.append(
                    {
                        'name': vm.name,
                        'network': vm.network_name,
                        'strict_firewall': bool(strict),
                        'access_active': active_identities,
                        'access_total': len(identities),
                    }
                )

        if want in {'all', 'networks'}:
            usage: dict[str, int] = {n.name: 0 for n in reg.networks}
            for vm in reg.vms:
                usage[vm.network_name] = usage.get(vm.network_name, 0) + 1
            network_records = []
            for net in sorted(reg.networks, key=lambda n: n.name):
                network_records.append(
                    {
                        'name': net.name,
                        'strict_firewall': bool(net.firewall.enabled),
                        'vm_count': usage.get(net.name, 0),
                    }
                )

        if want in {'all', 'folders'}:
            folder_records = []
            for att in sorted(
                reg.attachments,
                key=lambda x: (
                    x.vm_name,
                    x.owner_principal_id,
                    x.host_path,
                ),
            ):
                folder_records.append(
                    {
                        'host_path': att.host_path,
                        'vm': att.vm_name,
                        'owner': attachment_owner_label(
                            reg, att.owner_principal_id
                        ),
                        'mode': att.mode,
                        'access': att.access,
                        'guest_dst': att.guest_dst,
                        'state': att.state,
                        'source': inspect_attachment_source(att).describe(),
                    }
                )

        if args.json:
            # Machine-readable view: exactly one JSON object on stdout and
            # nothing else, so callers can pipe it straight into jq or a
            # parser. Only the requested sections are present.
            payload: dict[str, Any] = {'section': want}
            payload['config_store'] = str(reg_path)
            payload['store_kind'] = reg.store_kind
            if reg.store_kind == 'machine':
                payload['trust_mode'] = TRUST_MODE
            if vm_records is not None:
                payload['vms'] = vm_records
            if network_records is not None:
                payload['networks'] = network_records
            if folder_records is not None:
                payload['folders'] = folder_records
            print(json.dumps(payload, indent=2))
            return 0

        if want in {'all', 'vms'}:
            print('Managed VMs')
            if reg.store_kind == 'machine':
                print(f'  Trust mode: {TRUST_MODE}')
            if not vm_records:
                print('  (none)')
            else:
                for rec in vm_records:
                    print(
                        f'  - {rec["name"]} | network={rec["network"]} '
                        f'| strict_firewall={"yes" if rec["strict_firewall"] else "no"} '
                        f'| access={rec["access_active"]}/{rec["access_total"]} active '
                        f'| store={reg_path}'
                    )

        if want in {'all', 'networks'}:
            if want == 'all':
                print('')
            print('Managed Networks')
            if not network_records:
                print('  (none)')
            else:
                for rec in network_records:
                    print(
                        f'  - {rec["name"]} '
                        f'| strict_firewall={"yes" if rec["strict_firewall"] else "no"} '
                        f'| vm_count={rec["vm_count"]}'
                    )

        if want in {'all', 'folders'}:
            if want == 'all':
                print('')
            print('Attached Folders (saved records; host-source observations only)')
            if not folder_records:
                print('  (none)')
            else:
                for rec in folder_records:
                    print(
                        f'  - {rec["host_path"]} | vm={rec["vm"]} '
                        f'| owner={rec["owner"]} '
                        f'| mode={rec["mode"]} | access={rec["access"]} '
                        f'| guest_dst={rec["guest_dst"] or "(default)"} '
                        f'| state={rec["state"]} | {rec["source"]}'
                    )
        print('')
        print(f'Config store: {reg_path}')
        return 0


class StatusCLI(_BaseCommand):
    """Report setup progress across host, network, VM, SSH, and provisioning."""

    sudo: bool = kwconf.Flag(
        False,
        help='Run privileged status checks (virsh/nft/image) with sudo.',
    )
    vm: str = kwconf.Value(
        '',
        help='Optional VM name override.',
    )
    detail: bool = kwconf.Flag(
        False,
        help='Include raw diagnostics (virsh/nft/ssh probe outputs).',
        alias=['details'],
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        cfg = None
        path = None
        try:
            if args.config is not None or cfg_path(None).exists():
                cfg, path = load_cfg_with_path(args.config, vm_opt=args.vm)
            else:
                cfg, path = resolve_cfg_for_code(
                    config_opt=None,
                    vm_opt=args.vm,
                    host_src=Path.cwd(),
                )
        except InvalidConfigError:
            # Host checks and the healthy fragments are still worth showing,
            # but this must not look like a working setup.
            print(render_global_status(cfg_path(args.config)))
            return 2
        except NoVMContextError as ex:
            # Only "this store names no single VM" earns the global fallback.
            # AIVMError subclasses RuntimeError, so catching RuntimeError here
            # also swallowed broken-config errors (an unresolvable network
            # reference, say) and rendered them as a reassuring global status.
            log.debug('Status VM-resolution fallback: {}', ex)
            cfg = None
            path = None
        if cfg is None or path is None:
            print(render_global_status(cfg_path(args.config)))
            return 0
        mgr = CommandManager.current()
        with mgr.intent(
            f'Inspect status for {cfg.vm.name}',
            why='Summarize host, network, firewall, VM, and SSH readiness for this managed VM.',
            role='read',
        ):
            if args.sudo:
                mgr.confirm_sudo_scope(
                    yes=args.yes,
                    purpose=(
                        f"Inspect host/libvirt/firewall/VM state for status of '{cfg.vm.name}'."
                    ),
                    role='read',
                    preview_cmds=anticipated_status_sudo_commands(
                        cfg, detail=args.detail
                    ),
                )
            print(
                render_status(cfg, path, detail=args.detail, use_sudo=args.sudo)
            )
        return 0


class AgentVMModalCLI(kwconf.ModalCLI):
    """Local libvirt/KVM sandbox VM manager for coding agents."""

    def argparse(
        self,
        parser: Any = None,
        special_options: Any = ...,
        fuzzy_hyphens: int | None = None,
        short_alias_clusters: bool | None = None,
    ) -> Any:
        # kwconf hardcodes the modal version option as ``--version`` with
        # no ``-V`` alias (true in every release through 0.12.0, and no
        # hook to customize the spelling). Build the normal command tree
        # without that one action, then restore the same destination with
        # the conventional ``-V`` spelling as well.
        # kwconf initializes this attribute dynamically in ModalCLI.__init__.
        # getattr avoids asking mypy to infer its unannotated base type.
        version: str | None = getattr(self, 'version', None)
        self.version = None
        try:
            parser = super().argparse(
                parser=parser,
                special_options=special_options,
                fuzzy_hyphens=fuzzy_hyphens,
                short_alias_clusters=short_alias_clusters,
            )
        finally:
            self.version = version
        if version is not None:
            parser.add_argument(
                '-V',
                '--version',
                action='store_true',
                dest='__modal_version_request__',
                help='show version number and exit',
            )
        return parser

    build_parser = argparse

    # Keep the package version on the root modal. ``argparse`` above exposes
    # it as ``-V`` / ``--version`` without giving nested modals a version flag,
    # so ``aivm vm --version`` remains an unrecognized argument.
    __version__ = __version__

    help = HelpModalCLI
    status = StatusCLI
    list = ListCLI
    code = VMCodeCLI
    ssh = VMSSHCLI
    attach = VMAttachCLI
    detach = VMDetachCLI
    config = ConfigModalCLI
    vm = VMModalCLI
    host = HostModalCLI


def main(argv: list[str] | None = None) -> None:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        rc = AgentVMModalCLI.main(argv=argv, _noexit=True)
    except AIVMError as ex:
        # Domain-level failures are expected error conditions: surface the
        # message cleanly without dumping an internal traceback.
        print(f'ERROR: {ex}', file=sys.stderr)
        log.error('aivm error: {}', ex)
        sys.exit(2)
    except Exception as ex:
        # Unexpected failures propagate with their traceback (which repeats
        # the message), so log for the record but do not print it twice.
        log.error('Unhandled aivm error: {}', ex)
        raise

    assert isinstance(rc, int)
    if rc == 1 and any(arg in {'-h', '--help'} for arg in effective_argv):
        rc = 0
    sys.exit(rc)
