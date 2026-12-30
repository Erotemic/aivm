"""Offer to carry out a rename that was requested by editing the config."""

from __future__ import annotations

import sys

from ..config_store.io import set_vm_fragment_name
from ..config_store.vm_names import VMRenameRequest
from ..scoped_store import StoreScope


def offer_vm_rename(
    request: VMRenameRequest,
    scope: StoreScope,
    *,
    config_opt: str | None,
    can_ask: bool,
) -> int | None:
    """Ask about ``request``; return the rename's exit code if it was run.

    ``--yes`` does not answer this question: moving a VM's disk needs more
    than an edited string to go on, so callers pass ``can_ask=False``.
    Either answer first puts the old name back, because until the VM has
    moved that is the name which is true.
    """
    print(
        f'{request.path} now names VM {request.old!r} as {request.new!r}.',
        file=sys.stderr,
    )
    if not can_ask or not sys.stdin.isatty():
        print(
            'Not renaming it without confirmation. Run `aivm vm update` '
            'interactively, without --yes or --dry_run, to be asked.',
            file=sys.stderr,
        )
        return None
    try:
        answer = input(
            f'Rename this VM to {request.new!r}, moving its disk and libvirt '
            'domain? [y/N]: '
        )
    except EOFError:
        return None
    set_vm_fragment_name(scope.store_path, request.path, request.old)
    if answer.strip().lower() not in {'y', 'yes'}:
        print(f'Kept the name {request.old!r}.', file=sys.stderr)
        return None
    print(
        'If the rename is refused, fix the reason given and run '
        f'`aivm vm rename {request.new} --vm {request.old}`.',
        file=sys.stderr,
    )
    # Imported here because the lifecycle commands pull in the whole VM stack.
    from .vm_lifecycle import VMRenameCLI

    return VMRenameCLI.main(
        argv=False, to=request.new, vm=request.old, config=config_opt
    )
