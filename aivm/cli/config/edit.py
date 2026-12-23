"""``aivm config edit`` — open a config fragment in $EDITOR."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import kwconf

from ...config_store import (
    ConfigProblem,
    diagnose_config_document,
    require_vm,
)
from ...config_store.io import pending_vm_renames
from ...errors import AIVMError
from ...profile_store import UserProfileStore, save_user_profile
from ...scoped_store import (
    StoreScope,
    load_scope_profile,
    load_scope_store,
    resolve_store_scope,
    save_scope_store,
)
from .._common import _BaseCommand
from ..vm_rename_request import offer_vm_rename
from .editor import edit_path, print_config_problems, select_editor_command
from .paths import _role_source, _vm_config_source


class ConfigEditCLI(_BaseCommand):
    """Edit a config fragment in $EDITOR.

    Targets:
      global/root/base/config  -> config.toml
      profile                  -> the caller's private profile.toml
      defaults                 -> defaults.toml when formatted
      networks                 -> networks.toml when formatted
      vm [NAME]                -> the named VM fragment, defaulting to active_vm
      NAME                     -> shorthand for `vm NAME` when NAME is a VM
    """

    target: str = kwconf.Value(
        'global',
        help=(
            'Edit target: global, profile, defaults, networks, vm, '
            'active-vm, or VM name.'
        ),
        position=1,
    )
    name: str = kwconf.Value(
        '',
        help=(
            'Optional name for targets that need one, e.g. '
            '`vm aivm-2404-workstation`.'
        ),
        position=2,
    )
    editor: str = kwconf.Value(
        '',
        help='Editor command override (default: $EDITOR/$VISUAL, then nano/vi).',
    )
    visual: bool = kwconf.Flag(
        False,
        help='If true, then prefer $VISUAL over $EDITOR.',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        path = _resolve_config_edit_target(
            config_opt=args.config,
            target=str(args.target or 'global'),
            name=str(args.name or ''),
        )
        scope = resolve_store_scope(args.config)
        if scope.profile_path is not None and path == scope.profile_path:
            if not path.exists():
                save_user_profile(UserProfileStore(), path)
        elif path == scope.store_path and not path.exists():
            reg = load_scope_store(scope)
            save_scope_store(
                scope,
                reg,
                reason='Create config document before editing.',
            )
        return _edit_config_file(path, scope, args)


def _editor_command(args: Any) -> list[str]:
    """Return the editor command prefix selected by CLI args/environment."""
    command = select_editor_command(
        editor=str(args.editor or ''),
        prefer_visual=bool(args.visual),
        fallbacks=('nano', 'vi'),
        required=True,
    )
    assert command is not None
    return command


def _edit_config_file(path: Path, scope: StoreScope, args: Any) -> int:
    """Edit one store file, and do not let a mistake go unnoticed.

    A bad edit otherwise surfaces later, in an unrelated command. Returns
    nonzero when the store is left invalid.
    """
    command = _editor_command(args)
    before = path.read_bytes() if path.exists() else None
    names_before = _vm_names_in(path, scope.store_path)
    while True:
        edit_path(path, command)
        for request in pending_vm_renames(scope.store_path):
            if request.path != path.resolve() or (
                request.ambiguous and request.old not in names_before
            ):
                continue
            result = offer_vm_rename(
                request, scope, config_opt=args.config, can_ask=not args.yes
            )
            if result is not None:
                return result
        problems = _edit_problems(path, scope, names_before)
        if not problems:
            return 0
        print_config_problems(problems)
        choice = 'k'
        if sys.stdin.isatty() and not args.yes:
            try:
                choice = (
                    input('Edit again, revert this edit, or keep it? [E/r/k]: ')
                    .strip()
                    .lower()
                )
            except EOFError:
                choice = 'k'
        if choice in {'k', 'keep'}:
            print(
                f'Kept {path} as edited. Rerun this command to fix it, and '
                'check with `aivm config lint`.',
                file=sys.stderr,
            )
            return 2
        if choice in {'r', 'revert'}:
            # In place, so a shared store keeps its group and mode.
            path.write_bytes(before or b'')
            print(f'Reverted {path}.', file=sys.stderr)
            return 2 if _edit_problems(path, scope, set()) else 0


def _vm_names_in(path: Path, root: Path) -> set[str]:
    sources = diagnose_config_document(root).vm_sources
    return {name for name, src in sources.items() if src == path.resolve()}


def _edit_problems(
    path: Path, scope: StoreScope, names_before: set[str]
) -> list[ConfigProblem]:
    problems = list(diagnose_config_document(scope.store_path).problems)
    if path == scope.profile_path:
        try:
            load_scope_profile(scope)
        except (ValueError, TypeError) as ex:
            problems.append(ConfigProblem(path, str(ex)))
    if any(item.path == path.resolve() for item in problems):
        return problems
    names = _vm_names_in(path, scope.store_path)
    removed, added = names_before - names, names - names_before
    # A name matching its fragment's filename is a repair, not a rename.
    if len(removed) == len(added) == 1 and added != {path.stem}:
        old, new = removed.pop(), added.pop()
        problems.append(
            ConfigProblem(
                path,
                f'VM {old!r} was renamed to {new!r}. The name identifies the '
                'libvirt domain, disk, and credentials, which this edit does '
                f'not move. Put {old!r} back, then use '
                f'`aivm vm rename {new} --vm {old}`.',
            )
        )
    return problems


def _resolve_config_edit_target(
    *, config_opt: str | None, target: str, name: str = ''
) -> Path:
    """Resolve a user-facing config edit target to a physical file."""
    scope = resolve_store_scope(config_opt)
    root = scope.store_path
    # Repairing an invalid store is this command's job, so it must open one.
    loaded = diagnose_config_document(root)
    cfg_dir = root.parent
    target_norm = (target or 'global').strip().lower().replace('_', '-')
    name = str(name or '').strip()

    if target_norm in {'global', 'root', 'base', 'config', ''}:
        return root

    if target_norm in {'profile', 'user', 'preferences'}:
        if scope.profile_path is None:
            raise AIVMError(
                'Legacy stores do not have a separate user profile.'
            )
        return scope.profile_path

    if target_norm in {'defaults', 'default'}:
        src = _role_source(loaded, 'defaults')
        if src is not None:
            return src
        return cfg_dir / 'defaults.toml' if loaded.layout == 'split' else root

    if target_norm in {'networks', 'network', 'net'}:
        src = _role_source(loaded, 'networks')
        if src is not None:
            return src
        return cfg_dir / 'networks.toml' if loaded.layout == 'split' else root

    if target_norm in {'vm', 'vms', 'active-vm', 'active'}:
        # Only read the profile when it is needed: a broken one must not
        # block `aivm config edit profile`.
        vm_name = name or (
            load_scope_profile(scope).active_vm
            if scope.is_machine
            else loaded.store.active_vm
        )
    else:
        # Convenience: a bare managed VM name selects its fragment.
        vm_name = target

    if not vm_name:
        raise AIVMError('No VM specified and active_vm is unset.')
    if vm_name in loaded.vm_sources:
        return loaded.vm_sources[vm_name]
    # A fragment whose `name` was changed or is unreadable is still the file
    # the caller means.
    for source in loaded.sources:
        if source.role == 'vm' and source.path.stem == vm_name:
            return source.path
    if loaded.problems and loaded.layout != 'split':
        return root
    require_vm(loaded.store, vm_name)
    return _vm_config_source(root, loaded, vm_name)
