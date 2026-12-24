"""VM config-file helper CLI command implementations."""

from __future__ import annotations

from typing import Any

import kwconf

from ..scoped_store import resolve_store_scope
from ._common import _BaseCommand
from .config.edit import _edit_config_file, _resolve_config_edit_target


class VMEditCLI(_BaseCommand):
    """Edit the active or named VM config fragment in $EDITOR."""

    vm: str = kwconf.Value('', help='VM name override.', position=1)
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
            target='vm',
            name=str(args.vm or ''),
        )
        return _edit_config_file(path, resolve_store_scope(args.config), args)
