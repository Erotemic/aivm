"""``aivm config show`` and ``aivm config format``."""

from __future__ import annotations

import shlex
import sys
from pathlib import Path
from typing import Any, ClassVar

import kwconf

from ...config import dump_toml
from ...config_store import (
    diagnose_config_document,
    format_existing_config,
)
from ...scoped_store import resolve_store_scope
from ...services import cfg_path, load_cfg_with_path
from ...terminal import highlight_code
from .._common import _BaseCommand
from .editor import print_config_problems


class ConfigShowCLI(_BaseCommand):
    """Show AIVM config content.

    By default this prints the canonical source document.  For split layouts,
    that source document is the deterministic concatenation of
    ``config.toml``, ``defaults.toml``, ``networks.toml``, and sorted
    ``vms/*.toml`` fragments.
    """

    # Even the shared CLI option lookup must not lock/create the store.
    _read_only_store: ClassVar[bool] = True

    vm: str = kwconf.Value(
        '',
        help='Optional VM name override for --resolved output.',
        position=1,
    )
    resolved: bool = kwconf.Flag(
        False,
        help='Show effective VM config after defaults/network resolution.',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        scope = resolve_store_scope(args.config)
        path = scope.store_path
        loaded = diagnose_config_document(path, read_only=True)
        if not loaded.sources:
            command = 'aivm config init'
            if args.config:
                command += f' --config {shlex.quote(str(path))}'
            print(
                f'Config store not initialized: {path}\n'
                f'Run `{command}` to create it.',
                file=sys.stderr,
            )
            return 2

        vm_name = str(args.vm or '').strip()
        if args.resolved or vm_name:
            cfg, resolved_store_path = load_cfg_with_path(
                args.config,
                vm_opt=vm_name,
                host_src=Path.cwd(),
                persist_runtime_defaults=False,
            )
            toml_text = '\n'.join(
                [
                    f'# Store: {resolved_store_path}',
                    f'# VM: {cfg.vm.name}',
                    dump_toml(cfg),
                ]
            )
        else:
            toml_text = loaded.source_text
        print_config_problems(loaded.problems)
        text = highlight_code(toml_text, lexer_name='toml')
        print(text, end='')
        return 0


class ConfigFormatCLI(_BaseCommand):
    """Format config into the canonical split-file layout."""

    dry_run: bool = kwconf.Flag(
        False,
        short_alias=['n'],
        help='Show the files that would be written without modifying them.',
    )
    force: bool = kwconf.Flag(
        False,
        short_alias=['f'],
        help='Rewrite existing formatted fragments from the loaded logical document.',
    )
    no_backup: bool = kwconf.Flag(
        False,
        help='Do not make a config.toml.bak backup before rewriting config.toml.',
    )

    @classmethod
    def main(cls, argv: bool = True, **kwargs: Any) -> int:
        args = cls.cli(argv=argv, data=kwargs)
        path = cfg_path(args.config)
        targets = format_existing_config(
            path,
            backup=not args.no_backup,
            dry_run=args.dry_run,
            force=args.force,
        )
        if args.dry_run:
            print('Would write formatted config paths:')
        else:
            print('Wrote formatted config paths:')
        for fpath in targets:
            print(f'  {fpath}')
        if not args.dry_run:
            print('Validate with: aivm config paths && aivm config show')
        return 0
