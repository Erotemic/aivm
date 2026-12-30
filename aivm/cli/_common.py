"""CLI command base class and per-invocation option resolution.

Application services (config loading, VM resolution, store persistence,
host-dependency gating) live in :mod:`aivm.services`; this module only
holds what is genuinely CLI-shaped: the shared option surface and the
logging/manager activation performed when a command parses.
"""

from __future__ import annotations

import os
import sys
from contextvars import ContextVar
from typing import Any, Callable, Self, cast

import kwconf
from loguru import logger

from ..commands import CommandManager
from ..config_store import find_vm, inspect_store_for_preview, load_store
from ..errors import PrivilegeModeError
from ..scoped_store import load_scope_profile, resolve_store_scope
from ..services import bind_active_config_option

log = logger
_LAST_LOGGING_STATE: tuple[str, bool, int] | None = None
_CURRENT_YES_SUDO: ContextVar[bool] = ContextVar(
    'aivm_current_yes_sudo', default=False
)
_CURRENT_AUTO_APPROVE_READONLY_SUDO: ContextVar[bool] = ContextVar(
    'aivm_current_auto_approve_readonly_sudo', default=True
)


class _BaseCommand(kwconf.Config):
    """Base options shared by all commands."""

    __special_options__ = False

    config: str | None = kwconf.Value(
        None,
        short_alias=['c'],
        help=(
            'Explicit config-store path. Without this option, AIVM uses an '
            'existing legacy or machine store. On a fresh implicit install, '
            '`aivm config init` asks whether the machine store should be '
            'shared under /var/lib/aivm/machine or personal under the user '
            'data directory.'
        ),
    )
    verbose: int = kwconf.Value(
        0,
        short_alias=['v'],
        isflag='counter',
        help='Increase verbosity (-v, -vv).',
    )
    yes: bool = kwconf.Flag(
        False,
        short_alias=['y'],
        help='Auto-approve interactive confirmations.',
    )
    yes_sudo: bool = kwconf.Flag(
        False,
        help='Auto-approve sudo confirmation prompts only.',
    )

    @classmethod
    def cli(cls, *args: Any, **kwargs: Any) -> Self:  # type: ignore
        # kwconf annotates the base ``Config`` but builds an instance of ``cls``.
        parsed = cast(Self, super().cli(*args, **kwargs))
        # Some inspection commands have no --dry-run flag because every
        # invocation must be read-only, including the settings lookup here.
        preview = bool(getattr(parsed, 'dry_run', False)) or bool(
            getattr(cls, '_read_only_store', False)
        )
        cfg_verbosity = _resolve_cfg_verbosity(
            parsed.config, preview=preview
        )
        cfg_yes_sudo = _resolve_cfg_yes_sudo(parsed.config, preview=preview)
        cfg_auto_approve_readonly_sudo = (
            _resolve_cfg_auto_approve_readonly_sudo(
                parsed.config, preview=preview
            )
        )
        privilege_mode = _resolve_cfg_privilege_mode(
            parsed.config, preview=preview
        )
        if str(privilege_mode).strip().lower() == 'never':
            raise PrivilegeModeError(
                'behavior.privilege_mode = never is not supported in this '
                'release. Managed nftables and new host bind mounts still '
                'require escalation, so aivm refuses to advertise a global '
                'no-sudo guarantee. Use as-needed or always.'
            )
        effective_yes_sudo = parsed.yes_sudo or parsed.yes or cfg_yes_sudo
        setattr(parsed, 'yes_sudo', effective_yes_sudo)
        _CURRENT_YES_SUDO.set(effective_yes_sudo)
        _CURRENT_AUTO_APPROVE_READONLY_SUDO.set(cfg_auto_approve_readonly_sudo)
        # Optional features resolve their own settings from this store; the
        # shared option surface stays free of any single feature's config.
        bind_active_config_option(parsed.config)
        CommandManager.activate(
            CommandManager(
                yes=parsed.yes,
                yes_sudo=effective_yes_sudo,
                auto_approve_readonly_sudo=cfg_auto_approve_readonly_sudo,
                privilege_mode=privilege_mode,
                dry_run=bool(getattr(parsed, 'dry_run', False)),
            )
        )
        args_verbose = int(parsed.verbose or 0)
        _setup_logging(args_verbose, cfg_verbosity)
        log.trace(
            'Parsed command {} with config={} verbose={} yes={} yes_sudo={} auto_approve_readonly_sudo={} privilege_mode={}',
            cls.__name__,
            parsed.config,
            args_verbose,
            parsed.yes,
            parsed.yes_sudo,
            cfg_auto_approve_readonly_sudo,
            privilege_mode,
        )
        return parsed


def _resolve_cfg_verbosity(
    config_opt: str | None, *, preview: bool = False
) -> int:
    cfg_verbosity = 1
    try:
        scope = resolve_store_scope(config_opt)
        path = scope.store_path
        if scope.is_machine:
            return int(load_scope_profile(scope).behavior.verbose or 1)
        if path.exists():
            reg = (
            inspect_store_for_preview(path) if preview else load_store(path)
        )
            behavior_verbose = int(reg.behavior.verbose or 1)
            if behavior_verbose != 1:
                cfg_verbosity = behavior_verbose
            elif reg.active_vm:
                rec = find_vm(reg, reg.active_vm)
                if rec is not None:
                    cfg_verbosity = int(rec.cfg.verbosity)
            elif reg.defaults is not None:
                cfg_verbosity = int(reg.defaults.verbosity)
    except Exception:
        cfg_verbosity = 1
    return cfg_verbosity


def _resolve_cfg_yes_sudo(
    config_opt: str | None, *, preview: bool = False
) -> bool:
    cfg_yes_sudo = False
    try:
        scope = resolve_store_scope(config_opt)
        path = scope.store_path
        if scope.is_machine:
            return load_scope_profile(scope).behavior.yes_sudo
        if path.exists():
            reg = (
            inspect_store_for_preview(path) if preview else load_store(path)
        )
            cfg_yes_sudo = reg.behavior.yes_sudo
    except Exception:
        cfg_yes_sudo = False
    return cfg_yes_sudo


def _resolve_cfg_privilege_mode(
    config_opt: str | None, *, preview: bool = False
) -> str:
    from ..modes import DEFAULT_PRIVILEGE_MODE, normalize_privilege_mode

    # An unreadable store falls back to the default, but a store that names
    # an unknown mode must not: normalize_privilege_mode raises, and letting
    # that escape is the point -- silently choosing a privilege mode for the
    # user is what we are trying to avoid.
    try:
        scope = resolve_store_scope(config_opt)
        if scope.is_machine:
            return str(
                normalize_privilege_mode(
                    load_scope_profile(scope).behavior.privilege_mode
                )
            )
        path = scope.store_path
        if not path.exists():
            return str(DEFAULT_PRIVILEGE_MODE)
        reg = (
            inspect_store_for_preview(path) if preview else load_store(path)
        )
    except Exception:
        return str(DEFAULT_PRIVILEGE_MODE)
    return str(normalize_privilege_mode(reg.behavior.privilege_mode))


def _resolve_cfg_auto_approve_readonly_sudo(
    config_opt: str | None, *, preview: bool = False
) -> bool:
    auto_approve_readonly_sudo = True
    try:
        scope = resolve_store_scope(config_opt)
        path = scope.store_path
        if scope.is_machine:
            return load_scope_profile(scope).behavior.auto_approve_readonly_sudo
        if path.exists():
            reg = (
            inspect_store_for_preview(path) if preview else load_store(path)
        )
            auto_approve_readonly_sudo = reg.behavior.auto_approve_readonly_sudo
    except Exception:
        auto_approve_readonly_sudo = True
    return auto_approve_readonly_sudo


def _compact_log_format(record: Any) -> str:
    """Keep INFO labels from competing visually with command lines."""
    if record['level'].name == 'INFO':
        return '<dim>{level}:</dim> {message}\n{exception}'
    return '<level>{level}: {message}</level>\n{exception}'


def _setup_logging(args_verbose: int, cfg_verbosity: int) -> None:
    global _LAST_LOGGING_STATE
    effective_verbosity = args_verbose if args_verbose > 0 else cfg_verbosity
    level = 'WARNING'
    if effective_verbosity == 1:
        level = 'INFO'
    elif effective_verbosity == 2:
        level = 'DEBUG'
    elif effective_verbosity >= 3:
        level = 'TRACE'
    colorize = sys.stderr.isatty() and os.getenv('NO_COLOR') is None
    state = (level, colorize, id(sys.stderr))
    if _LAST_LOGGING_STATE == state:
        return
    logger.remove()
    # Default logs are an operator transcript, not a Python stack trace.
    # Keep the original attribution when explicitly asking for diagnostics.
    if level in {'DEBUG', 'TRACE'}:
        log_format: str | Callable[[Any], str] = (
            '<green>{time:YYYY-MM-DD HH:mm:ss.SSS}</green> | '
            '<level>{level: <8}</level> | '
            '<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - '
            '<level>{message}</level>'
        )
    else:
        log_format = _compact_log_format
    logger.add(sys.stderr, level=level, colorize=colorize, format=log_format)
    _LAST_LOGGING_STATE = state
    log.debug(
        'Logging configured at {} (effective_verbosity={}, colorize={})',
        level,
        effective_verbosity,
        colorize,
    )


__all__ = [
    '_BaseCommand',
    '_setup_logging',
    'log',
]
