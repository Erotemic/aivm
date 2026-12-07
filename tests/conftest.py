"""Shared pytest fixtures.

The vocabulary these fixtures are built from lives in :mod:`tests.helpers`;
this module only promotes the pieces that enough files want to receive by
name rather than import.
"""

from __future__ import annotations

import os
from importlib.util import find_spec
from pathlib import Path

import pytest
from pytest import MonkeyPatch

from aivm.commands import CommandManager
from tests.helpers import written_cfg


# Installing the standalone broker must not opt AIVM into testing it.
# AIVM owns only its adapters and core-independence gates. The other
# test_secrets_* files are retained extraction-era copies of broker tests;
# run the authoritative implementation suite in the sibling repository.
# Keep the mixed identity_service module for its AIVM timeout/lease tests
# until those tests and their fixtures can be separated.
_SECRETS_INTEGRATION_TESTS = {
    'test_secrets_guest_identity_csr.py',
    'test_secrets_guest_identity_key_rotation.py',
    'test_secrets_identity_service.py',
    'test_secrets_transport.py',
    'test_secrets_vm_binding.py',
    'test_secrets_vm_enrollment_transport.py',
    'test_secrets_vm_identity_key_rotation.py',
    'test_secrets_vm_identity_renewal.py',
    'test_cli_vm_identity.py',
    'e2e/test_secrets.py',
}
_tests = Path(__file__).parent
_secrets_integration_requested = os.environ.get('AIVM_TEST_SECRETS') == '1'
_secrets_tests = {
    path.relative_to(_tests).as_posix()
    for path in _tests.glob('test_secrets_*.py')
} | _SECRETS_INTEGRATION_TESTS
_secrets_tests.discard('test_secrets_repository_boundary.py')
if _secrets_integration_requested:
    _secrets_tests.difference_update(_SECRETS_INTEGRATION_TESTS)
collect_ignore = [str(_tests / name) for name in sorted(_secrets_tests)]


def pytest_configure() -> None:
    if _secrets_integration_requested and find_spec('aivm_secrets') is None:
        raise pytest.UsageError(
            'AIVM_TEST_SECRETS=1 requires the separately installed '
            'aivm-secrets checkout; see docs/planning/optional-secrets-integration.md'
        )


@pytest.fixture(autouse=True)
def isolated_user_state(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> dict[str, Path]:
    """Route every implicit user or future machine path into the test sandbox.

    Subprocesses inherit these variables, so a missed explicit ``--config`` is
    still contained.  The machine-root variable is established before the
    production machine store exists so later tests cannot accidentally default
    to ``/var/lib/aivm``.
    """
    root = tmp_path / 'process-scope'
    paths = {
        'home': root / 'home',
        'config': root / 'xdg-config',
        'data': root / 'xdg-data',
        'cache': root / 'xdg-cache',
        'state': root / 'xdg-state',
        'machine': root / 'machine-state',
    }
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv('HOME', str(paths['home']))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(paths['config']))
    monkeypatch.setenv('XDG_DATA_HOME', str(paths['data']))
    monkeypatch.setenv('XDG_CACHE_HOME', str(paths['cache']))
    monkeypatch.setenv('XDG_STATE_HOME', str(paths['state']))
    monkeypatch.setenv('AIVM_MACHINE_STORE_ROOT', str(paths['machine']))
    return paths


@pytest.fixture(autouse=True)
def _fresh_command_manager() -> None:
    """Drop any manager a previous test activated.

    The manager is context-global; without this, a test that activates a
    manager with a non-default privilege mode would leak it into later
    tests that rely on ``CommandManager.current()`` defaults.
    """
    CommandManager.reset_current()


@pytest.fixture
def cfg_path(tmp_path: Path) -> Path:
    """A saved single-VM config store, sandboxed under ``tmp_path``.

    This is the scaffolding a CLI test opens with: a ``test-vm`` owned by
    ``agent`` whose every path lives inside the sandbox, written to a
    ``config.toml`` the CLI can be pointed at with ``--config``.
    """
    return written_cfg(tmp_path)


@pytest.fixture(autouse=True)
def _forbid_real_sudo(
    request: pytest.FixtureRequest, monkeypatch: MonkeyPatch
) -> None:
    """Fail any unit test whose command execution reaches real ``sudo``.

    Unit tests fake ``aivm.commands.subprocess.run``; a test that misses
    the fake escalates *for real* on hosts with passwordless sudo -- the
    suite once wrote root-owned files under ``/var/lib/aivm`` this way --
    and fails with a password-prompt error everywhere else.  Wrapping the
    real ``subprocess.run`` turns that machine-dependent outcome into one
    deterministic, loud failure.  A test's own monkeypatch of
    ``aivm.commands.subprocess.run`` replaces this wrapper for its
    duration, so recorder-driven tests are unaffected.  E2E suites run
    real commands by design and are exempt via their ``e2e`` marker.
    """
    if request.node.get_closest_marker('e2e'):
        return
    import subprocess

    real_run = subprocess.run

    def guarded_run(cmd, *args, **kwargs):  # type: ignore[no-untyped-def]
        argv = (
            [str(part) for part in cmd]
            if isinstance(cmd, (list, tuple))
            else [str(cmd)]
        )
        if argv and Path(argv[0]).name == 'sudo':
            raise AssertionError(
                f'unit test attempted a real sudo command: {argv!r}. '
                'Fake the process boundary (tests.helpers.command_recorder '
                'over aivm.commands.subprocess.run) or stub the escalating '
                'seam.'
            )
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr('aivm.commands.subprocess.run', guarded_run)


@pytest.fixture(autouse=True)
def _pin_privilege_probe(monkeypatch: MonkeyPatch) -> None:
    """Pin the libvirt-without-sudo capability probe to "unavailable" by default.

    Most unit tests fake subprocess execution and assert on the classic
    sudo-prefixed command shapes. With the default ``privilege_mode='as-needed'``
    the first libvirt command would first submit a live
    ``virsh -c qemu:///system list --name`` capability probe, which those
    strict fakes reject. Pinning the probe to False makes 'as-needed'
    behave exactly like 'always' in tests; privilege-specific tests override this
    fixture explicitly.
    """
    monkeypatch.setattr('aivm.privilege.libvirt_without_sudo_ok', lambda: False)
