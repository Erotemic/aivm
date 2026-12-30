"""Guard AIVM's ordinary runtime against the optional sibling package.

The independent distribution lives in ../aivm-secrets, not inside AIVM.
"""
from __future__ import annotations

import ast
import importlib.machinery
import importlib.util
import runpy
from email.parser import Parser
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AIVM = ROOT / 'aivm'

# Historical experimental entry points, not approval for more product coupling.
OPT_IN_ADAPTERS = {
    'aivm/cli/vm_connect.py',
    'aivm/cli/vm_identity.py',
    'aivm/secrets_transport.py',
    'aivm/secrets_identity_transport.py',
    'aivm/secrets_identity_vm.py',
}


def _cross_package_imports(path: Path) -> set[str]:
    """Detect Python import edges without loading experimental dependencies."""
    names: set[str] = set()
    tree = ast.parse(path.read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(
                item.name for item in node.names
                if item.name == 'aivm_secrets' or
                item.name.startswith('aivm_secrets.')
            )
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module and (
                node.module == 'aivm_secrets' or
                node.module.startswith('aivm_secrets.')
            ):
                names.add(node.module)
    return names


def test_aivm_has_no_new_cross_package_imports() -> None:
    """Only the existing optional adapters may reference the error contract."""
    for path in sorted(AIVM.rglob('*.py')):
        names = _cross_package_imports(path)
        if not names:
            continue
        relative = path.relative_to(ROOT).as_posix()
        assert relative in OPT_IN_ADAPTERS, (relative, names)
        assert names == {'aivm_secrets.errors'}, (relative, names)


def test_aivm_never_names_the_key_destruction_verb() -> None:
    """Only a direct issuer operator may request destruction of private keys.

    Retain this AIVM-owned gate from the extraction-era broker purity tests.
    """
    found = []
    for path in sorted(AIVM.rglob('*.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and 'prune-keys' in node.value
            ):
                found.append(f'{path.relative_to(ROOT)}:{node.lineno}')
    assert found == []


@pytest.mark.parametrize('installed', [False, True])
@pytest.mark.parametrize('opt_in', [False, True])
def test_secrets_collection_requires_explicit_opt_in(
    monkeypatch: pytest.MonkeyPatch, installed: bool, opt_in: bool,
) -> None:
    """Test the actual conftest's collection policy without the broker."""
    if opt_in:
        monkeypatch.setenv('AIVM_TEST_SECRETS', '1')
    else:
        monkeypatch.delenv('AIVM_TEST_SECRETS', raising=False)

    real_find_spec = importlib.util.find_spec

    def find_spec(name, *args, **kwargs):
        if name == 'aivm_secrets':
            if installed:
                return importlib.machinery.ModuleSpec(name, loader=None)
            return None
        return real_find_spec(name, *args, **kwargs)

    monkeypatch.setattr(importlib.util, 'find_spec', find_spec)
    state = runpy.run_path(str(ROOT / 'tests/conftest.py'))
    ignored = {
        Path(path).relative_to(ROOT / 'tests').as_posix()
        for path in state['collect_ignore']
    }
    assert 'test_secrets_repository_boundary.py' not in ignored
    # Broker-owned implementation tests are never part of ordinary discovery,
    # even in the explicit AIVM integration suite.
    assert {'test_secrets_purity.py', 'test_secrets_mutation.py',
            'test_secrets_egress.py', 'test_secrets_presets.py'} <= ignored
    for path in ('test_secrets_transport.py', 'test_cli_vm_identity.py',
                 'test_secrets_guest_identity_csr.py', 'e2e/test_secrets.py',
                 'test_secrets_identity_service.py'):
        assert (path in ignored) == (not opt_in)
    if opt_in and not installed:
        with pytest.raises(pytest.UsageError, match='requires the separately installed'):
            state['pytest_configure']()
    else:
        state['pytest_configure']()


def test_aivm_core_install_has_no_secrets_requirements() -> None:
    """Neither default install nor ordinary AIVM extras require secrets."""
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']
    dependencies = project['dependencies']
    assert all(
        not dependency.lower().replace('_', '-').startswith(
            ('aivm-secrets', 'cryptography'))
        for dependency in dependencies
    )
    extras = project['optional-dependencies']
    assert 'secrets' not in extras
    assert all('secrets' not in value.lower() for values in extras.values()
               for value in values)


def test_normal_cli_imports_with_secrets_completely_unavailable() -> None:
    """Import the real CLI in a fresh process that rejects secrets imports.

    In particular, vm_identity is registered by the ordinary VM command tree;
    do not let registration eagerly import its experimental implementation.
    """
    program = '''
import importlib.abc
import sys
from types import SimpleNamespace

class BlockSecrets(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if (fullname in {'aivm_secrets', 'cryptography'} or
                fullname.startswith(('aivm_secrets.', 'cryptography.'))):
            raise ModuleNotFoundError('optional broker/crypto unavailable',
                                      name=fullname)

sys.meta_path.insert(0, BlockSecrets())
import aivm.cli.main
from aivm.cli import vm_identity
assert 'aivm_secrets' not in sys.modules
assert 'cryptography' not in sys.modules
# Explicitly opting in must report the unavailable dependency, not a traceback.
assert vm_identity._run_identity(SimpleNamespace(identity_root='example'),
                                 renew=False) == 1
assert 'aivm_secrets' not in sys.modules
'''
    result = subprocess.run(
        [sys.executable, '-c', program], cwd=str(ROOT),
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert 'requires the separately installed' in result.stderr


def _wheel(project: Path, output: Path) -> zipfile.ZipFile:
    """Build an actual wheel offline; never rely only on pyproject text."""
    result = subprocess.run(
        [sys.executable, '-m', 'pip', 'wheel', '--no-index',
         '--no-build-isolation', '--no-deps', '--wheel-dir', str(output),
         str(project)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=90,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    wheels = sorted(output.glob('*.whl'))
    assert len(wheels) == 1, wheels
    return zipfile.ZipFile(wheels[0])


def test_vendored_secrets_package_has_been_removed() -> None:
    """The code exercised by opt-in sessions must come from the other repo."""
    assert not (ROOT / 'aivm_secrets').exists()


def test_distribution_wheel_excludes_secrets(tmp_path: Path) -> None:
    """Core AIVM's wheel cannot co-install code from the sibling package."""
    core_dir = tmp_path / 'core'
    core_dir.mkdir()
    with _wheel(ROOT, core_dir) as archive:
        names = archive.namelist()
        assert any(name.startswith('aivm/') for name in names)
        assert not any(name.startswith('aivm_secrets/') for name in names)
        info = next(name for name in names if name.endswith('/METADATA'))
        metadata = Parser().parsestr(archive.read(info).decode('utf-8'))
        assert metadata['Name'] == 'aivm'
        required = metadata.get_all('Requires-Dist', [])
        assert not any('aivm-secrets' in line.lower() for line in required)
        assert not any('cryptography' in line.lower() for line in required)
        entry = next(name for name in names if name.endswith('/entry_points.txt'))
        scripts = archive.read(entry).decode('utf-8')
        assert 'aivm = aivm.cli:main' in scripts
        assert 'aivm-secrets =' not in scripts



def test_core_ci_does_not_require_unpublished_secrets_checkout() -> None:
    """Ordinary CI runs without the independently maintained source tree."""
    workflow = (ROOT / '.github/workflows/tests.yml').read_text()
    assert './aivm_secrets' not in workflow
    for script in ('run_linter.sh', 'run_type_checks.sh'):
        assert 'aivm_secrets' not in (ROOT / script).read_text()


def test_core_sdist_excludes_experimental_package(tmp_path: Path) -> None:
    """A source-distribution install cannot silently resurrect co-shipping."""
    # The AIVM release workflow uploads both a wheel and an sdist.
    script = (
        'from setuptools import build_meta; import sys; '
        'build_meta.build_sdist(sys.argv[1])'
    )
    result = subprocess.run(
        [sys.executable, '-c', script, str(tmp_path)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=90,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    archives = sorted(tmp_path.glob('aivm-*.tar.gz'))
    assert len(archives) == 1, archives
    with tarfile.open(archives[0], 'r:gz') as archive:
        names = archive.getnames()
        assert any('/aivm/' in name for name in names)
        assert not any('/aivm_secrets/' in name for name in names)
