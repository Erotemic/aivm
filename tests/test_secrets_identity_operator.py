"""P4a host operator commands and bounded guest client: entirely offline."""
from __future__ import annotations

import json
import os
import select
import stat
import threading
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from aivm_secrets import guest
from aivm_secrets.cli import main
from aivm_secrets.errors import SecretsError
from aivm_secrets.host.server import LocalServer
from aivm_secrets.identity.certificates import create_csr
from aivm_secrets.identity.enrollment import IdentityAuthority
from aivm_secrets.identity.service import UnixIdentityService
from tests.secrets_helpers import Harness, REPO


def cli(capsys, *args):
    words = [str(item) for item in args]
    if words[0] in ('request', 'inspect-csr', 'call'):
        code = main(['identity', *words])
        captured = capsys.readouterr()
        output, error = captured.out, captured.err
    else:
        command = [sys.executable, '-I', '-m', 'aivm_secrets', 'identity', *words]
        done = subprocess.run(command, capture_output=True, text=True, timeout=15)
        code, output, error = done.returncode, done.stdout, done.stderr
    return code, json.loads(output) if output else {}, error


def test_host_cli_init_request_inspect_enroll_issue_revoke(tmp_path, capsys):
    root, key, csr = tmp_path / 'authority', tmp_path / 'guest.key', tmp_path / 'guest.csr'
    code, data, err = cli(capsys, 'init', '--root', root,
                          '--issuer', 'aivm.test', '--audience', 'aivm-secrets.identity')
    assert code == 0 and data['subjects'] == {}
    code, req, err = cli(capsys, 'request', '--key', key, '--csr', csr)
    assert code == 0 and len(req['key_fingerprint']) == 64
    code, observed, err = cli(capsys, 'inspect-csr', '--csr', csr)
    assert observed['key_fingerprint'] == req['key_fingerprint']
    # Enrollment needs the exact approved key hash. A mismatched claim fails.
    code, _, err = cli(capsys, 'enroll', '--root', root, '--subject', 'vm-a',
                       '--csr', csr, '--approve-key-fingerprint', '0' * 64)
    assert code == 1
    code, result, err = cli(capsys, 'enroll', '--root', root, '--subject', 'vm-a',
                            '--csr', csr, '--approve-key-fingerprint', req['key_fingerprint'])
    assert code == 0 and Path(result['certificate']).exists()
    assert stat.S_IMODE(Path(result['certificate']).stat().st_mode) == 0o600
    code, status, err = cli(capsys, 'status', '--root', root)
    assert status['subjects']['vm-a']['active'] is True
    harness = Harness(tmp_path)
    try:
        capfile, tokenfile = tmp_path / 'raw-broker.cap', tmp_path / 'bound.jwt'
        capfile.write_text(harness.capability)
        capfile.chmod(0o600)
        code, issue, err = cli(capsys, 'issue', '--root', root, '--subject', 'vm-a',
                               '--capability-file', capfile, '--output', tokenfile)
        assert code == 0 and tokenfile.is_file()
        assert harness.capability not in tokenfile.read_text()
        # Host cannot accidentally overwrite an existing token file.
        code, _, err = cli(capsys, 'issue', '--root', root, '--subject', 'vm-a',
                           '--capability-file', capfile, '--output', tokenfile)
        assert code == 1
        code, revoked, err = cli(capsys, 'revoke', '--root', root, '--subject', 'vm-a')
        assert code == 0 and revoked['active'] is False
    finally:
        harness.broker.close()


def test_guest_client_cli_real_tls_to_host_broker(tmp_path, capsys):
    root, key, csr = tmp_path / 'authority', tmp_path / 'guest.key', tmp_path / 'guest.csr'
    assert cli(capsys, 'init', '--root', root, '--issuer', 'aivm.test')[0] == 0
    _, request, _ = cli(capsys, 'request', '--key', key, '--csr', csr)
    _, enrolled, _ = cli(capsys, 'enroll', '--root', root, '--subject', 'vm-a',
                          '--csr', csr, '--approve-key-fingerprint',
                          request['key_fingerprint'])
    harness = Harness(tmp_path)
    try:
        capfile, tokenfile = tmp_path / 'broker.cap', tmp_path / 'bound.jwt'
        capfile.write_text(harness.capability)
        capfile.chmod(0o600)
        assert cli(capsys, 'issue', '--root', root, '--subject', 'vm-a',
                   '--capability-file', capfile, '--output', tokenfile)[0] == 0
        authority = IdentityAuthority(root)
        with LocalServer(harness.broker, tmp_path / 'broker') as broker:
            listen = tmp_path / 'bridge' / 'identity.sock'
            with UnixIdentityService(authority=authority,
                                     broker_socket=broker.socket_path,
                                     listen=listen, max_connections=1) as bridge:
                thread = threading.Thread(target=bridge.serve)
                thread.start()
                code, result, err = cli(
                    capsys, 'call', '--socket', listen,
                    '--ca', IdentityAuthority(root).tls_paths()[2],
                    '--certificate', enrolled['certificate'],
                    '--key', key, '--jwt-file', tokenfile,
                    '--request', json.dumps({'operation': 'pr.view',
                        'arguments': {'repository': REPO, 'pr': 13861}}))
                assert code == 0 and result['ok'] is True
                assert result['result']['number'] == 13861
                thread.join(timeout=10)
                assert not thread.is_alive()
    finally:
        harness.broker.close()


def test_no_implicit_vm_actions_or_broker_start(tmp_path, capsys):
    root = tmp_path / 'authority'
    cli(capsys, 'init', '--root', root)
    assert not (root / 'broker.sock').exists()
    assert not (root / 'session.sock').exists()
    assert not list(root.glob('*.jwt'))


def test_rotate_ca_cli_requires_and_enforces_the_expected_root(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, key, csr = tmp_path / 'authority', tmp_path / 'guest.key', tmp_path / 'guest.csr'
    assert cli(capsys, 'init', '--root', root, '--issuer', 'aivm.test')[0] == 0
    _, request, _ = cli(capsys, 'request', '--key', key, '--csr', csr)
    _, enrolled, _ = cli(capsys, 'enroll', '--root', root, '--subject', 'vm-a',
                         '--csr', csr, '--approve-key-fingerprint',
                         request['key_fingerprint'])
    _, status, _ = cli(capsys, 'status', '--root', root)
    # The CAS is mandatory: argparse refuses the bare verb.
    done = subprocess.run([sys.executable, '-I', '-m', 'aivm_secrets',
                           'identity', 'rotate-ca', '--root', str(root)],
                          capture_output=True, text=True, timeout=15)
    assert done.returncode == 2 and '--expected-ca-sha256' in done.stderr
    code, _, error = cli(capsys, 'rotate-ca', '--root', root,
                         '--expected-ca-sha256', 'b' * 64)
    assert code == 1 and 'revoked' in error.lower()
    assert cli(capsys, 'status', '--root', root)[1] == status
    code, rotated, _ = cli(capsys, 'rotate-ca', '--root', root,
                           '--expected-ca-sha256', status['ca_sha256'])
    assert code == 0
    assert rotated['revoked'] == [{
        'subject': 'vm-a', 'epoch': enrolled['epoch'],
        'certificate_sha256': enrolled['certificate_sha256']}]
    # Re-enroll under the new root, then replay the first command: refused,
    # and the new enrollment survives.
    _, again, _ = cli(capsys, 'enroll', '--root', root, '--subject', 'vm-a',
                      '--csr', csr, '--approve-key-fingerprint',
                      request['key_fingerprint'])
    assert again['epoch'] == enrolled['epoch'] + 2
    code, _, _ = cli(capsys, 'rotate-ca', '--root', root,
                     '--expected-ca-sha256', status['ca_sha256'])
    assert code == 1
    _, after, _ = cli(capsys, 'status', '--root', root)
    assert after['subjects']['vm-a']['active'] is True
    assert after['subjects']['vm-a']['epoch'] == again['epoch']


def test_enroll_replace_cli_takes_an_optional_complete_cas(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, key, csr = tmp_path / 'authority', tmp_path / 'guest.key', tmp_path / 'guest.csr'
    assert cli(capsys, 'init', '--root', root, '--issuer', 'aivm.test')[0] == 0
    _, request, _ = cli(capsys, 'request', '--key', key, '--csr', csr)
    base = ['enroll', '--root', root, '--subject', 'vm-a', '--csr', csr,
            '--approve-key-fingerprint', request['key_fingerprint']]
    _, first, _ = cli(capsys, *base)
    stale = ['--expected-epoch', first['epoch'] + 1,
             '--expected-certificate-sha256', first['certificate_sha256']]
    current = ['--expected-epoch', first['epoch'],
               '--expected-certificate-sha256', first['certificate_sha256']]
    for refused in (base + ['--replace'] + stale,
                    base + ['--replace', '--expected-epoch', first['epoch']],
                    base + current):
        assert cli(capsys, *refused)[0] == 1
    assert cli(capsys, 'status', '--root', root)[1]['subjects']['vm-a'][
        'epoch'] == first['epoch']
    code, replaced, _ = cli(capsys, *base, '--replace', *current)
    assert code == 0 and replaced['epoch'] == first['epoch'] + 1
    # Plain --replace without a CAS keeps working.
    code, plain, _ = cli(capsys, *base, '--replace')
    assert code == 0 and plain['epoch'] == first['epoch'] + 2


def test_forget_and_prune_cli_remove_only_expired_revoked_rows(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from aivm_secrets.identity.certificates import create_csr
    root = tmp_path / 'authority'
    past = 1_700_000_000
    authority = IdentityAuthority.initialize(
        root, issuer='aivm.test', audience='aivm-secrets.identity', now=past)
    csr = tmp_path / 'guest.csr'
    fingerprint = create_csr(private_key=tmp_path / 'guest.key', request_file=csr)
    for subject in ('vm-a', 'vm-b', 'vm-c'):
        authority.enroll(subject=subject, csr=csr.read_bytes(),
                         approve_fingerprint=fingerprint, now=past)
        if subject != 'vm-c':
            authority.revoke(subject, now=past)
    # vm-c is still active: never forgotten, even with an expired certificate.
    code, _, _ = cli(capsys, 'forget', '--root', root, '--subject', 'vm-c')
    assert code == 1
    code, forgot, _ = cli(capsys, 'forget', '--root', root, '--subject', 'vm-a')
    assert code == 0 and [x['subject'] for x in forgot['forgotten']] == ['vm-a']
    code, pruned, _ = cli(capsys, 'prune', '--root', root)
    assert code == 0 and [x['subject'] for x in pruned['forgotten']] == ['vm-b']
    code, again, _ = cli(capsys, 'prune', '--root', root)
    assert code == 0 and again == {'forgotten': []}
    assert set(cli(capsys, 'status', '--root', root)[1]['subjects']) == {'vm-c'}


def test_host_operator_commands_require_isolated_interpreter(tmp_path, capsys):
    unsafe = tmp_path / 'not-created'
    code = main(['identity', 'init', '--root', str(unsafe)])
    assert code == 1
    assert not unsafe.exists()
    assert 'Host file ownership' in capsys.readouterr().err


def _line(stream: Any, seconds: float = 20.0) -> bytes:
    """One line from a child's pipe, or nothing if it never comes."""
    data = b''
    deadline = time.monotonic() + seconds
    while not data.endswith(b'\n'):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            break
        chunk = os.read(stream.fileno(), 4096)
        if not chunk:
            break
        data += chunk
    return data


@pytest.mark.parametrize('extra,cap', [
    pytest.param([], None, id='no-connection-cap-by-default'),
    pytest.param(['--max-connections', '256'], 256, id='an-explicit-cap-is-still-accepted'),
])  # fmt: skip
def test_bridge_command_serves_a_pinned_subject_until_its_lease_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str],
    cap: int | None,
) -> None:
    authority = IdentityAuthority.initialize(
        tmp_path / 'authority', issuer='aivm.test',
        audience='aivm-secrets.identity')
    key, csr = tmp_path / 'guest.key', tmp_path / 'guest.csr'
    fingerprint = create_csr(private_key=key, request_file=csr)
    entry = authority.enroll(subject='vm-a', csr=csr.read_bytes(),
                             approve_fingerprint=fingerprint)
    harness = Harness(tmp_path)
    jwt = tmp_path / 'bound.jwt'
    authority.issue(subject='vm-a', broker_capability=harness.capability,
                    output=jwt)
    monkeypatch.setenv('AIVM_SECRETS_IDENTITY_MODE', 'mtls-v1')
    monkeypatch.setenv('AIVM_SECRETS_IDENTITY_CA', str(authority.tls_paths()[2]))
    monkeypatch.setenv('AIVM_SECRETS_IDENTITY_CERT', entry['certificate'])
    monkeypatch.setenv('AIVM_SECRETS_IDENTITY_KEY', str(key))
    listen = tmp_path / 'bridge' / 'identity.sock'
    try:
        with LocalServer(harness.broker, tmp_path / 'broker') as broker:
            child = subprocess.Popen(
                [sys.executable, '-I', '-m', 'aivm_secrets', 'identity',
                 'bridge', '--root', str(tmp_path / 'authority'),
                 '--broker-socket', str(broker.socket_path),
                 '--listen', str(listen), '--subject', 'vm-a',
                 '--exit-on-stdin-eof', *extra],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, cwd='/')
            assert child.stdin is not None and child.stdout is not None
            try:
                ready = _line(child.stdout)
                assert json.loads(ready) == {
                    'listening': str(listen), 'max_connections': cap,
                    'idle_seconds': 900, 'subject': 'vm-a',
                }
                request = {'operation': 'pr.view',
                           'arguments': {'repository': REPO, 'pr': 13861}}
                reply = guest.exchange(str(listen), jwt.read_text(), request)
                assert reply['ok'] is True
                assert reply['result']['number'] == 13861
            finally:
                # Closing the lease is how its parent ends the bridge.
                child.stdin.close()
                code = child.wait(timeout=30)
                child.stdout.close()
                if child.stderr is not None:
                    child.stderr.close()
            assert code == 0
            assert not listen.exists()
            assert len(harness.executor.calls) == 1
    finally:
        harness.broker.close()
