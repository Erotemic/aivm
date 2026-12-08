"""Tests for CommandManager approval and probe-cache behavior."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from typing import Any

import pytest
from pytest import MonkeyPatch

from aivm.commands import (
    CommandError,
    CommandManager,
    CommandManagerInvariantError,
    CommandOwnership,
    CommandResult,
    CommandRole,
    Elided,
)
from aivm.errors import (
    AIVMError,
    ApprovalUnavailableError,
    CommandControlError,
    CommandNotExecutedError,
    SudoRequiredError,
    UserDeclinedError,
)
from tests.helpers import FakeProc, capture_logs, patch_command_runtime


def test_sudo_command_added_after_plan_approval_requires_confirmation(
    monkeypatch: MonkeyPatch,
) -> None:
    """A sudo command appended to an approved step must not skip approval.

    Steps are approved based on the commands present at flush time; a later
    sudo escalation (e.g. a privileged read fallback) is appended after that
    approval and must be confirmed individually.
    """

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        if cmd[0] == 'sudo':
            return FakeProc(0, 'privileged-ok', '')
        return FakeProc(1, '', 'error: access denied')

    prompts = patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(auto_approve_readonly_sudo=False)
    CommandManager.activate(mgr)
    with mgr.step('inspect with escalation'):
        first = mgr.submit(
            ['virsh', 'dumpxml', 'vm'],
            sudo=False,
            role='read',
            check=False,
            summary='unprivileged probe',
        ).result()
        assert first.code != 0
        second = mgr.submit(
            ['virsh', 'dumpxml', 'vm'],
            sudo=True,
            role='read',
            check=False,
            summary='privileged probe fallback',
        ).result()
        assert second.code == 0
    assert prompts, 'late-added sudo command must be confirmed'


@pytest.mark.parametrize('role', ['modify', None])
def test_modify_sudo_command_added_after_plan_approval_prompts(
    monkeypatch: MonkeyPatch, role: CommandRole | None,
) -> None:
    """Late-added sudo writes require approval even with check=False."""

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        return FakeProc(0, 'ok', '')

    prompts = patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager()
    CommandManager.activate(mgr)
    with mgr.step('inspect then mutate'):
        mgr.submit(
            ['virsh', 'domstate', 'vm'],
            sudo=True,
            role='read',
            check=False,
            summary='inspect state',
        ).result()
        mgr.submit(
            ['virsh', 'resume', 'vm'],
            sudo=True,
            role=role,
            check=False,
            summary='resume VM',
        ).result()
    assert prompts, 'late-added state-changing sudo command must prompt'


def test_yes_sudo_manager_keeps_auto_approving_late_added_commands(
    monkeypatch: MonkeyPatch,
) -> None:
    """--yes-sudo managers stay non-interactive for post-approval additions."""

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        return FakeProc(0, 'ok', '')

    prompts = patch_command_runtime(monkeypatch, fake_run, isatty=False)
    mgr = CommandManager(yes_sudo=True)
    CommandManager.activate(mgr)
    with mgr.step('inspect then mutate'):
        mgr.submit(
            ['virsh', 'domstate', 'vm'],
            sudo=True,
            role='read',
            check=False,
            summary='inspect state',
        ).result()
        mgr.submit(
            ['virsh', 'resume', 'vm'],
            sudo=True,
            role='modify',
            summary='resume VM',
        ).result()
    assert prompts == []


def test_mutation_generation_bumps_only_for_modify_commands(
    monkeypatch: MonkeyPatch,
) -> None:
    """Probe caches key on mutation_generation; reads must not invalidate."""

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        return FakeProc(0, 'ok', '')

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)
    CommandManager.activate(mgr)
    start = mgr.mutation_generation
    mgr.run(['virsh', 'dominfo', 'vm'], role='read', check=False)
    assert mgr.mutation_generation == start
    mgr.run(['virsh', 'resume', 'vm'], role='modify')
    assert mgr.mutation_generation == start + 1


@pytest.mark.parametrize('sudo', [False, True])
@pytest.mark.parametrize('check', [False, True])
@pytest.mark.parametrize('role', [None, 'modify', 'read'])
def test_command_effect_independent_of_privilege_and_error_handling(
    monkeypatch: MonkeyPatch, sudo: bool, check: bool, role: CommandRole | None,
) -> None:
    """Only an explicit read declaration grants the read-only policy."""
    prompts = patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(0))
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    mgr = CommandManager()
    request = mgr.request(['example-command'], sudo=sudo, check=check, role=role)
    expected_role = 'read' if role == 'read' else 'modify'
    assert request.role == expected_role
    assert request.run().code == 0
    assert len(prompts) == (0 if expected_role == 'read' else 1)
    assert mgr.mutation_generation == (0 if expected_role == 'read' else 1)
    assert any('RUN' in message and 'example-command' in message
               for message in messages) == (sudo or expected_role == 'modify')


@pytest.mark.parametrize('grouped', [False, True])
def test_unclassified_tolerant_sudo_write_can_be_declined(
    monkeypatch: MonkeyPatch, grouped: bool,
) -> None:
    """A nonchecking sudo invocation must not bypass ordinary consent."""
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        calls.append(cmd)
        return FakeProc(0)

    prompts = patch_command_runtime(monkeypatch, fake_run, answer='n')
    mgr = CommandManager()
    with pytest.raises(UserDeclinedError):
        if grouped:
            with mgr.step('Modify host'):
                mgr.submit(['mount', '--bind', '/source', '/export'],
                           sudo=True, check=False)
        else:
            mgr.run(['mount', '--bind', '/source', '/export'],
                    sudo=True, check=False)
    assert len(prompts) == 1
    assert not calls


@pytest.mark.parametrize('grouped', [False, True])
def test_tolerated_mutation_failure_invalidates_cache(
    monkeypatch: MonkeyPatch, grouped: bool,
) -> None:
    """A command may have modified state before returning a failure."""
    prompts = patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(3))
    mgr = CommandManager()
    if grouped:
        with mgr.step('Modify host'):
            execution = mgr.submit(['example-command'], sudo=True, check=False)
        result = execution.result()
    else:
        result = mgr.run(['example-command'], sudo=True, check=False)
    assert result.code == 3
    assert len(prompts) == 1
    assert mgr.mutation_generation == 1


def test_request_effect_is_fixed_at_declaration(
    monkeypatch: MonkeyPatch,
) -> None:
    """The same immutable request can be previewed and run in other scopes."""
    prompts = patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(0))
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    mgr = CommandManager()
    write = mgr.request(['example-write'], sudo=True, check=False)
    assert write.role == 'modify'
    with mgr.intent('inspect', role='read'):
        read = mgr.request(['example-read'], sudo=True, check=False)
        explicit_write = mgr.request(['explicit-write'], role='modify',
                                     sudo=True, check=False)
        with mgr.intent('repair', role='modify'):
            nested_write = mgr.request(['nested-write'], sudo=True, check=False)
            explicit_read = mgr.request(['explicit-read'], role='read',
                                        sudo=True, check=False)
        assert read.role == 'read'
        assert explicit_write.role == nested_write.role == 'modify'
        assert explicit_read.role == 'read'
        write.preview()
        assert not any('command (read-only)' in message for message in messages)
        assert write.run().code == 0
    assert len(prompts) == 1
    assert mgr.mutation_generation == 1
    messages.clear()
    with mgr.intent('repair', role='modify'):
        read.preview()
        assert any('command (read-only)' in message for message in messages)
        assert read.run().code == 0
    assert len(prompts) == 1
    assert mgr.mutation_generation == 1


@pytest.mark.parametrize('declared_role', ['read', 'modify'])
def test_queued_role_survives_intent_scope_exit(
    monkeypatch: MonkeyPatch, declared_role: CommandRole,
) -> None:
    """Plan approval and execution see the role of each queued command."""
    prompts = patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(0))
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    mgr = CommandManager()
    with mgr.step('Deferred operation'):
        with mgr.intent('declare work', role=declared_role):
            execution = mgr.submit(['example-command'], sudo=True, check=False)
    assert execution.result().code == 0
    is_read = declared_role == 'read'
    assert len(prompts) == (0 if is_read else 1)
    assert mgr.mutation_generation == (0 if is_read else 1)
    assert any('(read-only)' in message for message in messages) == is_read


def test_a_write_is_confirmed_whatever_binary_runs_it(
    monkeypatch: MonkeyPatch,
) -> None:
    """The write is the guard, not the command family or the privilege.

    Gating on ``virsh`` guarded ``undefine --remove-all-storage`` only by the
    coincidence that it shares a binary with ``setvcpus``, while an
    unprivileged command doing the same damage by another route was never
    guarded at all.
    """

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        return FakeProc(0, 'ok', '')

    prompts = patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(privilege_mode='never')
    CommandManager.activate(mgr)

    # unprivileged reads stay promptless
    mgr.run(
        ['virsh', '-c', 'qemu:///system', 'dominfo', 'vm'],
        sudo=False,
        role='read',
        check=False,
    )
    assert prompts == []

    # an unprivileged hypervisor mutation is confirmed
    mgr.run(
        ['virsh', '-c', 'qemu:///system', 'destroy', 'vm'],
        sudo=False,
        role='modify',
        summary='Destroy VM vm',
    )
    assert len(prompts) == 1

    # so is an unprivileged write that is not virsh at all, which the old
    # command-family rule let through
    mgr.run(
        ['ssh', 'vm', 'rm -rf /home/agent/work'],
        sudo=False,
        role='modify',
        summary='Remove guest work tree',
    )
    assert len(prompts) == 2


def test_declared_tool_bookkeeping_is_exempt(monkeypatch: MonkeyPatch) -> None:
    """aivm's own regenerable state does not ask permission to exist.

    The exemption is declared per call site, so forgetting it costs a prompt
    rather than costing the user their consent.
    """

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        return FakeProc(0, 'ok', '')

    prompts = patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(privilege_mode='never')
    CommandManager.activate(mgr)

    mgr.run(
        ['mkdir', '-p', '/var/lib/libvirt/aivm/vm/images'],
        sudo=False,
        role='modify',
        ownership='tool',
    )
    assert prompts == []

    # the same command without the declaration is a user write
    mgr.run(
        ['mkdir', '-p', '/home/joncrall/code/thing'],
        sudo=False,
        role='modify',
    )
    assert len(prompts) == 1


def test_never_privilege_plan_approval_never_touches_sudo(
    monkeypatch: MonkeyPatch,
) -> None:
    """A sudo command entering a plan under privilege_mode=never is rejected before
    any approval side effect (`sudo -n true`, `sudo -v`, prompts) runs."""
    from aivm.errors import SudoRequiredError

    sudo_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        if cmd and cmd[0] == 'sudo':
            sudo_calls.append(list(cmd))
        return FakeProc(1, '', 'should not run')

    # Do not bypass sudo_authentication_required here: the point is that
    # it must never be consulted with a live sudo probe.
    prompts = patch_command_runtime(
        monkeypatch, fake_run, bypass_sudo_auth=False
    )
    mgr = CommandManager(privilege_mode='never')
    CommandManager.activate(mgr)
    import pytest as _pytest

    with _pytest.raises(SudoRequiredError):
        with mgr.step('inspect'):
            mgr.submit(
                ['nft', 'list', 'ruleset'],
                sudo=True,
                role='read',
                check=False,
                summary='read rules',
            ).result()
    assert sudo_calls == []
    assert prompts == []


def test_dash_dash_sudo_does_not_abbreviate_to_never_sudo() -> None:
    """`--sudo` on commands without a sudo flag must not silently parse as
    the never-sudo flag (argparse prefix abbreviation)."""
    import pytest as _pytest

    from aivm.cli.main import ListCLI

    with _pytest.raises(SystemExit):
        ListCLI.cli(argv=['--sudo'])


def test_real_sudo_is_forbidden_in_unit_tests() -> None:
    """The conftest guard fails any unit test reaching real ``sudo``.

    A test that forgets to fake ``aivm.commands.subprocess.run`` and
    escalates would otherwise run real root commands on hosts with
    passwordless sudo and die on a password prompt everywhere else; the
    guard makes the outcome deterministic. This pins the guard itself.
    """
    import subprocess

    import pytest

    with pytest.raises(AssertionError, match='real sudo command'):
        subprocess.run(['sudo', '-n', 'true'])


def test_failed_command_is_not_re_run_by_a_later_flush(
    monkeypatch: MonkeyPatch,
) -> None:
    """A command that raised must never be attempted again.

    A caught CommandError left the command queued, so the next flush -- from
    an unrelated later command -- re-ran it and re-raised its failure there.
    That surfaced as a totally different operation reporting an error it never
    issued, which is close to untraceable from a log.
    """
    attempts: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        attempts.append(list(cmd))
        if cmd[0] == 'failing':
            return FakeProc(1, '', 'boom')
        return FakeProc(0, 'ok', '')

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)

    try:
        mgr.run(['failing', 'thing'], role='read', check=True, capture=True)
    except CommandError:
        pass

    result = mgr.run(
        ['unrelated', 'thing'], role='read', check=True, capture=True
    )

    assert result.code == 0
    assert attempts == [['failing', 'thing'], ['unrelated', 'thing']], (
        'the failed command was re-run by the later flush'
    )


def test_failed_command_in_a_plan_is_not_re_run_by_a_later_flush(
    monkeypatch: MonkeyPatch,
) -> None:
    """Same invariant inside a step, where a cursor tracked progress instead."""
    attempts: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        attempts.append(list(cmd))
        if cmd[0] == 'failing':
            return FakeProc(1, '', 'boom')
        return FakeProc(0, 'ok', '')

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)

    with mgr.step('Do a thing', why='exercise the plan queue'):
        try:
            mgr.run(['failing', 'thing'], role='read', check=True, capture=True)
        except CommandError:
            pass
        mgr.run(['unrelated', 'thing'], role='read', check=True, capture=True)

    assert attempts == [['failing', 'thing'], ['unrelated', 'thing']]


def test_attempt_reports_a_handled_failure_instead_of_raising(
    monkeypatch: MonkeyPatch,
) -> None:
    """Declaring that a step may fail replaces try/except in callers."""

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        return FakeProc(1, '', 'nope')

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)

    with mgr.attempt('Register the thing') as attempt:
        mgr.run(['failing', 'thing'], role='read', check=True, capture=True)

    assert attempt.failed
    assert not attempt.ok
    assert 'nope' in attempt.reason


def test_attempt_reports_success(monkeypatch: MonkeyPatch) -> None:
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    mgr = CommandManager(yes=True)

    with mgr.attempt('Register the thing') as attempt:
        result = mgr.run(
            ['fine', 'thing'], role='read', check=True, capture=True
        )

    assert attempt.ok
    assert attempt.reason == ''
    assert result.stdout == 'ok'


def test_attempt_does_not_swallow_unexpected_errors(
    monkeypatch: MonkeyPatch,
) -> None:
    """Only the declared failure is an outcome; everything else is a bug."""
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    mgr = CommandManager(yes=True)

    with pytest.raises(ZeroDivisionError):
        with mgr.attempt('Register the thing'):
            1 / 0


def test_attempt_leaves_no_command_for_a_later_flush_to_re_run(
    monkeypatch: MonkeyPatch,
) -> None:
    """The whole point: a handled failure must not resurface elsewhere."""
    attempts: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        attempts.append(list(cmd))
        return (
            FakeProc(1, '', 'nope')
            if cmd[0] == 'failing'
            else FakeProc(0, 'ok', '')
        )

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)

    with mgr.attempt('Register the thing') as attempt:
        mgr.run(['failing', 'thing'], role='read', check=True, capture=True)
    assert attempt.failed

    mgr.run(['unrelated', 'thing'], role='read', check=True, capture=True)

    assert attempts == [['failing', 'thing'], ['unrelated', 'thing']]


def _recording_runner(
    monkeypatch: MonkeyPatch,
) -> list[list[str]]:
    """Fake runner where any 'failing' command fails and others succeed."""
    executed: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        executed.append(list(cmd))
        if cmd[0] == 'failing':
            return FakeProc(1, '', 'boom')
        return FakeProc(0, 'ok', '')

    patch_command_runtime(monkeypatch, fake_run)
    return executed


def test_rereading_a_failed_loose_handle_runs_nothing_and_reraises(
    monkeypatch: MonkeyPatch,
) -> None:
    """Reading a result must never be a way to *cause* work.

    A failed handle stayed pending, so asking for its result again flushed the
    queue and executed whatever unrelated command was waiting there -- a
    state-changing one, in the case that motivated this.
    """
    executed = _recording_runner(monkeypatch)
    mgr = CommandManager(yes=True)

    handle = mgr.submit(
        ['failing', 'thing'], role='read', check=True, capture=True
    )
    with pytest.raises(CommandError) as first:
        handle.result()

    mgr.submit(
        ['unrelated', 'MUTATION'], role='modify', check=True, capture=True
    )

    with pytest.raises(CommandError) as second:
        handle.result()

    assert second.value is first.value, 'the original failure must be re-raised'
    assert executed == [['failing', 'thing']], (
        're-reading a failed handle executed a queued mutation'
    )
    assert handle.done()


def test_rereading_a_failed_plan_handle_runs_nothing_and_reraises(
    monkeypatch: MonkeyPatch,
) -> None:
    """Same invariant inside a step, which tracked progress with a cursor."""
    executed = _recording_runner(monkeypatch)
    mgr = CommandManager(yes=True)

    with mgr.step('Do a thing', why='exercise the plan queue'):
        handle = mgr.submit(
            ['failing', 'thing'], role='read', check=True, capture=True
        )
        with pytest.raises(CommandError) as first:
            handle.result()
        mgr.submit(
            ['unrelated', 'MUTATION'], role='modify', check=True, capture=True
        )
        with pytest.raises(CommandError) as second:
            handle.result()
        assert second.value is first.value
        assert executed == [['failing', 'thing']]


def test_rereading_a_failed_handle_with_an_empty_queue_reraises(
    monkeypatch: MonkeyPatch,
) -> None:
    """With nothing else queued this reported an unknown handle id instead.

    The original CommandError was lost outright, so the caller learned neither
    what failed nor why.
    """
    _recording_runner(monkeypatch)
    mgr = CommandManager(yes=True)

    handle = mgr.submit(
        ['failing', 'thing'], role='read', check=True, capture=True
    )
    with pytest.raises(CommandError) as first:
        handle.result()
    with pytest.raises(CommandError) as second:
        handle.result()

    assert second.value is first.value


def test_aborted_plan_leaves_every_handle_terminal(
    monkeypatch: MonkeyPatch,
) -> None:
    """A handle must not outlive its plan still pending.

    Otherwise awaiting one reopens a step the manager already abandoned.
    """
    executed = _recording_runner(monkeypatch)
    mgr = CommandManager(yes=True)

    pending: list[Any] = []
    with pytest.raises(RuntimeError, match='caller gave up'):
        with mgr.step('Abandoned step'):
            pending.append(
                mgr.submit(['never', 'ran'], role='modify', summary='first')
            )
            pending.append(
                mgr.submit(['also', 'never'], role='modify', summary='second')
            )
            raise RuntimeError('caller gave up')

    assert executed == []
    for handle in pending:
        assert handle.done(), 'an unexecuted handle stayed pending'
        with pytest.raises(CommandNotExecutedError, match='abandoned'):
            handle.result()
    assert executed == [], 'reading an abandoned handle executed something'


def test_declined_plan_leaves_every_handle_terminal(
    monkeypatch: MonkeyPatch,
) -> None:
    """Declining a plan's approval resolves every queued handle.

    Regression: abort_plan only covers exceptions raised by the step body;
    when the decline came out of finish_plan itself the plan left the stack
    with every handle still pending, so done() lied and result() raised a
    manager-invariant error instead of CommandNotExecutedError.
    """
    executed: list[list[str]] = []
    prompts = patch_command_runtime(
        monkeypatch,
        lambda cmd, **kw: executed.append(list(cmd)) or FakeProc(0, '', ''),
        answer='n',
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    pending: list[Any] = []
    with pytest.raises(UserDeclinedError):
        with mgr.step('Declined step'):
            pending.append(
                mgr.submit(['virsh', 'one'], sudo=True, role='modify')
            )
            pending.append(
                mgr.submit(['virsh', 'two'], sudo=True, role='modify')
            )

    assert prompts, 'the plan approval prompt never fired'
    assert executed == []
    for handle in pending:
        assert handle.done(), 'a declined-plan handle stayed pending'
        with pytest.raises(CommandNotExecutedError, match='abandoned'):
            handle.result()
    assert executed == [], 'reading a declined handle executed something'


def test_mid_plan_failure_resolves_the_remaining_handles(
    monkeypatch: MonkeyPatch,
) -> None:
    """A command that raises mid-plan must not leave later handles pending."""

    def runner(cmd: list[str], **kw: Any) -> FakeProc:
        if 'boom' in cmd:
            return FakeProc(1, '', 'exploded')
        return FakeProc(0, 'ok', '')

    patch_command_runtime(monkeypatch, runner)
    mgr = CommandManager(yes=True)

    pending: list[Any] = []
    with pytest.raises(CommandError):
        with mgr.step('Partially failing step'):
            pending.append(
                mgr.submit(['boom'], role='modify', check=True, capture=True)
            )
            pending.append(
                mgr.submit(['after'], role='modify', check=True, capture=True)
            )

    failed, never_ran = pending
    assert failed.done()
    with pytest.raises(CommandError):
        failed.result()
    assert never_ran.done(), 'a post-failure handle stayed pending'
    with pytest.raises(CommandNotExecutedError, match='abandoned'):
        never_ran.result()


def test_every_terminal_handle_replays_instead_of_executing(
    monkeypatch: MonkeyPatch,
) -> None:
    """Repeated reads of any terminal handle must execute nothing."""
    executed = _recording_runner(monkeypatch)
    mgr = CommandManager(yes=True)

    good = mgr.submit(['fine', 'thing'], role='read', check=True, capture=True)
    assert good.result().stdout == 'ok'
    bad = mgr.submit(
        ['failing', 'thing'], role='read', check=True, capture=True
    )
    with pytest.raises(CommandError):
        bad.result()

    aborted: list[Any] = []
    with pytest.raises(RuntimeError):
        with mgr.step('Abandoned'):
            aborted.append(mgr.submit(['never', 'ran'], role='modify'))
            raise RuntimeError('stop')

    baseline = list(executed)
    for _ in range(3):
        assert good.result().stdout == 'ok'
        with pytest.raises(CommandError):
            bad.result()
        with pytest.raises(CommandNotExecutedError):
            aborted[0].result()
    assert executed == baseline


def test_attempt_cannot_swallow_a_control_error(
    monkeypatch: MonkeyPatch,
) -> None:
    """Defense in depth: a broad `catch` must not absorb a refusal.

    `catch=AIVMError` is broad enough to cover an approval refusal by
    accident, and did -- turning "the user said no" into "the provider was
    unhelpful" and continuing with later mutations.
    """
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    mgr = CommandManager(yes=True)

    for control in (
        UserDeclinedError('Aborted by user.'),
        ApprovalUnavailableError('stdin is not interactive'),
        CommandNotExecutedError('never ran'),
        SudoRequiredError('sudo is forbidden'),
    ):
        with pytest.raises(type(control)):
            with mgr.attempt('Best effort', catch=AIVMError):
                raise control

    # An ordinary domain failure is still an outcome, not an error.
    with mgr.attempt('Best effort', catch=AIVMError) as attempt:
        raise AIVMError('the provider was unhelpful')
    assert attempt.failed


def test_declining_a_prompt_raises_a_control_error(
    monkeypatch: MonkeyPatch,
) -> None:
    """The refusal must be typed, or nothing downstream can recognize it."""
    prompts = patch_command_runtime(
        monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''), answer='n'
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    with pytest.raises(UserDeclinedError):
        mgr.run(['virsh', 'resume', 'vm'], sudo=True, role='modify')
    assert prompts


def test_noninteractive_approval_is_unavailable_not_declined(
    monkeypatch: MonkeyPatch,
) -> None:
    """Silence is not consent: absence of an answer stops the operation."""
    patch_command_runtime(
        monkeypatch,
        lambda cmd, **kw: FakeProc(0, 'ok', ''),
        isatty=False,
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    with pytest.raises(ApprovalUnavailableError):
        mgr.run(['virsh', 'resume', 'vm'], sudo=True, role='modify')


def test_marked_payload_logs_its_label_and_still_executes_in_full(
    monkeypatch: MonkeyPatch,
) -> None:
    """A declared payload is named in the log but sent whole to the process.

    The label is what makes the line readable; the value is what makes the
    command work. Eliding one must never elide the other.
    """
    executed: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        executed.append(list(cmd))
        return FakeProc(0, 'ok', '')

    patch_command_runtime(monkeypatch, fake_run)
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    script = 'set -eu\n' + ('payload' * 200)
    mgr.run(
        ['ssh', 'agent@10.0.0.2', Elided(script, 'guest bootstrap script')],
        sudo=False,
        role='read',
    )

    run_lines = [m for m in messages if m.startswith('RUN')]
    assert run_lines == [
        'RUN:\nssh agent@10.0.0.2 <<OMITTED guest bootstrap script>>'
    ]
    assert executed == [['ssh', 'agent@10.0.0.2', script]]
    # the shortening is announced rather than left for the reader to notice
    announcement = next(m for m in messages if 'OMITTED FROM' in m)
    assert 'guest bootstrap script' in announcement
    assert f'{len(script)} characters' in announcement


def test_unmarked_long_payload_admits_it_is_unmarked(
    monkeypatch: MonkeyPatch,
) -> None:
    """Length may say a value is unprintable; it may not say what the value is.

    Guessing from shape ("<remote command omitted>") states as fact something
    the renderer cannot know. Saying the argument is merely unmarked keeps the
    log honest and names the work that would fix it.
    """
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    script = 'payload' * 200
    mgr.run(['ssh', 'agent@10.0.0.2', script], sudo=False, role='read')

    run_line = next(m for m in messages if m.startswith('RUN'))
    assert run_line == 'RUN:\nssh agent@10.0.0.2 <<OMITTED unmarked argument>>'
    assert 'payloadpayload' not in run_line
    # never asserts what the payload is, the way the old shape rules did
    assert 'remote command' not in run_line
    assert 'shell script' not in run_line
    # an unmarked payload is a gap in the code, so it is a warning naming the fix
    announcement = next(m for m in messages if 'OMITTED FROM' in m)
    assert 'UNMARKED' in announcement
    assert 'Elided(value, label)' in announcement


def test_ordinary_command_is_logged_verbatim(
    monkeypatch: MonkeyPatch,
) -> None:
    """Anything short enough to read prints in full, so it stays copy-pasteable.

    Teaching the equivalent libvirt invocation is the point of the log; a
    truncated command teaches nothing.
    """
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    cmd = [
        'virsh',
        '-c',
        'qemu:///system',
        'setvcpus',
        'aivm-2404',
        '30',
        '--maximum',
        '--config',
    ]
    mgr.run(cmd, sudo=False, role='read')

    assert 'RUN:\n' + ' '.join(cmd) in messages


def test_only_an_unprivileged_read_is_held_back(
    monkeypatch: MonkeyPatch,
) -> None:
    """Changing state or spending privilege is announced; a plain read is not.

    A sudo read stays visible because the user may have been asked for a
    password to run it, and a prompt whose command never appears is worse
    than noise. Only a read that neither changes anything nor crosses a
    privilege boundary is deferred to -vv.
    """
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    info = capture_logs(monkeypatch, 'aivm.commands.log')
    mgr = CommandManager()
    CommandManager.activate(mgr)

    mgr.run(['virsh', 'dominfo', 'vm'], sudo=False, role='read')
    mgr.run(['qemu-img', 'info', '/disk.qcow2'], sudo=True, role='read')
    mgr.run(['virsh', 'setvcpus', 'vm', '8'], sudo=False, role='modify')

    shown = [m for m in info if m.startswith('RUN')]
    assert shown == [
        'RUN:\nsudo qemu-img info /disk.qcow2',
        'RUN:\nvirsh setvcpus vm 8',
    ]


def test_reads_are_recoverable_at_debug(monkeypatch: MonkeyPatch) -> None:
    """Quiet must mean deferred, not discarded: -vv still shows every read."""
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    verbose = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    mgr.run(['virsh', 'dominfo', 'vm'], sudo=False, role='read')

    assert 'RUN:\nvirsh dominfo vm' in verbose


def test_an_unclassified_command_stays_loud(monkeypatch: MonkeyPatch) -> None:
    """Silence is opt-in. A command that declares nothing is not hidden.

    Role defaults to 'modify', so forgetting to classify a probe costs noise
    rather than costing the reader the record of what ran.
    """
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    info = capture_logs(monkeypatch, 'aivm.commands.log')
    mgr = CommandManager(yes=True)
    CommandManager.activate(mgr)

    mgr.run(['some-tool', '--do-a-thing'], sudo=False)

    assert 'RUN:\nsome-tool --do-a-thing' in info


def test_a_read_that_escalates_nothing_stays_quiet_as_root(
    monkeypatch: MonkeyPatch,
) -> None:
    """sudo=True is an offer, not an event: as root nothing is escalated.

    Callers pass sudo=True speculatively under privilege_mode='as-needed'.
    Visibility tracks the privilege actually spent, so the same read that is
    announced for an unprivileged user is plumbing when already root.
    """
    patch_command_runtime(
        monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''), euid=0
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)
    probe = ['qemu-img', 'info', '/disk.qcow2']

    # capture_logs replaces the module logger, so each level is a separate run
    info = capture_logs(monkeypatch, 'aivm.commands.log', levels=('info',))
    mgr.run(probe, sudo=True, role='read')
    assert [m for m in info if m.startswith('RUN')] == []

    verbose = capture_logs(monkeypatch, 'aivm.commands.log', levels=('debug',))
    mgr.run(probe, sudo=True, role='read')
    assert 'RUN:\nqemu-img info /disk.qcow2' in verbose


def test_handing_the_terminal_to_the_user_is_not_a_write(
    monkeypatch: MonkeyPatch,
) -> None:
    """An editor or shell needs no consent: the user is the one typing.

    Prompting here asks someone to confirm the command they just invoked.
    """
    prompts = patch_command_runtime(
        monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', '')
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    mgr.run(
        ['vim', '/home/joncrall/.config/aivm/config.toml'],
        sudo=False,
        role='modify',
        user_driven=True,
        capture=False,
    )
    assert prompts == []

    # the exemption is declared, never inferred from capture=False
    mgr.run(
        ['vim', '/home/joncrall/.config/aivm/config.toml'],
        sudo=False,
        role='modify',
        capture=False,
    )
    assert len(prompts) == 1


def test_an_omission_notice_never_outlives_its_command(
    monkeypatch: MonkeyPatch,
) -> None:
    """ "OMITTED FROM THE COMMAND ABOVE" is a lie if the command is not above.

    An unprivileged read is held for --verbose 2, so its omission notice has
    to be held too, or the default log complains about a line it never shows.
    """
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    info = capture_logs(monkeypatch, 'aivm.commands.log', levels=('info',))
    mgr = CommandManager()
    CommandManager.activate(mgr)

    probe = ['ssh', 'vm', Elided('payload' * 200, 'guest probe script')]
    mgr.run(probe, sudo=False, role='read')

    assert [m for m in info if m.startswith('RUN')] == []
    assert [m for m in info if 'OMITTED' in m] == []

    # a visible command still announces loudly
    visible = capture_logs(monkeypatch, 'aivm.commands.log', levels=('info',))
    mgr2 = CommandManager(yes=True)
    CommandManager.activate(mgr2)
    mgr2.run(probe, sudo=False, role='modify')
    assert [m for m in visible if 'OMITTED' in m]


def test_a_digest_pins_which_payload_ran(monkeypatch: MonkeyPatch) -> None:
    """The character count barely identifies a payload; the digest does.

    Two scripts of identical length are indistinguishable in the log without
    it, which is the case that matters when asking "did this change".
    """
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, 'ok', ''))
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager(yes=True)
    CommandManager.activate(mgr)

    first = 'a' * 936
    second = 'b' * 936
    mgr.run(
        ['ssh', 'vm', Elided(first, 'guest script')],
        sudo=False,
        role='modify',
    )
    mgr.run(
        ['ssh', 'vm', Elided(second, 'guest script')],
        sudo=False,
        role='modify',
    )

    notices = [m for m in messages if 'OMITTED FROM' in m]
    assert len(notices) == 2
    assert '936 characters' in notices[0]
    assert 'sha256:' in notices[0]
    # same label, same length, different content: only the digest separates them
    assert notices[0] != notices[1]


def test_secrets_are_kept_off_the_command_line_not_out_of_the_log(
    monkeypatch: MonkeyPatch,
) -> None:
    """Digesting is unconditional because no secret is ever an argument.

    A private key reaches the guest through input_text on stdin, so it never
    reaches spec.cmd and cannot be logged or digested. Anything that is an
    argument is already printed in full by `raw command` at --verbose 2, so
    withholding its hash would protect nothing.
    """
    seen: list[str | None] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        seen.append(kwargs.get('input'))
        return FakeProc(0, 'ok', '')

    patch_command_runtime(monkeypatch, fake_run)
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager(yes=True)
    CommandManager.activate(mgr)

    secret = 'PRIVATE-KEY-MATERIAL'
    mgr.run(
        ['ssh', 'vm', Elided('set -eu; cat > "$tmp"' * 40, 'install a key')],
        sudo=False,
        role='modify',
        input_text=secret,
    )

    assert seen == [secret]
    assert not any(secret in m for m in messages)


def test_request_is_single_source_for_preview_and_run(
    monkeypatch: MonkeyPatch,
) -> None:
    seen: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(
        self: CommandManager, cmd: list[str], **kwargs: Any
    ) -> CommandResult:
        del self
        seen.append((list(cmd), dict(kwargs)))
        return CommandResult(0, 'ok', '')

    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager(yes=True)
    request = mgr.request(
        ['demo-tool', '--flag'],
        role='read',
        check=False,
        capture=True,
        env={'DEMO': '1'},
        summary='Inspect demo state',
    )

    request.preview()
    assert seen == []
    assert 'DRYRUN: Inspect demo state' in messages
    assert 'command (read-only):\ndemo-tool --flag' in messages

    monkeypatch.setattr(CommandManager, 'run', fake_run)
    result = request.run()
    assert result.stdout == 'ok'
    assert seen == [
        (
            ['demo-tool', '--flag'],
            {
                'sudo': False,
                'role': 'read',
                'ownership': 'user',
                'user_driven': False,
                'check': False,
                'capture': True,
                'text': True,
                'input_text': None,
                'env': {'DEMO': '1'},
                'timeout': None,
                'summary': 'Inspect demo state',
                'detail': '',
            },
        )
    ]


def test_command_request_is_frozen() -> None:
    mgr = CommandManager()
    request = mgr.request(['true'], role='read')

    with pytest.raises(FrozenInstanceError):
        setattr(request, 'role', 'modify')


def test_preview_uses_command_renderer_without_execution(
    monkeypatch: MonkeyPatch,
) -> None:
    executed: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        executed.append(list(cmd))
        return FakeProc(0, '', '')

    patch_command_runtime(monkeypatch, fake_run)
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    mgr.preview(
        ['virsh', 'start', 'demo-vm'],
        role='modify',
        summary='Start demo VM',
    )

    assert executed == []
    assert 'DRYRUN: Start demo VM' in messages
    assert 'command:\nvirsh start demo-vm' in messages


def test_replace_process_is_owned_by_command_manager(
    monkeypatch: MonkeyPatch,
) -> None:
    class ExecCalled(RuntimeError):
        pass

    seen: list[tuple[str, list[str]]] = []

    def fake_execvp(program: str, argv: list[str]) -> None:
        seen.append((program, list(argv)))
        raise ExecCalled

    monkeypatch.setattr('aivm.commands.os.execvp', fake_execvp)
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager()
    CommandManager.activate(mgr)

    with pytest.raises(ExecCalled):
        mgr.replace_process(
            ['ssh', '-t', 'agent@vm', 'tmux attach -t aivm-tunnel'],
            role='read',
            summary='Attach tunnel',
        )

    assert seen == [
        ('ssh', ['ssh', '-t', 'agent@vm', 'tmux attach -t aivm-tunnel'])
    ]
    assert (
        'RUN (exec, replaces this process):\n'
        "ssh -t agent@vm 'tmux attach -t aivm-tunnel'"
    ) in messages


def test_manager_dry_run_renders_plan_without_execution_or_approval(
    monkeypatch: MonkeyPatch,
) -> None:
    executed: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        executed.append(list(cmd))
        return FakeProc(0, 'should-not-run', '')

    prompts = patch_command_runtime(monkeypatch, fake_run)
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager(dry_run=True)
    CommandManager.activate(mgr)

    with mgr.step('Change demo state'):
        handle = mgr.submit(
            ['virsh', 'start', 'demo-vm'],
            sudo=True,
            role='modify',
            summary='Start demo VM',
        )

    assert executed == []
    assert prompts == []
    assert handle.done()
    with pytest.raises(CommandNotExecutedError, match='dry run'):
        handle.result()
    assert 'DRYRUN: Step: Change demo state' in messages
    assert '  [1] Start demo VM\nsudo virsh start demo-vm' in messages


def test_manager_dry_run_stops_when_command_result_is_required(
    monkeypatch: MonkeyPatch,
) -> None:
    executed: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        del kwargs
        executed.append(list(cmd))
        return FakeProc(0, 'answer', '')

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(dry_run=True)
    CommandManager.activate(mgr)

    handle = mgr.submit(
        ['virsh', 'domstate', 'demo-vm'],
        role='read',
        summary='Inspect demo VM state',
    )
    with pytest.raises(CommandNotExecutedError, match='dry run'):
        _ = handle.stdout
    assert executed == []


def test_replace_process_dry_run_does_not_exec(
    monkeypatch: MonkeyPatch,
) -> None:
    def fail_exec(*args: Any, **kwargs: Any) -> None:
        raise AssertionError((args, kwargs))

    monkeypatch.setattr('aivm.commands.os.execvp', fail_exec)
    monkeypatch.setattr('aivm.commands.os.execvpe', fail_exec)
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager(dry_run=True)
    CommandManager.activate(mgr)

    mgr.replace_process(
        ['ssh', '-t', 'agent@vm'],
        role='read',
        summary='Attach tunnel',
    )

    assert 'DRYRUN: Attach tunnel' in messages
    assert 'DRYRUN (exec skipped):\nssh -t agent@vm' in messages


# ---------------------------------------------------------------------------
# Supervised children: CommandManager.spawn
# ---------------------------------------------------------------------------

_LEASED_CHILD = (
    'import sys\n'
    'print("ready", flush=True)\n'
    'sys.stdin.read()\n'  # holds the lease: returns only when stdin closes
    'print("released", flush=True)\n'
)


def test_spawn_is_announced_and_bound_to_a_lease(
    monkeypatch: MonkeyPatch,
) -> None:
    import sys

    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug')
    )
    mgr = CommandManager(yes=True)
    CommandManager.activate(mgr)

    child = mgr.spawn(
        [sys.executable, '-c', _LEASED_CHILD],
        role='read',
        summary='Start helper',
    )

    assert child is not None
    try:
        assert child.stdout.readline() == b'ready\n'
        assert child.poll() is None and child.wait(0.05) is None
        child.release()
        child.release()  # idempotent
        assert child.wait(20) == 0
        assert child.stdout.read() == b'released\n'
    finally:
        if child.poll() is None:
            child.kill()
        child.stdout.close()
    assert 'Start helper' in messages
    # Like every command, a supervised child is shown to the user.
    assert any(
        message.startswith('RUN (supervised, runs beside this process):\n')
        and '-c' in message
        for message in messages
    )


def test_spawn_dry_run_renders_and_starts_nothing(
    monkeypatch: MonkeyPatch,
) -> None:
    def fail_popen(*args: Any, **kwargs: Any) -> None:
        raise AssertionError((args, kwargs))

    monkeypatch.setattr('aivm.commands.subprocess.Popen', fail_popen)
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    mgr = CommandManager(dry_run=True)
    CommandManager.activate(mgr)

    assert mgr.spawn(['helper', '--serve'], summary='Start helper') is None
    assert 'DRYRUN: Start helper' in messages
    assert 'DRYRUN (start skipped):\nhelper --serve' in messages


def test_spawn_asks_before_an_unowned_state_change(
    monkeypatch: MonkeyPatch,
) -> None:
    """The consent rule of a loose ``run`` applies to a supervised child."""
    import sys

    started: list[list[str]] = []
    real_popen = __import__('subprocess').Popen

    def recording_popen(argv: list[str], **kwargs: Any) -> Any:
        started.append(list(argv))
        return real_popen(argv, **kwargs)

    monkeypatch.setattr('aivm.commands.subprocess.Popen', recording_popen)
    monkeypatch.setattr('aivm.commands.os.geteuid', lambda: 1000)
    monkeypatch.setattr('aivm.commands.sys.stdin.isatty', lambda: False)
    mgr = CommandManager()
    CommandManager.activate(mgr)
    argv = [sys.executable, '-c', 'pass']

    # A state change the user owns, with nobody at the terminal to ask.
    with pytest.raises(CommandControlError):
        mgr.spawn(argv, role='modify')
    assert started == []
    # Declared exemptions, never inferred ones, lift the question.
    def exercise_exemption(
        role: CommandRole, ownership: CommandOwnership = 'user'
    ) -> None:
        child = mgr.spawn(argv, role=role, ownership=ownership)
        assert child is not None
        child.release()
        assert child.wait(20) == 0
        child.stdout.close()

    exercise_exemption('read')
    exercise_exemption('modify', 'tool')
    assert len(started) == 2


def test_spawn_cannot_start_inside_an_open_step() -> None:
    mgr = CommandManager(yes=True)
    CommandManager.activate(mgr)
    with pytest.raises(CommandManagerInvariantError):
        with mgr.step('Open step', why='A plan is being assembled.'):
            mgr.spawn(['helper'])


def test_spawn_reports_a_missing_program_as_a_command_error() -> None:
    mgr = CommandManager(yes=True)
    CommandManager.activate(mgr)
    with pytest.raises(CommandError) as caught:
        mgr.spawn(['aivm-no-such-supervised-program'], role='read')
    assert caught.value.result.code == 127


def test_spawn_never_escalates_under_any_privilege_mode(
    monkeypatch: MonkeyPatch,
) -> None:
    seen: list[list[str]] = []

    class Child:
        stdin = stdout = None

    def fake_popen(argv: list[str], **kwargs: Any) -> Child:
        seen.append(list(argv))
        return Child()

    monkeypatch.setattr('aivm.commands.subprocess.Popen', fake_popen)
    for mode in ('always', 'as-needed', 'never'):
        mgr = CommandManager(yes=True, privilege_mode=mode)
        CommandManager.activate(mgr)
        assert mgr.spawn(['helper', '--serve'], role='read') is not None
    assert seen == [['helper', '--serve']] * 3


def test_plan_transcript_shows_commands_once_and_records_execution(
    monkeypatch: MonkeyPatch,
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        calls.append(cmd)
        return FakeProc(3 if 'findmnt' in cmd else 0, '', '')

    prompts = patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager()
    with mgr.step('Reconcile export'):
        mgr.submit(
            ['findmnt', '--mountpoint', '/export'], sudo=True,
            role='read', check=False, summary='Inspect export',
        )
        mgr.submit(
            ['mount', '--bind', '/source', '/export'], sudo=True,
            role='modify', summary='Mount export',
        )
    assert prompts == ['Approve this step? [y]es/[a]ll/[s]how/[N]o: ']
    assert calls == [
        ['sudo', 'findmnt', '--mountpoint', '/export'],
        ['sudo', 'mount', '--bind', '/source', '/export'],
    ]
    assert messages == [
        'Step: Reconcile export',
        '  [1] Inspect export (read-only)\nsudo findmnt --mountpoint /export',
        '  [2] Mount export\nsudo mount --bind /source /export',
        'RUN [1] Reconcile export',
        'Check [1] returned nonzero: Inspect export',
        'RUN [2] Reconcile export',
    ]


def test_plan_transcript_verbose_retains_full_execution_and_payload(
    monkeypatch: MonkeyPatch,
) -> None:
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'debug'),
    )
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, '', ''))
    mgr = CommandManager(yes=True)
    script = 'echo ' + 'x' * 600
    with mgr.step('Run script'):
        mgr.submit(
            ['bash', '-c', Elided(script, 'generated script')],
            sudo=True, role='modify',
        )
    assert 'RUN [1] Run script' in messages
    assert any(m.startswith('RUN [1] Run script:\nsudo bash -c ') for m in messages)
    assert any('raw command:' in m and script in m for m in messages)
    assert 'EXIT [1]: 0' in messages


def test_plan_transcript_late_additions_are_not_suppressed(
    monkeypatch: MonkeyPatch,
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    patch_command_runtime(monkeypatch, lambda cmd, **kw: FakeProc(0, '', ''))
    mgr = CommandManager(yes=True)
    with mgr.step('Extend export'):
        mgr.run(['mkdir', '-p', '/export'], role='modify')
        mgr.run(['mount', '--bind', '/source', '/export'], sudo=True, role='modify')
    assert 'RUN [1] Extend export' in messages
    assert 'RUN [2] Extend export:\nsudo mount --bind /source /export' in messages
    assert not any(m.startswith('EXIT [') for m in messages)


def test_plan_transcript_changed_sudo_prefix_is_not_suppressed(
    monkeypatch: MonkeyPatch,
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        monkeypatch.setattr('aivm.commands.sys.stdin.isatty', lambda: False)
        return FakeProc(0, '', '')

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)
    with mgr.step('Reconcile export'):
        mgr.submit(['mkdir', '-p', '/export'], role='modify')
        mgr.submit(['mount', '--bind', '/source', '/export'], sudo=True, role='modify')
    assert 'RUN [2] Reconcile export:\nsudo -n mount --bind /source /export' in messages


@pytest.mark.parametrize('answer', ['y', 'n'])
def test_plan_transcript_does_not_claim_unexecuted_or_failed_success(
    monkeypatch: MonkeyPatch, answer: str,
) -> None:
    messages = capture_logs(
        monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'error'),
    )
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        calls.append(cmd)
        return FakeProc(1, '', 'mount failed')

    patch_command_runtime(monkeypatch, fake_run, answer=answer)
    mgr = CommandManager()
    error = CommandError if answer == 'y' else UserDeclinedError
    with pytest.raises(error):
        with mgr.step('Reconcile exports'):
            mgr.submit(['mount', '--bind', '/a', '/b'], sudo=True, role='modify')
            mgr.submit(['mount', '--bind', '/c', '/d'], sudo=True, role='modify')
    assert not any(m.startswith(('EXIT [', 'RUN [2]')) for m in messages)
    if answer == 'y':
        assert calls == [['sudo', 'mount', '--bind', '/a', '/b']]
        assert 'RUN [1] Reconcile exports' in messages
        assert any('Command failed code=1' in m and 'mount failed' in m for m in messages)
    else:
        assert calls == []
        assert not any(m.startswith('RUN [') for m in messages)


def test_plan_transcript_dry_run_previews_late_additions(
    monkeypatch: MonkeyPatch,
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    calls: list[list[str]] = []
    def unexpected_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        calls.append(cmd)
        raise AssertionError(f'Dry run executed {cmd!r}')

    patch_command_runtime(monkeypatch, unexpected_run)
    mgr = CommandManager(dry_run=True)
    with mgr.step('Reconcile exports'):
        first = mgr.submit(['mount', '--bind', '/a', '/b'], sudo=True, role='modify')
        with pytest.raises(CommandNotExecutedError):
            first.result()
        mgr.submit(['mount', '--bind', '/c', '/d'], sudo=True, role='modify')
    assert calls == []
    assert sum('sudo mount --bind /a /b' in m for m in messages) == 1
    assert sum('sudo mount --bind /c /d' in m for m in messages) == 1
    assert not any(m.startswith(('RUN [', 'EXIT [')) for m in messages)


@pytest.mark.parametrize('debug', [False, True])
@pytest.mark.parametrize('mixed', [False, True])
def test_automatic_plan_defers_local_probe_transcript(
    monkeypatch: MonkeyPatch, debug: bool, mixed: bool,
) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        calls.append(cmd)
        return FakeProc(0)

    prompts = patch_command_runtime(monkeypatch, fake_run)
    levels = ('info', 'warning', 'error', 'debug') if debug else ('info', 'warning', 'error')
    messages = capture_logs(monkeypatch, 'aivm.commands.log', levels=levels)
    mgr = CommandManager(yes=True)
    with mgr.step('Inspect and reconcile', why='Check before changing state'):
        probe = mgr.submit(['findmnt', '/export'], role='read', check=False)
        mgr.submit(['env', 'LC_ALL=C', 'virsh', 'domstate', 'vm'], role='read')
        if mixed:
            mgr.submit(['mount', '--bind', '/source', '/export'], role='modify')
    assert prompts == []
    assert probe.result().code == 0
    assert calls[:2] == [['findmnt', '/export'], ['env', 'LC_ALL=C', 'virsh', 'domstate', 'vm']]
    assert len(calls) == (3 if mixed else 2)
    assert mgr.mutation_generation == int(mixed)
    assert any('findmnt /export' in m for m in messages) == debug
    assert any('virsh domstate vm' in m for m in messages) == debug
    assert ('EXIT [1]: 0' in messages) == debug
    assert ('EXIT [2]: 0' in messages) == debug
    assert ('Step: Inspect and reconcile' in messages) == (debug or mixed)
    assert ('Why: Check before changing state' in messages) == (debug or mixed)
    if mixed:
        assert '  2 routine read-only command(s) at -vv' in messages
        assert '  [3] Command\nmount --bind /source /export' in messages
        assert 'RUN [3] Inspect and reconcile' in messages
        assert ('EXIT [3]: 0' in messages) == debug
    elif not debug:
        assert messages == []


@pytest.mark.parametrize('answer', ['y', 'n'])
def test_interactive_plan_shows_every_probe_before_approval(
    monkeypatch: MonkeyPatch, answer: str,
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        calls.append(cmd)
        return FakeProc(0)

    patch_command_runtime(monkeypatch, fake_run)

    def approve(prompt: str) -> str:
        assert any('findmnt /export' in m for m in messages)
        assert any('sudo mount --bind /source /export' in m for m in messages)
        assert calls == []
        return answer

    monkeypatch.setattr('builtins.input', approve)
    mgr = CommandManager()

    def run_plan() -> None:
        with mgr.step('Reconcile'):
            mgr.submit(['findmnt', '/export'], role='read')
            mgr.submit(['mount', '--bind', '/source', '/export'], sudo=True, role='modify')

    if answer == 'n':
        with pytest.raises(UserDeclinedError):
            run_plan()
        assert calls == []
    else:
        run_plan()
        assert len(calls) == 2
        assert 'RUN [1] Reconcile' in messages
        assert 'EXIT [1]: 0' not in messages


def test_dryrun_never_defers_local_probe_preview(monkeypatch: MonkeyPatch) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')

    def unexpected_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        raise AssertionError(f'Dry run executed {cmd!r}')

    patch_command_runtime(monkeypatch, unexpected_run)
    mgr = CommandManager(dry_run=True, yes=True)
    with mgr.step('Inspect'):
        mgr.submit(['stat', '/export'], role='read')
    assert 'DRYRUN: Step: Inspect' in messages
    assert '  [1] Command (read-only)\nstat /export' in messages
    assert not any(m.startswith(('RUN', 'EXIT')) for m in messages)


@pytest.mark.parametrize('cmd, kwargs', [
    (['findmnt', '/export'], {'sudo': True}),
    (['/usr/bin/sudo', '-n', 'true'], {}),
    (['ssh', 'vm', 'true'], {}),
    (['rsync', '--dry-run', 'vm:/a', '/b'], {}),
    (['sha256sum', '/large-image'], {}),
    (['bash', '-c', 'stat /export'], {}),
    (['env', 'OTHER=1', 'stat', '/export'], {}),
    (['stat', '/export'], {'capture': False}),
    (['stat', '/export'], {'user_driven': True}),
    (['stat', '/export'], {'input_text': 'nonempty'}),
    (['stat', Elided('/export', 'payload')], {}),
    (['stat', 'x' * 401], {}),
])
def test_automatic_plan_preserves_nonroutine_read_previews(
    monkeypatch: MonkeyPatch, cmd: list[str], kwargs: dict[str, Any],
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(0))
    mgr = CommandManager(yes=True)
    with mgr.step('Inspect with visible context'):
        mgr.submit(cmd, role='read', **kwargs)
    assert 'Step: Inspect with visible context' in messages
    assert any('  [1] Command (read-only)' in m for m in messages)
    assert 'RUN [1] Inspect with visible context' in messages
    assert 'EXIT [1]: 0' not in messages


@pytest.mark.parametrize('kind', ['checked', 'signal', 'missing', 'permission', 'timeout', 'oserror'])
def test_quiet_plan_probe_failure_exposes_command(
    monkeypatch: MonkeyPatch, kind: str,
) -> None:
    import subprocess

    messages = capture_logs(monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'error'))

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        if kind == 'checked':
            return FakeProc(2, '', 'probe failed')
        if kind == 'signal':
            return FakeProc(-9)
        if kind == 'missing':
            raise FileNotFoundError('missing')
        if kind == 'permission':
            raise PermissionError('denied')
        if kind == 'timeout':
            raise subprocess.TimeoutExpired(cmd, 1)
        raise OSError('launch error')

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)

    def probe() -> CommandResult:
        with mgr.step('Inspect'):
            return mgr.run(['stat', '/export'], role='read', check=kind == 'checked')

    if kind in {'checked', 'oserror'}:
        with pytest.raises(CommandError if kind == 'checked' else OSError):
            probe()
    else:
        assert probe().code == {'signal': -9, 'missing': 127, 'permission': 126, 'timeout': 124}[kind]
    assert any('stat /export' in m for m in messages)
    assert not any(m.startswith('EXIT') for m in messages)
    assert mgr.mutation_generation == 0


def test_quiet_plan_late_privileged_probe_remains_visible(
    monkeypatch: MonkeyPatch,
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(0))
    mgr = CommandManager(yes=True)
    with mgr.step('Inspect'):
        mgr.run(['stat', '/export'], role='read')
        mgr.run(['stat', '/export'], role='read', sudo=True)
    assert not any('Step: Inspect' in m for m in messages)
    assert 'RUN [2] Inspect:\nsudo stat /export' in messages
    assert not any(m.startswith('EXIT [') for m in messages)


def test_quiet_plan_unchecked_nonzero_reports_observation(
    monkeypatch: MonkeyPatch,
) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log', levels=('info', 'warning', 'error'))
    patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(1))
    mgr = CommandManager(yes=True)
    with mgr.step('Inspect mount'):
        result = mgr.run(['findmnt', '/export'], role='read', check=False)
    assert result.code == 1
    assert messages == ['Check [1] returned nonzero: Inspect mount\nfindmnt /export']
    assert mgr.mutation_generation == 0


@pytest.mark.parametrize('debug', [False, True])
@pytest.mark.parametrize('role', ['read', 'modify'])
def test_plan_result_reports_nonzero_without_promising_retry(
    monkeypatch: MonkeyPatch, debug: bool, role: CommandRole,
) -> None:
    levels = ('info', 'warning', 'error', 'debug') if debug else ('info', 'warning', 'error')
    messages = capture_logs(monkeypatch, 'aivm.commands.log', levels=levels)
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> FakeProc:
        calls.append(cmd)
        return FakeProc(7)

    patch_command_runtime(monkeypatch, fake_run)
    mgr = CommandManager(yes=True)
    with mgr.step('Inspect remote'):
        result = mgr.run(['ssh', 'vm', 'test -d /export'], role=role,
                         check=False, summary='Inspect remote path')
    assert result.code == 7
    assert len(calls) == 1
    label = 'Check' if role == 'read' else 'Command'
    assert f'{label} [1] returned nonzero: Inspect remote path' in messages
    assert ('EXIT [1]: 7' in messages) == debug
    assert not any('retry' in m.lower() for m in messages)


def test_visible_plan_signal_reports_termination(monkeypatch: MonkeyPatch) -> None:
    messages = capture_logs(monkeypatch, 'aivm.commands.log')
    patch_command_runtime(monkeypatch, lambda *a, **kw: FakeProc(-9))
    mgr = CommandManager(yes=True)
    with mgr.step('Inspect remote'):
        result = mgr.run(['ssh', 'vm', 'true'], role='read', check=False)
    assert result.code == -9
    assert 'Command terminated by signal 9:\nssh vm true' in messages
    assert not any(m.startswith('EXIT [') for m in messages)
