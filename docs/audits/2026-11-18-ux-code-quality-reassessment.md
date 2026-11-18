# AIVM UX and code-quality reassessment

**Review date:** 2026-11-18  
**Basis:** 2026-11-18 AIVM source snapshot, with the preceding onboarding, documentation, and typing overlays assembled in the available working copy.  
**Companion records:** [October codebase/UX audit](2026-10-29-codebase-issues-and-ux-audit.md), [multi-user onboarding preflight](multi-user-onboarding-preflight-2026-10.md), [command-approval audit](command-approval-audit.md), [design/document overlap review](2026-11-18-document-overlap-review.md).  
**Status:** Independent source-level reassessment and recommended backlog. **Not** a claim that the current checkout, live host, or published package was tested. No application code was changed as part of this review.

## Executive assessment

AIVM has substantial mechanisms for **command auditability**, **durable machine state**, **owner-specific guest access**, **explicitly owned attachments**, **replay/recovery**, and **isolating optional functionality**. These are visible in `aivm/commands.py`, `aivm/scoped_store.py`, `aivm/access_control.py`, `aivm/attachments/`, and the architecture tests. The considerable automated test suite is a strength, but test count is not a proxy for coverage of the failure combinations that have actually caused trouble on shared hosts.

The primary current risk is not a lack of features. It is a mismatch between the **operator's requested intent** and what certain edge-case paths do: preview can enter real initialization, apparently read-only inspection can commit state, VM import/create can treat foreign libvirt state as managed, and successful SSH enrollment does not guarantee an installed working CLI for the new user. More code and more prompts are not automatically improvements; the priority should be a small number of precise invariant fixes followed by a few real-workflow acceptance tests.

The October audit was useful discovery work, but it called itself “comprehensive,” assigned severities without consistent impact/proof criteria, mixed code defects with interface preferences, and did not track whether findings had since been fixed. Its snapshot-specific line numbers and sprint plan must not be treated as a current implementation specification. This document **preserves** that record, evaluates every finding, and extends it using the November code and the separate onboarding review.

### Evidence and priority conventions

- **Code-confirmed:** the stated branch, call, or omission is present and can be followed directly in source. Whether a real host triggers it depends on preconditions.
- **Conditional risk:** code suggests a failure or invariant gap, but impact requires a controlled scenario, live libvirt, or a race test.
- **UX choice:** observable behavior with more than one reasonable design. These are proposals, not automatically bugs.
- **Closed in snapshot:** a previously reported failure no longer reproduces in the available validation, or its stated condition has been removed.
- **P1:** unintended state changes, cross-authority/foreign-domain handling, or behavior that can invalidate operator trust; fix before broadening deployment.
- **P2:** workflow breakage, misleading status, recoverability or notable maintainability risk.
- **P3:** clarity, discoverability, consistency, tooling, or lower-impact polish.

**Validation performed:** static code inspection and source references; `python dev/devcheck/architecture_docs.py check` passed (12 files), and `python -m compileall -q aivm` passed. This environment lacks `kwconf`, `mypy`, and `ty`, so CLI behavior, live libvirt, full pytest, and type checking were **not** rerun. A line-level static claim below is not a live reproduction. The latest developer checkout could have advanced since the supplied snapshot.

## 1. Reassessment of the October 29 audit

| Old finding | November status | Revised priority and conclusion |
| --- | --- | --- |
| **ISSUE-1** `config show` / `discover` mutate a fresh store | **Open, code-confirmed** | **P1** for `show`; `show.py:61-74` calls `save_scope_store` merely to display. `discover.py:96-101` saves even with no changes. Split the behaviors in the fix; `discover` is explicitly an import command, not a purely read-only command. |
| **ISSUE-2** create adopts an unmanaged libvirt domain | **Open, code-confirmed call-path gap** | **P1.** `create_ops.py:442-497` checks the store record but not a foreign domain name before `create_or_start_vm`; see `vm/create.py:~260`. `config init` *does* check (`cli/config/init.py:305-312`). |
| **ISSUE-3** competing personal stores invisible | **Open, conditional multi-user risk** | **P2 pending host/fixture validation.** `domain_authority.py:158-185` considers the current user's candidate roots, not every other user's personal store. Do not casually add a libvirt probe to every common operation; address in the domain collision/authority design. |
| **ISSUE-4** `config lint` missing store traceback | **Open, code-confirmed** | **P2.** `cli/config/lint.py:73` reads the path before `if not sources` at line 74. |
| **ISSUE-5** `config discover --dry-run` fails on fallback | **Open, code-path confirmed** | **P2.** `cli/config/discover.py:44-61` consumes a preview-only command result, then requests `check=True`. Exact exception and user output need a CLI regression test. |
| **ISSUE-6** `code` / `ssh` preview prompts/aborts | **Open; understated** | **P1**, because the new review finds a *potential real initialization path* under `--dry-run --yes`, not only an interactive prompt. See R-01. |
| **ISSUE-7** guest tool detection can miss user-local bins | **Open, conditional** | **P2.** `status.py:544-585` does not establish a login-equivalent PATH before `command -v` for most tools. Verify with a guest-local installation. |
| **ISSUE-8** generated architecture compatibility inventory stale | **Closed in inspected working copy** | Architecture check currently passes. Keep the existing generator/check gate; don't reopen as a product defect without a new failure. |
| **ISSUE-9** command-audit developer script hardcodes local paths | **Partly improved** | **P3.** The destination now uses the repository root, but `dev/devcheck/make_command_audit.py:8-12` still hardcodes an ephemeral `/tmp/claude-1000/.../sites.json` input. |
| **ISSUE-10** config editors don't validate writes | **Open, code-confirmed** | **P2** rather than low: `cli/config/edit.py:96-98`, `cli/vm_config.py` and `cli/config/editor.py` edit files in place, without parse/rollback. A shared store amplifies consequences. |
| **UX-1** `help plan` hides short quickstart | **Open** | **P2.** `cli/help.py:24-66` still begins with nine manual steps instead of `aivm code .` and `aivm ssh .`. |
| **UX-2** list lacks runtime state/IP | **Open, design choice** | **P3.** `cli/main.py:58-86` shows store metadata only. Prefer explicit `--live` probing to a default with surprising libvirt/sudo effects. |
| **UX-3** raw help hardcodes `sudo virsh` | **Open** | **P3.** `cli/help.py:96-141` prints sudo even in configured unprivileged-libvirt workflows. Also review the printed SSH host-key bypass. |
| **UX-4** network `create` requires declared network | **Open, design choice** | **P3.** The command realizes stored definitions; improve wording first. A second “define network” API is not obviously needed. |
| **UX-5** firewall commands lack target selectors | **Open, design choice** | **P3.** `cli/firewall.py` uses fallback context only, although `net` commands already accept a network name. Verify intended multi-network policy semantics before adding flags. |
| **UX-6** underscore flags / bracketed booleans in help | **Not revalidated** | **P3 candidate.** Requires the actual installed `kwconf` help output. Do not report a parser defect merely from underscore names in source; short aliases and fuzzy hyphens may work. |

### Changes to the October review's priorities

1. The old audit overemphasized the *symptom* of preview prompting; the more consequential question is whether a preview is **effect-free across nested initialization**.
2. The original low priority for unvalidated configuration edits is not justified for a shared authoritative store.
3. Stale generated documentation has been resolved in this working copy and does not belong at the top of an open-defect list.
4. The old `discover` discussion missed **lossy import semantics**; see R-04.
5. The October review had limited multi-user journey coverage. The [October onboarding preflight](multi-user-onboarding-preflight-2026-10.md) is a necessary companion, but several of its implementation expectations must now be reconciled with zero-touch `onboard`.

## 2. Highest-priority correctness and trust findings

### R-01 — Preview can enter live first-run initialization (P1, code-confirmed path)

**Evidence:** `aivm/cli/vm_connect.py:50-135`; `aivm/cli/config/init.py:221-260,329-359`.

`_bootstrap_vm_for_folder` passes `dry_run` to `ensure_host_capability` and the later `create_vm_from_defaults`, but calls `initialize_config_defaults` **without** a dry-run argument. That function has no dry-run parameter and can prepare host authority (`dry_run=False`), generate keys, and persist defaults/profile. Without `--yes`, preview first reaches a prompt or non-interactive error. With `--yes`, the code proceeds toward real initialization. It may fail early on a particular host, but that cannot be treated as a safety guarantee.

**Correct behavior:** `aivm code . --dry-run --yes` / `aivm ssh . --dry-run --yes` on a fresh host must not create files, user identities, group memberships, libvirt definitions, firewall state, or sudo requests. It should report what prerequisites are unknown and what would be initialized, without pretending probes executed.

**Test:** run both entry points against isolated HOME/XDG/config roots with no preexisting store; prohibit subprocess/privileged effects and snapshot filesystem state before/after. This is more valuable than broad combinatorial dry-run testing.

### R-02 — VM creation lacks a direct foreign-domain collision guard (P1, code-confirmed gap)

**Evidence:** `aivm/vm/create_ops.py:442-497`; `aivm/vm/create.py:~260-295`; comparison `aivm/cli/config/init.py:305-312`.

The VM creation path checks `find_vm(reg, name)`, not whether an *unmanaged* libvirt domain already occupies that name. The lower-level create/start path treats an existing domain as a reusable VM. The initial `config init` path explicitly refuses the same collision, but a direct create path can bypass it. Any subsequent stamping/record persistence assumes authority that was not established by an explicit import decision.

**Correct behavior:** creating a named VM must reject an already-defined domain unless the matching trusted store record and domain authority have been verified. An unmanaged domain must be explicitly inspected/imported (with sufficient fidelity), not started as a byproduct of create. Test a domain-present / store-record-absent fixture, including `--yes` and `--force` variants.

### R-03 — `config show` persists a store merely to display it (P1, code-confirmed)

**Evidence:** `aivm/cli/config/show.py:61-74`.

On a missing store, `show` calls `load_scope_store`, `save_scope_store`, and reloads before printing. Besides surprising writes, an implicit personal store can affect the later choice of shared versus personal authority. This must be a pure rendering path. Display “not initialized” or render a synthetic empty document without committing it. Test that no path is created and that machine-store selection remains unresolved after `show`.

### R-04 — `config discover` can import incomplete and incorrect domain configuration (P1, code-confirmed mapping; live impact conditional)

**Evidence:** `aivm/cli/config/discover.py:73-101,112-180`; `aivm/config.py:73-80`.

For a newly discovered VM, the importer starts with `AgentVMConfig()` defaults and changes only `cfg.vm.name`. It collects actual network, CPUs, memory and shares **for the prompt**, but does not import these into the managed VM configuration. In particular, `if not cfg.network.name` is normally false because the default network name is already `'aivm-net'`. As a result, a VM on a different network can be recorded with AIVM's default network, and other domain attributes may not match the domain being adopted. `--yes` applies the import decision to **all** discovered unmanaged domains.

**Correct behavior:** either import and validate a sufficiently faithful config and domain authority, or explicitly describe/store a restricted “discovered but unmanaged” state until reviewed. Do not silently declare default resource and network values as facts about a foreign domain. A fixture using a libvirt domain on `other-net`, with different memory and an existing share, is a high-value regression case. Also avoid saving when no records actually changed.

### R-05 — Domain ownership guard has a cross-user personal-store blind spot (P2, conditional risk)

**Evidence:** `aivm/domain_authority.py:158-185`; `tests/test_domain_authority.py:~45-164`.

The guard optimizes away a libvirt metadata probe unless another root is visible among the caller's candidate roots. Tests establish the intended no-probe single-store fast path, but the candidate list does not enumerate unrelated users' private stores. Consequently the statement “only a host that has both roots can have a competing store” is too strong for multiple personal-store users with access to system libvirt. This is an authority consistency concern within AIVM's **trusted-host** model, not a claim that AIVM isolates mutually adversarial members of `libvirt`.

**Correct behavior:** reconcile the fast path with domain identity checks when adopting or starting an existing domain. Prefer a targeted authority check at potentially conflicting operations over an unconditional probe in all read-only commands. Test two user-home roots with one existing stamped domain.

### R-06 — Config editing has no validation/rollback transaction (P2, code-confirmed)

**Evidence:** `aivm/cli/config/editor.py:~35-50`, `aivm/cli/config/edit.py:63-80,96-98`, `aivm/cli/vm_config.py`.

`edit_path` creates a missing file and opens the editor directly. On exit, no TOML/schema parse is run and no last-good version is restored. A typo can leave a shared machine store unreadable. Editing also bypasses the atomic write path available in `config_store/io.py`.

**Correct behavior:** stage the content in a temporary copy or maintain a recoverable backup; validate syntax and the target fragment against the store parser; commit atomically only on success. Allow a re-edit/cancel choice with clear error text. Never silently discard the user's edited text on failure.

### R-07 — `config lint` mishandles a missing store (P2, code-confirmed)

**Evidence:** `aivm/cli/config/lint.py:65-76`.

`loaded.source_text or path.read_text(...)` occurs before the missing-sources guard. A missing store can therefore raise `FileNotFoundError` instead of returning the intended code 2 and diagnostic. Move the source-existence check before file reading; test missing config and split-store cases.

### R-08 — `config discover --dry-run` consumes a result the command manager refuses to fabricate (P2, code-path confirmed)

**Evidence:** `aivm/cli/config/discover.py:44-64`; `aivm/commands.py:1466-1480`.

In a dry run, command results are explicitly marked not executed. The discover path inspects the first result and may request the privileged fallback with `check=True`, rather than emitting a preview that acknowledges unavailable live output. Choose an explicit outcome: discovery requires read-only observation (which may be allowed in a separate mode), or preview is limited to describing proposed commands without listing inferred VMs. Do not silently return “zero VMs discovered” when nothing was inspected.

## 3. Multi-user and daily-workflow UX findings

### U-01 — `aivm ssh` has no attachment-free shell path (P2, confirmed UX gap)

**Evidence:** `aivm/cli/vm_connect.py:~505-531,750-900`; [onboarding preflight](multi-user-onboarding-preflight-2026-10.md).

`ssh` always enters `_prepare_attached_session`, deriving a host source from the current directory. A user with active guest SSH access can still be blocked by an unrelated host bind requirement, nonexistent working folder, or attachment permissions just to obtain a shell. Keep `aivm ssh .` project-oriented, but support an explicit **guest-shell/no-attachment** path. Do not confuse this with `code --no_attach`, which currently controls tunnel *attachment* rather than folder sharing.

**Acceptance:** an active user can start a guest shell from a directory with no attachment, without creating a share or requiring host sudo. The ordinary project-oriented path is unchanged.

### U-02 — “Active” SSH enrollment is not the same as first-login readiness (P2, confirmed UX gap)

**Evidence:** `aivm/cli/vm_access.py:~195-248`; `aivm/admin_onboarding.py` and `docs/source/quickstart.rst`.

Administrator onboarding verifies SSH as the target UID and records an active principal, but explicitly does **not** provide an executable usable from that user's login. Host group membership can also be on disk but absent from an already-running session. The operator still needs a shared AIVM installation and the right active kernel groups to make `aivm` commands work.

**Recommendation:** distinguish `guest_access=active` from `cli_available=verified/unverified` and `group_access=prepared/active/unknown`. A read-only `vm access status` or onboarding completion checklist should give a short, precise “ready for login” result rather than a single overloaded active flag. Installing a shared executable could be a separate administrator-controlled action; do not silently modify another user's software environment.

### U-03 — Zero-touch onboarding assumes one profile/key per host user *and VM* (P2, code-confirmed limitation)

**Evidence:** `aivm/admin_onboarding.py:~85-104`, `aivm/rc/host/onboard_user.py:165-205`.

`_profile_for` uses the fixed key path `~/.ssh/id_aivm_ed25519` and one `~/.config/aivm/profile.toml`. The privileged helper refuses an existing profile whose `active_vm` differs or a key whose comment identifies another VM. Onboarding the same host user to a **second managed VM** therefore conflicts with the first zero-touch setup. This is a behavior limitation even if the underlying access registry supports several VM principals.

**Recommendation:** explicitly define whether credentials are per user, per VM, or per user/VM. Then support an additive enrollment that does not replace the user's selected active VM or rotate/copy another key. Test initial VM A followed by VM B and a safe retry of VM A. Do not resolve by weakening existing key-ownership checks.

### U-04 — Existing onboarding failure text contains a specific person's name (P3, code-confirmed)

**Evidence:** `aivm/admin_onboarding.py:287-292`.

A general bootstrap-repair failure says “Benjamin remains pending.” It should instead name the selected `host_user` (or simply “The target identity remains pending”) and state the accurate retained state. Keep the other error context intact. This is a small but clear example of test-scenario text escaping into production.

### U-05 — No central next-action view for pending or degraded access (P2, partially documented proposal)

**Evidence:** `aivm/cli/vm_access.py` includes `list`, `prepare`, `verify`, `reconcile`, `disable`, and `onboard`, but no joined host/group/profile/SSH/attachment readiness command; [multi-user preflight](multi-user-onboarding-preflight-2026-10.md).

The machine store knows whether the guest proof succeeded, but that alone does not tell a coworker why `ssh .` cannot proceed. A *read-only* per-user summary could show what is known and who must act next: refresh login, find a shared CLI, ask an administrator to prepare a pending key, retry verification, or repair a persistent host bind. “Unknown (not probed)” must not be rendered as “missing.” Avoid a second persisted readiness state machine.

### U-06 — Discovery can misstate missing inspection data as “none detected” (P2, code-confirmed)

**Evidence:** `aivm/cli/config/discover.py:112-180,198-206`.

XML parse exceptions are silently ignored, and the default shares list is empty. An inaccessible `virsh dumpxml` or XML parse failure may therefore show “shares: none detected” rather than “shares: unknown; inspection failed.” Likewise a successful prompt is not a promise that collected fields were imported (R-04). Track inspection completeness separately from the displayed values. Avoid a blanket `except Exception: pass` for this important pre-adoption diagnostic.

### U-07 — Guest tool status is vulnerable to PATH differences (P2, conditional)

**Evidence:** `aivm/status.py:544-585`, `aivm/vm/guest_tools.py:~990-1100`.

The non-login SSH probe checks `command -v` for enabled tools but does not initialize the PATH locations used by common guest-local installers. This can incorrectly report an installed tool as missing. The right fix is a documented, stable probe environment (not a universal interactive shell load), with tests for `~/.local/bin`, `~/.cargo/bin`, and a truly absent tool.

### U-08 — Documentation and CLI discovery teach different entry points (P2/P3, observable)

**Evidence:** `README.rst` leads with `aivm code .` and `aivm ssh .`, while `aivm/cli/help.py:24-66` still leads with a nine-step manual plan and `aivm vm code --host_src .`.

Offer two distinct help journeys: a short *project quickstart* and a clearly labeled *operator lifecycle*. The CLI should also explain when single-command setup needs sudo, group activation, and an existing folder. Keep the detailed manual commands; do not require new users to read them first.

### U-09 — Listing and diagnostics need an explicit live/state distinction (P3, design proposal)

**Evidence:** `aivm/cli/main.py:55-127`; `aivm/cli/help.py:~96-141`.

`list` reports only registered state, not running/stopped/IP; that is useful and safe but should say “configured,” not imply live verification. Add `--live` or a separate status command that probes libvirt without sudo by default and prints “unavailable” when access is missing. `help raw` should prefer non-sudo `virsh -c qemu:///system` when possible, retain privilege-aware alternatives, and avoid teaching `StrictHostKeyChecking=no` without context.

### U-10 — Host command targeting and flag rendering (P3, design proposals)

**Evidence:** `aivm/cli/net.py`, `aivm/cli/firewall.py`, `aivm/cli/help.py`.

Explain that `host net create NAME` *realizes an existing stored definition*, not that it invents one. Consider selected-network targeting for firewall operations, but first decide whether multiple tables and defaults are truly supported. Verify actual `kwconf --help` output before changing canonical underscore/kebab-case flag spelling; the CLI already has some short flags and fuzzy-hyphen support.

### U-11 — `--yes-sudo` is broader than its name (P2 UX contract, documented behavior)

**Evidence:** `aivm/commands.py:1817-1839`; `README.rst` approval section.

The manager suppresses confirmation for non-sudo state-changing commands when `yes_sudo` is true. The README already discloses this, so it is **not an undisclosed implementation bug**, but the option name can lead users to infer a narrower permission grant. A future compatibility-conscious design could separate “approve sudo escalation” and “approve arbitrary writes.” Do not silently change established approval behavior without mapping the existing callsites and tests.

## 4. Code quality, maintainability, and validation

### Q-01 — Separate orchestration *decisions* from execution and UI rendering (P2 maintenance risk)

The largest active modules in this snapshot include `commands.py` (~2,340 lines), `cli/vm_creds.py` (~1,731), `cli/vm_attach.py` (~1,341), `attachments/session.py` (~1,329), `status.py` (~1,124), and `cli/vm_connect.py` (~1,013). Their size alone proves no bug. The more relevant issue is that decisions about state, approvals, retries, guest commands, and operator output sometimes share one control flow. For example, `_bootstrap_vm_for_folder` calls a state-changing initializer from a preview path (R-01); `discover` both inspects foreign state and records defaulted managed state (R-04).

**Recommended seam:** small, typed planning/result objects describing `observed facts -> proposed effects -> authoritative state transition -> operator output`, especially for first-run, import, and multi-user join. Keep CommandManager's concrete logged commands and existing security boundaries. Avoid a broad refactor of stable attachment replay or a new generic framework solely to shorten files.

### Q-02 — Use structured outcomes instead of transport error text to select recovery (P2 maintenance risk)

**Evidence:** `aivm/admin_onboarding.py:295-303` checks substrings of a formatted `AIVMError` to decide whether bootstrap repair is allowed. That worked for the observed OpenSSH rejection but depends on message formatting, localization, and surrounding error wrappers.

A narrowly typed `BootstrapAuthRejected` (or outcome enum) from the bootstrap transport would preserve the requirement that repair occurs **only** on an authentication rejection, without parsing English exception text. Keep retry count bounded at one, retain the pending identity on failure, and keep the explicit `--repair_bootstrap` opt-in.

### Q-03 — Strengthen error taxonomy at operator boundaries (P2 maintenance/UX risk)

The CLI has both expected typed `AIVMError` failures and fallback exception handling in `cli/main.py`, while some discovery/diagnostic probes swallow exceptions. Use a small set of operational outcomes such as `missing`, `pending`, `unavailable`, `insufficient privilege`, `conflicting authority`, and `invalid configuration`. Map them to stable exit status, concise next action, and a debug trace. Don't add hundreds of defensive catches; focus on the commands that users run to recover from failure.

### Q-04 — Protect known architectural invariants with a *small* acceptance matrix (P2 test gap)

This snapshot has 179 `test_*.py` files and about 1,985 syntactically named `test_*` functions. CI runs non-E2E tests; live libvirt scenarios and local `aivm-secrets` integration are outside normal CI by design. The large unit suite already protects many internals, so more microtests are not intrinsically valuable. The missing leverage is a few scenario tests that span CLI entry -> store -> command manager -> guest/host boundary.

Prioritize the eight cases in Section 6 rather than replicating every state combination. Run one small manual acceptance path on a real shared host when changing guest bootstrap, persistent attachment realization, or ownership metadata; do not make unreleased `aivm-secrets` a core CI dependency.

### Q-05 — Privileged helper deployment is functional but noisy and has portability debt (P3)

**Evidence:** `aivm/admin_onboarding.py:~143-184`; `aivm/rc/host/onboard_user.py:1-30`.

Every onboarding attempt reinstalls `/usr/local/libexec/aivm/onboard-user`. The helper deliberately runs via `/usr/bin/python3 -I`, not the AIVM environment; the earlier `tomllib` failure demonstrated why that distinction must be tested. This is not itself a security vulnerability. Consider a bundled, versioned helper with a checked version/hash, an install-if-different path, and one compatibility test under the supported system interpreter. Keep the root-owned executable and drop-to-owner model.

### Q-06 — Tighten the toolchain without confusing typing with behavioral verification (P3)

`pyproject.toml` currently sets `mypy` to permissive modes (`disallow_untyped_defs=false`, `check_untyped_defs=false`, `ignore_missing_imports=true`). `ty` and mypy are useful gates but cannot establish safety of dynamic CLI setup or host state changes. Consider targeted typing around new state-machine/planning boundaries before tightening every module. Keep static analysis focused on regressions, and retain integration tests for behavior.

### Q-07 — Clean development tooling and project-status metadata (P3)

`dev/devcheck/make_command_audit.py` still reads an absolute ephemeral scratchpad path, despite having a repo-relative output. Accept `--sites` (and optionally `--out`) explicitly. `pyproject.toml:33` and `tool.xcookie.dev_status` still say “Planning,” while the current README describes sustained real-world use by a small number of people. Reconcile metadata with actual maturity without claiming a security audit or broad deployment.

### Q-08 — Preserve the strengths that make the code auditable

Avoid undoing these verified patterns while fixing the above:

- CommandManager's concrete command rendering, ownership/approval distinction, and explicit handling of preview-only execution (`aivm/commands.py`).
- Kernel-identity-derived principal selection, guest SSH proof, and restrictions on borrowing another user's private credentials (`aivm/host_identity.py`, `aivm/access_control.py`, `aivm/enrollment.py`).
- Atomic configuration-store persistence and lock/recovery mechanisms, including attachment provenance checks (`aivm/config_store/io.py`, `aivm/machine_store.py`, `aivm/attachments/`).
- Separation of AIVM core from the **unreleased, permanently optional** `aivm-secrets` project. Its cross-repository tests remain developer-run and off CI during local development.

## 5. Journey-based UX assessment

| Journey | What already works | Main gap to resolve | Test that matters |
| --- | --- | --- | --- |
| First use on a fresh host | Guided machine-store choice; one-command project entry | Non-mutating preview; avoid `show` silently fixing store placement | Start with empty HOME/XDG; preview and inspect filesystem |
| Day-to-day project entry | Shared preparation for `code .` and `ssh .`; explicit attachment modes | Non-login PATH probe and comprehensible `help plan` | Existing VM, user-local tools, no unnecessary host changes |
| Shell only | SSH credentials and guest account can already exist | No attachment-free shell option | Shell succeeds with unavailable host directory |
| Admin enrolls coworker | `host permissions grant`; zero-touch owner-key/SSH proof; optional bootstrap repair | Shared executable, current-session groups, second-VM profile reuse | Two users; user B no host sudo; repeat on VM B |
| Admin imports a domain | Enumerates foreign VMs and prompts | Lossy resource/network import; global `--yes` scope | Non-default network and preexisting foreign domain |
| Recovery after failed setup | Pending state survives failed enrollment; recovery commands exist | Typed reason, exact next action, reliable dry-run | Bootstrap key rejected; distinguish auth vs timeout |
| Multi-user attachment drift | Principal-owned records and replay tooling | Readiness observability; concurrency proof remains open | Two owners target same guest location; interrupted attach |
| Operator diagnosis | `status`, `list`, audit logs, raw commands | State-vs-live labeling and truthful unknowns | Probe inaccessible; print unknown rather than absent |

The [multi-user onboarding preflight](multi-user-onboarding-preflight-2026-10.md) additionally proposed a lock-boundary review for concurrent administrative attachment operations and persistent-bind replay diagnostics. These are **still worth investigating**, but the present review did **not** prove a race, lost update, or replay defect. Do not report them as confirmed bugs without a small controlled concurrency or reboot test.

## 6. Recommended small, high-value regression set

These are **acceptance scenarios**, not an instruction to create a large new test hierarchy. Use temporary stores, fake libvirt where possible, and assertions that prohibit real host mutation. Add only the test that fails before a corresponding fix.

1. **Fresh dry-run:** `code . --dry-run --yes` and `ssh . --dry-run --yes` do not write any store/profile/key or invoke privileged operations. Include non-interactive stdin.
2. **Foreign domain:** `vm create` rejects a libvirt-defined VM absent from its authoritative store, for both `--yes` and `--force` before starting/stamping it.
3. **Read-only config:** `config show` on an empty host leaves the store and authority-placement decision absent; `config lint` returns a clean missing-store diagnostic.
4. **Import fidelity:** `config discover` against a domain on a non-default libvirt network never records `aivm-net` as a discovered fact; a preview never claims to inspect domains it did not probe.
5. **Transactional edit:** invalid TOML from `config edit` / `vm edit` cannot replace the last valid store; the user can recover their text.
6. **Two-VM onboarding:** admin enrolls one user on VM A then VM B, preserving owner credentials and the prior active selection; validate that no sudo permission is granted to the user.
7. **Shell-only entry and status:** an active principal with no attachable host project can open an explicit no-share guest shell; user-local guest tools are detected with a stable probe PATH.
8. **Two-owner attachment conflict:** concurrent attempts at one guest destination produce one consistent authoritative record and leave no unaccounted host/guest side effects.

Separately, when modifying real bootstrap or host replay, perform one deliberate live-host acceptance check with an administrator and a non-sudo host user. This is different from permanently expanding CI or requiring `aivm-secrets`.

## 7. Recommended execution order

**First: close unintended-state and foreign-authority paths.** R-01 preview purity, R-02 foreign-domain refusal, R-03 `config show` purity, R-04 discover/import fidelity. These are the most consequential mismatches between intent and effect. Recheck R-05 domain metadata handling as part of the same domain-authority work.

**Second: make common failures recoverable.** R-06 transactional config editing, R-07 lint, R-08 discover preview, U-07 guest PATH. The aim is accurate status and no corrupted store, not more prompt machinery.

**Third: finish the two-user experience.** U-01 shell-only entry, U-02 readiness and shared CLI availability, U-03 multi-VM onboarding, U-05 next-action status. Address the literal “Benjamin” error (U-04) opportunistically.

**Fourth: sharpen discoverability and operator ergonomics.** Update `help plan`, make status/live boundaries explicit, clarify privilege approval flags, and address developer tooling and metadata. Treat network/firewall selector design as a separate choice, not an automatic defect fix.

**Then, selectively refactor** orchestration only where the preceding fixes expose a concrete planning/execution seam. Preserve historical architecture and recovery documentation and avoid massive rewrite-driven regressions.

## 8. Open verification questions

- Does `--dry-run --yes` reach persisted initialization on a fresh shared host under its actual permission/session conditions? The source allows the call path; a safe isolated runtime test should establish precisely what mutates before failure.
- What is the desired public contract for adopting an existing libvirt domain: a fully supported import or discovery-only reporting? `discover` currently mixes both.
- Should multiple personal-store users be supported on one libvirt host at all, or should a domain-stamp check be mandatory only at start/adoption boundaries?
- Is per-VM SSH-key isolation a requirement for zero-touch multi-VM access, or can a single owner key be intentionally shared with an additive per-VM enrollment record? Decide before changing the helper.
- Which persistent attachment replay and concurrent-owner scenarios have actually been exercised on a live host? Reuse those observations rather than inventing a broad test policy.
- Which CLI help spellings are currently emitted by installed `kwconf`? The `--help` formatting complaint remains unverified in this environment.

**Bottom line:** keep the October audit for its historical observations, but use this reassessment to drive future work. The immediate priority is preserving operator intent across preview, creation, discovery, and editing. UX cleanup should favor a small number of meaningful workflows and precise next-action messages, not an increase in CLI complexity for its own sake.
