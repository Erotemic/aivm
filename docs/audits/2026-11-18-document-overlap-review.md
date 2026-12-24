# AIVM design and documentation overlap review (2026-11-18)

**Review basis:** the supplied 2026-11-18 AIVM source snapshot plus the
November 18 move-level reorganization. This is a dated review, not a blanket
assertion about future releases or the separate `aivm-secrets` checkout.
The goal is to reduce duplicated *active guidance* while retaining design
rationale, implementation evidence, negative results, and unresolved questions.
The existing [relocation record](../history/2026-11-document-relocation.md)
continues to describe the previous path-level moves.

> **Follow-up, November 18, 2026:** The separate ``aivm-secrets`` source
> was subsequently supplied and compared to the AIVM copies. The decisions
> below to *retain duplicated secrets-specific specifications for lack of a
> sibling checkout* are superseded by the
> [secrets document extraction record](../history/2026-11-secrets-document-extraction.md).
> This historical review remains intact for its other subject areas.

## Disposition rules used in this pass

1. **Current operator instructions:** prefer `docs/source/` workflows and
   verified code, not a July proposal with old CLI paths.
2. **Current technical contracts:** prefer `docs/architecture/` for accepted
   architecture and `docs/reference/` for implemented state and lifecycle.
3. **Future designs:** keep distinct decisions, hypotheses and acceptance
   gates under `docs/planning/`. Sharing keywords does not imply duplication.
4. **Historical evidence:** preserve completed implementation plans and incident
   observations even after current guidance supersedes their status claims.
5. **Deletions:** allow only demonstrably redundant copies after comparing
   content. Do not delete a document just because much of its topic has since
   been implemented or because a sibling project owns its code.

## Evaluated overlap clusters

| Cluster | Canonical current source | Disposition and reason |
| --- | --- | --- |
| Flexible sharing design vs active backend proposal | [attachment workflows](../source/workflows.rst), [virtiofs runbook](../source/virtiofs.rst), and [future backend plan](../planning/external-virtiofsd.md) | Archive the full [v0.4 design](../history/flexible-folder-sharing-v0.4.md); carry SSHFS, sync and network-share alternatives into one active plan. The former file contains obsolete `aivm/cli/vm.py` line references and v0.4 statuses; preserve them as history, not operational instructions. |
| Duplicate virtiofsd EMFILE findings | [`dev/devcheck/virtiofsd-emfile/findings.md`](../../dev/devcheck/virtiofsd-emfile/findings.md) | Remove the older root-level duplicate. The subdirectory version retains the original investigation plus the May 17 guest cache-eviction discovery and a corrected link to the diagnostic tool. |
| Duplicate virtiofsd EMFILE case report | [`dev/devcheck/virtiofsd-emfile/case_report_2026_05_17.md`](../../dev/devcheck/virtiofsd-emfile/case_report_2026_05_17.md) | Remove the older root-level duplicate. The subdirectory version retains the experiment and extends it with actual recovery results, the bundled aggregate report format, and `vm flush_caches` instructions. |
| EMFILE postmortem Python tools | Both `dev/devcheck/virtiofsd_fd_postmortem.py` and the extended `dev/devcheck/virtiofsd-emfile/fd_postmortem.py` | **Retain both for now.** The nested tool adds substantial functionality, but unlike a prose duplicate, replacing an executable can change callers and output formats; review compatibility separately. The docs link to the extended collector. |
| Shared-machine architecture and completed implementation roadmap | [shared-machine architecture](../architecture/shared-machine-architecture.md), [operational lifecycle](../reference/operational-lifecycle.md) | Keep original architecture rationale and the [completed roadmap](../history/shared-machine-roadmap.md) separately. Update the design status banner; do not merge 820 lines of chronological work packages into current operator documentation. |
| Guest enrollment design vs later multi-user implementation | [enrollment control architecture](../architecture/guest-enrollment-control.md), [operational lifecycle](../reference/operational-lifecycle.md) | Correct stale future-tense references: `config init` joins now and privileged administrator `access onboard` exists, with `--repair_bootstrap` opt-in. Preserve the original two-person `prepare`/`verify` fallback. |
| Host firewall lifecycle, egress policy and root-operation delegation | [firewall lifecycle](../planning/firewall-lifecycle-and-delegation-2026-10.md), [egress allowlist](../planning/egress-allowlist.md), [broker proposal](../planning/privileged-operations-broker-proposal-2026-10.md), [nft candidate](../planning/candidate_ideas/nft-nopasswd-sudoers.md) | **Do not merge.** Boot-time enforcement, name-aware WAN policy, policy-authorized host mutation and narrow read-only inspection are different requirements and trust boundaries. All unapproved statuses remain. Clarify the relationship in the planning index. |
| Snapshots/clones and Garrett rollback/clone identity | [VM snapshots proposal](../planning/snapshots-and-clones.md) and [Garrett identity policy (relocation map)](../history/2026-11-secrets-document-extraction.md) | **Keep separate.** One concerns lifecycle/storage mechanics and attached host data; the other specifies authority/epoch/clone identity threats and remote or hardware witness assumptions. Add no false claim that a snapshot product implies rollback-resistant identity. |
| Formal assurance and modular proof design for AIVM Secrets | [theorem inventory (relocation map)](../history/2026-11-secrets-document-extraction.md), [primitive proof architecture (relocation map)](../history/2026-11-secrets-document-extraction.md), [kernel spec (relocation map)](../history/2026-11-secrets-document-extraction.md) | **Keep separate.** System-level authorization/effect theorems, modular leaf/refinement obligations, and a concrete kernel contract serve complementary purposes; a simple textual merge would obscure proof dependencies. |
| Garrett vTPM and rollback policies | [vTPM policy (relocation map)](../history/2026-11-secrets-document-extraction.md), [rollback/clone policy (relocation map)](../history/2026-11-secrets-document-extraction.md) | **Keep separate but cross-linked.** A virtual TPM changes guest key custody but cannot independently detect a whole-host or copied-vTPM rollback. The source already distinguishes implemented emulator lifecycle from proposed TPM-backed identity. |
| Dated Secrets remediation and architecture/implementation records | [remediation record (relocation map)](../history/2026-11-secrets-document-extraction.md) and related architecture/history | **No deletion or asserted completion.** This snapshot excludes the separate `aivm-secrets` package; cross-document prose alone cannot prove a remediation is current, implemented, or superseded. Review alongside that repository before reclassifying. |
| CI E2E proposal vs current test workflow | [E2E proposal](../planning/ci-e2e.md), `.github/workflows/tests.yml` | The non-E2E job exists; an E2E CI job does not. Mark that part complete. The original proposed `tests/e2e/test_privilege_never.py` file is absent here and needs a new testing decision. Preserve original proposal rationale. |
| Reviews and command audits | [October UX/codebase audit](2026-10-29-codebase-issues-and-ux-audit.md), [onboarding preflight](multi-user-onboarding-preflight-2026-10.md), [command-approval audit](command-approval-audit.md), [0.6 release findings](../history/0.6.0-release-review-findings.md) | **Retain dated evidence.** These cover different versions and review purposes. Historical priorities are not promoted to active backlog until verified against code. |
| Developer journals | `dev/journals/` | Retain append-only chronological material. It is not an authoritative current design and should not be condensed into a pseudo-reference. |

## Specific improvements confirmed against this source

- Current attachment modes are `persistent`, `shared-root`,
  `direct-virtiofs`, and `git` (`docs/source/workflows.rst`,
  `aivm/cli/vm_attach.py`). The v0.4 `shared` terminology and function/line
  links in the historical design are not current APIs.
- AIVM's guest-side virtiofs FD guard is implemented (`aivm/cli/vm_guard.py`
  and `docs/source/virtiofs.rst`); external-virtiofsd file-handle mode is
  still a proposal (`aivm/config.py::VirtiofsConfig` still documents its
  compatibility flag as intentionally ignored).
- `aivm config init` has a machine-join path (`aivm/cli/config/init.py`), and
  administrator zero-touch `aivm vm access onboard` with explicit bootstrap
  repair exists (`aivm/admin_onboarding.py`). The earlier enrollment
  architecture contained future-tense descriptions of these now-implemented
  steps; this pass corrects them.
- The `tests.yml` workflow excludes E2E (`-m "not e2e"`), and no dedicated
  E2E workflow is present. The original `test_privilege_never.py` entry
  point from the July design is absent from the checked tree.

## What is intentionally **not** removed

- The completed 0.6 shared-machine roadmap, dated release reviews and audits.
- The detailed separate AIVM Secrets proof, identity, trust generation and
  provider designs. The sibling repository is not present to validate claims.
- Distinct privilege/broker, firewall enforcement and WAN egress proposals.
- The older FD postmortem **Python tool** pending compatibility review.
- Historical source names and measurements inside incident reports (even if
  the current runtime's mitigation and helper paths have changed).

## Follow-ups requiring additional evidence

1. Audit the sibling `aivm-secrets` code before deciding whether the October
   remediation belongs under history and whether any duplicated formal
   requirements should be replaced by cross-references.
2. Review actual use of the older FD postmortem Python script before removing
   it; the nested tool adds behavior and the old command may still be called
   by external experiments.
3. Revalidate the external-virtiofsd design under the shared-machine model:
   daemon ownership, authorization, user manager lifetime and real file-handle
   capability must be decided before approval.
4. Reassess July E2E runner assumptions and privilege coverage against the
   present tests rather than reviving the missing filename blindly.

The two pre-existing missing link targets listed in the earlier relocation
record are not silently replaced with different content.
