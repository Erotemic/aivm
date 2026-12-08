# AIVM planning index

This is the single index for **unfinished design, research, and implementation
planning**. A document's own status controls whether it is an approved plan;
appearance in this index does not imply approval or that an older implementation
status has been revalidated. Especially for the July 2026 designs, confirm
current code and CI before starting work.

Implemented behavior and operational contracts belong under
[`../architecture/`](../architecture/README.md) and
[`../reference/`](../reference/README.md). Dated reviews belong under
[`../audits/`](../audits/README.md), and completed/superseded plans under
[`../history/`](../history/README.md). The original July 2026 future-design
roadmap is preserved [here](../history/2026-07-future-design-roadmap.md).

## Current UX and code-quality work

The [UX and code-quality reassessment](../audits/2026-11-18-ux-code-quality-reassessment.md)
lists remaining correctness, multi-user, and maintainability work.

## Forward-looking AIVM designs

| Subject | Document | Status recorded in document |
| --- | --- | --- |
| Attachment transport alternatives and external virtiofsd | [external-virtiofsd.md](external-virtiofsd.md) | Proposed; current implementations and the old folder-sharing design are linked |
| Egress allowlist networking | [egress-allowlist.md](egress-allowlist.md) | Designed; implementation not started at time of writing |
| Snapshots, rollback, and clones | [snapshots-and-clones.md](snapshots-and-clones.md) | Designed; implementation not started at time of writing |
| VM-backed E2E in CI | [ci-e2e.md](ci-e2e.md) | Not yet present in CI; ordinary non-E2E test jobs are implemented |
| Firewall lifecycle and delegation | [firewall-lifecycle-and-delegation-2026-10.md](firewall-lifecycle-and-delegation-2026-10.md) | Proposal; see its decision boundaries |
| Privileged operations broker | [privileged-operations-broker-proposal-2026-10.md](privileged-operations-broker-proposal-2026-10.md) | Exploratory; **not approved** |

## Different but related host/network proposals

Do **not** treat these as interchangeable or approved by being indexed:

- [Firewall boot enforcement and live diagnostics](firewall-lifecycle-and-delegation-2026-10.md) addresses the *host-enforced network boundary*, reboot ordering, and independent observation of current enforcement.
- [Egress allowlists](egress-allowlist.md) propose an additional *name-aware WAN restriction*, beyond the current private-address firewall.
- [Privileged host operations broker](privileged-operations-broker-proposal-2026-10.md) explores *who may request host operations* without full libvirt/root authority; it is **not approved**.
- [Read-only nftables sudoers](candidate_ideas/nft-nopasswd-sudoers.md) is a narrower candidate for diagnostics, not a fix for boot enforcement or write delegation.

The related requirements can share a decision record later, but a premature
merged implementation plan would conflate enforcement, privilege, and egress.

## Optional AIVM / aivm-secrets integration

The [AIVM-side optional integration plan](optional-secrets-integration.md)
tracks experimental interfaces, independent installation, future native-session
work, and local cross-repository test coverage. **`aivm-secrets` is unreleased,
under local development, and will remain optional.** Integration tests are
currently developer-run and intentionally excluded from CI; the separate
core-independence check remains in AIVM CI.
The [integration boundary](../reference/aivm-secrets-repository-boundary.md)
is the current AIVM policy, and the [operator guide](../source/secrets.rst)
documents existing opt-in commands.

The sibling `../aivm-secrets` repository owns broker protocol, identity,
formal-assurance, remediation and their internal tests. The
[document extraction record](../history/2026-11-secrets-document-extraction.md)
identifies the design/history counterparts retained there.

## Candidates and deferred approaches

- **Candidate, not approved:** [nftables sudoers rule](candidate_ideas/nft-nopasswd-sudoers.md)
- **Brainstorm, not approved:** [guest OS abstraction](candidate_ideas/guest-os-abstraction.md)
- **Previously implemented then removed:** [rootless session runtime](deferred/session-runtime.md), deferred pending external virtiofsd and security reconsideration

## Related records (not active planning)

- [Shared-machine implementation roadmap](../history/shared-machine-roadmap.md) — completed roadmap preserved as written
- [Flexible folder sharing v0.4](../history/flexible-folder-sharing-v0.4.md) — historic attachment design and rationale
- [Personal machine-store decision](../reference/personal-machine-store.md) — implemented rationale
- [Released-store migration plan and commands](../reference/released-store-migration-plan.md) — operational reference
- [Multi-user onboarding review](../audits/multi-user-onboarding-preflight-2026-10.md) — dated review
- [Command approval audit](../audits/command-approval-audit.md) — generated review snapshot
- [October codebase/UX audit](../audits/2026-10-29-codebase-issues-and-ux-audit.md) — findings and follow-up

## Consolidation review

The [November 18 overlap review](../audits/2026-11-18-document-overlap-review.md)
records which documents were consolidated, which remained distinct, the
implementation evidence, and the limitations of this source-only review.
Historical documents remain historical evidence, not current instructions.
Nothing here approves an unimplemented mechanism.
