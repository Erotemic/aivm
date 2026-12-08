# AIVM Secrets documentation extraction (November 18, 2026)

This records the cleanup following inspection of both the November 18 AIVM
source snapshot (including the preceding documentation reorganization) and
``aivm-secrets-source-2026-11-18T134607``. **No broker design, proof plan,
or historical record was judged unnecessary because of its age.** The
material below is removed **from AIVM only** because the standalone
``../aivm-secrets`` repository already maintains a counterpart. That
repository, not AIVM, owns ongoing secrets implementation and assurance.

The copied AIVM files were compared by filename and contents to their
counterparts in ``aivm-secrets/docs``. Some are byte-identical. The others
have developed different headings, links, implementation status or details;
**do not assume their contents were textually identical**. The independent
repository is the current source of truth. Earlier AIVM versions remain
retrievable from AIVM Git history, including the October pre-extraction state.

## Removed from AIVM after counterpart verification

| Former AIVM path | Location in `../aivm-secrets/` | Compared contents |
| --- | --- | --- |
| `docs/architecture/aivm-secrets-agnostic-integrations.md` | `docs/planning/aivm-secrets-agnostic-integrations.md` | updated independently (456 vs 470 lines) |
| `docs/architecture/aivm-secrets-design.md` | `docs/planning/aivm-secrets-design.md` | updated independently (676 vs 685 lines) |
| `docs/architecture/aivm-secrets-garrett-ca-lifecycle.md` | `docs/planning/aivm-secrets-garrett-ca-lifecycle.md` | identical (186 vs 186 lines) |
| `docs/architecture/aivm-secrets-garrett-identity.md` | `docs/planning/aivm-secrets-garrett-identity.md` | updated independently (200 vs 211 lines) |
| `docs/architecture/aivm-secrets-parallel-implementations.md` | `docs/planning/aivm-secrets-parallel-implementations.md` | updated independently (277 vs 298 lines) |
| `docs/history/aivm-secrets-garrett-certificate-lifecycle.md` | `docs/planning/aivm-secrets-garrett-certificate-lifecycle.md` | updated independently (292 vs 296 lines) |
| `docs/history/aivm-secrets-garrett-guest-key-rotation.md` | `docs/planning/aivm-secrets-garrett-guest-key-rotation.md` | updated independently (202 vs 202 lines) |
| `docs/history/aivm-secrets-garrett-modular-refactor.md` | `docs/planning/aivm-secrets-garrett-modular-refactor.md` | updated independently (144 vs 144 lines) |
| `docs/history/aivm-secrets-garrett-oauth-implementation.md` | `docs/planning/aivm-secrets-garrett-oauth-implementation.md` | updated independently (333 vs 347 lines) |
| `docs/history/aivm-secrets-p4a-enrollment.md` | `docs/planning/aivm-secrets-p4a-enrollment.md` | updated independently (207 vs 207 lines) |
| `docs/history/aivm-secrets-p4a-managed-vm.md` | `docs/planning/aivm-secrets-p4a-managed-vm.md` | updated independently (302 vs 302 lines) |
| `docs/history/aivm-secrets-validation.md` | `docs/planning/aivm-secrets-validation.md` | identical (191 vs 191 lines) |
| `docs/planning/aivm-secrets-2026-10-remediation.md` | `docs/planning/aivm-secrets-2026-10-remediation.md` | updated independently (170 vs 182 lines) |
| `docs/planning/aivm-secrets-formal-assurance.md` | `docs/planning/aivm-secrets-formal-assurance.md` | updated independently (424 vs 465 lines) |
| `docs/planning/aivm-secrets-garrett-rollback-clone-policy.md` | `docs/planning/aivm-secrets-garrett-rollback-clone-policy.md` | updated independently (562 vs 559 lines) |
| `docs/planning/aivm-secrets-garrett-vtpm-policy.md` | `docs/planning/aivm-secrets-garrett-vtpm-policy.md` | updated independently (223 vs 222 lines) |
| `docs/planning/aivm-secrets-modular-proof-architecture.md` | `docs/planning/aivm-secrets-modular-proof-architecture.md` | updated independently (345 vs 363 lines) |
| `docs/reference/aivm-secrets-assumptions.json` | `docs/planning/aivm-secrets-assumptions.json` | updated independently (403 vs 787 lines) |
| `docs/reference/aivm-secrets-garrett-issuer-api.md` | `docs/planning/aivm-secrets-garrett-issuer-api.md` | updated independently (314 vs 333 lines) |
| `docs/reference/aivm-secrets-garrett-operations-policy.md` | `docs/planning/aivm-secrets-garrett-operations-policy.md` | updated independently (280 vs 291 lines) |
| `docs/reference/aivm-secrets-kernel-spec.md` | `docs/planning/aivm-secrets-kernel-spec.md` | updated independently (465 vs 468 lines) |

This table includes dated historical reports, future proof obligations,
identity threat models, policy/API contracts, and an assumptions ledger.
Their security content is not replaced by an AIVM-side summary. Follow the
standalone project's current planning, release and assurance documentation
rather than treating a historical snapshot as current guidance.

## What stays in AIVM

- [`docs/reference/aivm-secrets-repository-boundary.md`](../reference/aivm-secrets-repository-boundary.md):
  AIVM's independent/default-install and explicitly selected adapter policy.
  The *historical extraction proposal* is preserved upstream and in Git.
- [`docs/source/secrets.rst`](../source/secrets.rst): a concise AIVM-owned
  integration guide for the existing opt-in foreground SSH adapter.
- [`docs/planning/optional-secrets-integration.md`](../planning/optional-secrets-integration.md):
  the AIVM-owned forward plan and compatibility test matrix for a permanently
  optional integration. It tracks future native adapter work; AIVM does not
  duplicate the standalone broker's design. The
  detailed broker/OAuth/identity/proof guide lives in `aivm-secrets`.
- `docs/examples/aivm-secrets-*.json`: **nine copied example manifests**
  are retained temporarily because AIVM's current compatibility tests read
  them from this location. These are fixtures, not canonical broker policy
  documentation. Some examples in the separate repository have since changed;
  reconcile fixture/test ownership before removing the remaining copies.
- AIVM's source and tests for its optional adapter, missing-dependency
  behavior and guest identity transport. The tests which only validate the
  secrets project's assumption ledger, issuer-verb policy table or cross-policy
  document linking are removed from AIVM because their counterparts exist
  in the separate repository (`tests/test_secrets_purity.py` and
  `tests/test_secrets_identity_operator.py` there). AIVM runtime tests remain.
- `CHANGELOG.md` and developer journals retain historical references to old
  file paths. Those are historical records, not live document locations.

## AIVM-specific information worth carrying forward

- Only the explicitly selected foreground `aivm ssh --secrets_policy` adapter
  uses the Python reference broker today; enabling it does not imply native
  Rust execution or a whole-system assurance claim.
- The existing `aivm vm identity_*` commands are AIVM-owned adapters to the
  separately installed identity authority. They do not create AIVM access
  identities and do not grant host privileges.
- AIVM's VM TPM device provisioning (including optional emulator support)
  is separate from the assurance of TPM-backed *secrets identity* keys. A
  guest software key or copyable swtpm state must not be treated as protection
  against cloning or whole-host rollback.
- A broker policy does not revoke or mediate a guest's independent deploy key,
  SSH agent, writable shared host tree, or network access. Evaluating a VM's
  effective authority requires accounting for those independent channels.

The older AIVM-local security plans had many version-specific assertions,
including statements made before the separate native Rust and Lean work
existed. The standalone repository now has materially more recent design and
assurance records; carrying the old copies forward under AIVM's live planning
or reference directories would misidentify which project owns those claims.
