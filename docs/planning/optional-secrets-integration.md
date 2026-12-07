# Optional aivm-secrets integration: AIVM-owned plan and compatibility contract

**Status: unreleased, local-development integration planning (2026-11-18).**
`aivm-secrets` is being developed separately and is not yet available as a
supported AIVM add-on. AIVM contains experimental, explicitly selected
adapter code, but this is not a release or compatibility promise. The
component will remain optional permanently. This plan records the AIVM-side
interfaces and checks to exercise *locally* during development, rather than
introducing an integration dependency or CI obligation. Do not infer that a
feature is implemented in AIVM merely because the standalone project
documents it.

The operational policy is in
[the AIVM integration boundary](../reference/aivm-secrets-repository-boundary.md).
The [AIVM secrets operator guide](../source/secrets.rst) documents currently
supported commands. The secrets repository owns broker design, authorization,
providers, identity issuance, formal claims, and their tests. In particular,
see its `docs/planning/aivm-secrets-repository-boundary.md`,
`docs/planning/aivm-secrets-p4a-managed-vm.md`,
`docs/aivm-native-session.md`, and `docs/aivm-vm-native-acceptance.md`.
The corresponding AIVM historical documents were relocated rather than
judged unnecessary: see the
[extraction inventory](../history/2026-11-secrets-document-extraction.md).

## Permanent product boundary

- `aivm` MUST install and operate without `aivm-secrets`, `cryptography`, a
  broker, an identity authority, an OAuth vault, or a native secrets binary.
  This includes ordinary CLI import, `config init`, VM lifecycle, SSH, Code,
  directory attachment, guest provisioning, and repository credential use.
- Installing `aivm-secrets` MUST NOT activate it. A feature is enabled only by
  an explicit operator choice with a specified policy and compatible runtime.
  No silent fallback to an unbound transport, direct credential forwarding, or
  a less restrictive broker mode is acceptable after an opt-in request fails.
- AIVM owns VM and access-identity facts, trusted host/guest connection setup,
  foreground lifetime, cleanup, and the AIVM-side user interface. The separate
  project owns provider credential custody, authorization decisions, auditing,
  issuer state, identity protocols, and security claims.
- Future integration is **allowed**, but must be deliberately designed and
  reviewed as an optional interface. Neither the existing experimental
  adapters nor this plan authorize automatic startup, a mandatory dependency,
  new default guest privileges, or an expanded credential grant.
- Prefer a stable, versioned subprocess/wire contract over importing secrets
  implementation objects. Do not store broker secrets or issuer authority in
  the AIVM machine store or a guest-access profile. Compatibility failures
  must be reported before changing VM state where possible.
- A guest's independent SSH keys, forwarded agent, host attachments, and
  network routes remain outside broker policy. Integration must not describe
  broker limits as limits on the guest's total authority.

An optional dependency extra could be evaluated **after** the component is
released, but must never be a core dependency or be included transitively in
ordinary/default installs. No such extra exists in the inspected AIVM package
today. During local development, any installation is explicit and comes from
the separately maintained source checkout.

## What the inspected AIVM source already provides

| Surface | Current AIVM owner | Status |
| --- | --- | --- |
| Plain foreground SSH broker | `aivm/cli/vm_connect.py`, `aivm/secrets_transport.py` | Experimental `aivm ssh --secrets_policy` code path for local use with an explicitly installed Python reference; not a released integration |
| Bound identity SSH transport | `aivm/secrets_identity_transport.py`, `aivm/secrets_identity_vm.py` | Existing experimental `--secrets_identity_root` path; separate explicit enrollment and trust checks |
| Managed-VM identity operations | `aivm/cli/vm_identity.py`, guest `aivm/rc/guest/guestctl.py` | Existing explicit `aivm vm identity_*` interface; distinct from ordinary AIVM user/access-identity enrollment |
| Ordinary AIVM startup | `pyproject.toml`, `tests/test_secrets_repository_boundary.py`, `tests/conftest.py` | No secrets dependency; default imports tested without the package; integration test files excluded by default even when it is installed |
| Native secrets session | Separate secrets project's `docs/aivm-native-session.md` | **Not wired into this AIVM snapshot.** That document describes `--secrets_native_spec` and `aivm/secrets_native.py`, neither of which is present in the inspected AIVM source. Treat the AIVM-side portion as a proposal until implemented and tested here |

The standalone project also has independent native/real-VM acceptance
artifacts. They do not by themselves establish that a corresponding AIVM
launcher is present or tested in this repository.

## Decisions to make before a fuller optional integration

1. **Compatibility and installation.** During local development, record
   compatible AIVM and secrets source revisions when testing together. If a
   supported optional release is contemplated, define its version and
   installation contract. An explicitly selected adapter must locate its
   independent executable and report an absent or incompatible executable
   before VM preparation. Do not rely on a guest-writable checkout.
2. **Process protocol.** Freeze supported command arguments, output schema,
   ready/error/exit semantics, timeout, lifetime/EOF handling, cancellation,
   and version negotiation for each adapter. Avoid assuming Python broker
   internals in AIVM.
3. **Identity provenance.** Define which AIVM-owned machine-store identity,
   host UID, guest account, libvirt UUID and pinned guest host key are bound to
   a session; ensure subjects cannot be chosen by guest-supplied fields.
   Keep ordinary AIVM access enrollment separate from optional secrets
   identity enrollment.
4. **Guest channel and cleanup.** State whether the implementation uses
   remote Unix-socket forwarding, which endpoint is exposed to the guest,
   whether SSH-agent forwarding is disabled, how isolated guest files are
   created, and what happens on SSH exit, failed setup, and access-identity
   revocation.
5. **Future native adapter.** Reconcile the standalone `native-session` v1
   proposal against the *actual* AIVM CLI and helper contracts. Decide if a
   native adapter belongs in AIVM, what its feature flag looks like, whether
   it is compatible with the current Python-reference option, and how live
   AIVM revocation is handled. The separate project's native session document
   identifies live AIVM-store invalidation and real AIVM-launcher testing as
   remaining gaps.
6. **Release and security claims.** Test each promised capability at its own
   boundary. A successful broker protocol proof or independent VM fixture is
   not a whole AIVM integration audit. Keep claim and assumption details in
   the secrets repository and give AIVM users a precise link to them.

## Local test ownership and eventual acceptance

The 2026-11-18 documentation cleanup did **not** remove AIVM's adapter
runtime tests. It removed four checks confined to the secrets project's
assumption ledger, policy-file linkage and issuer CLI classification; all
four are present in the standalone project's test suite.

| Boundary or check | Where it belongs | Current local coverage / later acceptance |
| --- | --- | --- |
| Core install and CLI imports work without the secrets package or crypto dependency | AIVM | `tests/test_secrets_repository_boundary.py`; `core_without_secrets` CI job |
| AIVM package artifacts do not bundle the broker; independent extras do not make it mandatory | AIVM | `tests/test_secrets_repository_boundary.py` |
| Explicit policy with missing extras fails before preparing or starting a VM; never weakens security | AIVM | `tests/test_secrets_transport.py` and boundary tests; recheck for each new adapter |
| Python-reference broker startup, guest forwarding, provider effects, authorization denial, audit and session teardown | AIVM integration tests with the separate package installed | `tests/test_secrets_transport.py` and related `tests/test_secrets_*` modules |
| Managed-VM enrollment, identity binding, renewal, key rotation, principal invalidation and guest-helper compatibility | AIVM integration tests with the separate package installed | `tests/test_secrets_vm_binding.py`, `tests/test_secrets_vm_enrollment_transport.py`, `tests/test_secrets_vm_identity_*`, `tests/test_cli_vm_identity.py` |
| Broker internals, issuer API policy, assumptions ledger, proof obligations, provider-specific behavior | aivm-secrets | Standalone test suite; do not require AIVM to run it |
| AIVM + secrets interoperability, including positive and negative paths | Developer-run cross-repository tests using selected source revisions | **Local-development work only.** Intentionally not in CI; a future release may separately decide whether to automate it |
| Optional native adapter from the AIVM CLI, live principal revocation and cleanup | AIVM integration tests + separate protocol tests | **Not implemented/verified in this AIVM snapshot** |
| Real guest isolation and end-to-end behavior of an explicitly selected AIVM session | Joint acceptance on disposable VM | Existing standalone real-VM fixtures are not a substitute for the eventual AIVM CLI acceptance |

**Current test policy (unreleased local development):** All
`aivm-secrets` **integration** tests are optional and run explicitly by the
developer, not in CI. Installing the package alone does not enable test
collection. Ordinary AIVM tests, including the core-independence gates in
`tests/test_secrets_repository_boundary.py`, run with or without the package.
For explicit adapter compatibility testing, install the sibling checkout at
a selected revision, then run from AIVM:

```bash
AIVM_TEST_SECRETS=1 python -m pytest tests/ -m 'not e2e'
```

Normal test discovery excludes the extraction-era broker implementation
copies, even with this opt-in. The authoritative implementation, source
purity, mutation, fixture and conformance tests belong in `../aivm-secrets`.
The AIVM-owned adapter allowlist in `tests/conftest.py` includes the mixed
identity-service module for its existing AIVM lease/timeout checks. The
old files are retained for now, pending a separate migration-inventory
cleanup; do not use their results as evidence about the current broker.
The AIVM key-destruction boundary check now lives with the always-on
repository-boundary tests. Real VM tests still require `AIVM_E2E=1` as well
as the secrets opt-in for normal collection.

The `core_without_secrets` CI job and repository-boundary tests protect
core independence and remain in CI. There is no current task to add
cross-repository integration CI; whether to add it can be decided if a
supported optional release is pursued.

Do not delete AIVM-owned adapter tests simply because a similarly named test
exists in the secrets repository: tests of the AIVM CLI, machine-store
identity, guest provisioning, SSH forwarding and teardown are AIVM's
responsibility. Conversely, secrets protocol and proof-document validation
should be maintained in its own repository.
