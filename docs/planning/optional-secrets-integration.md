# Optional aivm-secrets integration: AIVM-owned plan and compatibility contract

**Status: active AIVM integration planning; not a broker implementation plan.**
This is the AIVM side of the permanently optional relationship with the
separate `aivm-secrets` project. It records what exists in the 2026-11-18
AIVM source snapshot, what still needs integration work, and which
cross-repository tests should protect that work. Do not infer that a feature
is implemented merely because the standalone secrets project documents it.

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

An optional dependency extra could be evaluated **after** a compatible
published distribution exists, but must never be a core dependency or be
included transitively in ordinary/default installs. No such extra exists in
the inspected AIVM package today.

## What the inspected AIVM source already provides

| Surface | Current AIVM owner | Status |
| --- | --- | --- |
| Plain foreground SSH broker | `aivm/cli/vm_connect.py`, `aivm/secrets_transport.py` | Existing explicit `aivm ssh --secrets_policy` adapter, running the separately installed Python reference as a child process |
| Bound identity SSH transport | `aivm/secrets_identity_transport.py`, `aivm/secrets_identity_vm.py` | Existing experimental `--secrets_identity_root` path; separate explicit enrollment and trust checks |
| Managed-VM identity operations | `aivm/cli/vm_identity.py`, guest `aivm/rc/guest/guestctl.py` | Existing explicit `aivm vm identity_*` interface; distinct from ordinary AIVM user/access-identity enrollment |
| Ordinary AIVM startup | `pyproject.toml`, `tests/test_secrets_repository_boundary.py`, `tests/conftest.py` | No secrets dependency; default imports tested without the package; integration test files ignored when it is absent |
| Native secrets session | Separate secrets project's `docs/aivm-native-session.md` | **Not wired into this AIVM snapshot.** That document describes `--secrets_native_spec` and `aivm/secrets_native.py`, neither of which is present in the inspected AIVM source. Treat the AIVM-side portion as a proposal until implemented and tested here |

The standalone project also has independent native/real-VM acceptance
artifacts. They do not by themselves establish that a corresponding AIVM
launcher is present or tested in this repository.

## Decisions to make before a fuller optional integration

1. **Compatibility and installation.** Define which released versions or
   pinned commits are supported together, how an explicitly selected adapter
   locates its independent executable, and how it reports an absent or
   incompatible executable before VM preparation. Do not depend on a user's
   editable, guest-writable checkout.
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

## Test ownership and acceptance matrix

The 2026-11-18 documentation cleanup did **not** remove AIVM's adapter
runtime tests. It removed four checks confined to the secrets project's
assumption ledger, policy-file linkage and issuer CLI classification; all
four are present in the standalone project's test suite.

| Required check | Where it belongs | Existing status / remaining work |
| --- | --- | --- |
| Core install and CLI imports work without the secrets package or crypto dependency | AIVM | `tests/test_secrets_repository_boundary.py`; `core_without_secrets` CI job |
| AIVM package artifacts do not bundle the broker; independent extras do not make it mandatory | AIVM | `tests/test_secrets_repository_boundary.py` |
| Explicit policy with missing extras fails before preparing or starting a VM; never weakens security | AIVM | `tests/test_secrets_transport.py` and boundary tests; recheck for each new adapter |
| Python-reference broker startup, guest forwarding, provider effects, authorization denial, audit and session teardown | AIVM integration tests with the separate package installed | `tests/test_secrets_transport.py` and related `tests/test_secrets_*` modules |
| Managed-VM enrollment, identity binding, renewal, key rotation, principal invalidation and guest-helper compatibility | AIVM integration tests with the separate package installed | `tests/test_secrets_vm_binding.py`, `tests/test_secrets_vm_enrollment_transport.py`, `tests/test_secrets_vm_identity_*`, `tests/test_cli_vm_identity.py` |
| Broker internals, issuer API policy, assumptions ledger, proof obligations, provider-specific behavior | aivm-secrets | Standalone test suite; do not require AIVM to run it |
| Versioned AIVM + secrets interoperability, including positive and negative paths | Both project CI workflows | **Gap:** record a version/commit pair and exercise an explicit cross-repository job |
| Optional native adapter from the AIVM CLI, live principal revocation and cleanup | AIVM integration tests + separate protocol tests | **Not implemented/verified in this AIVM snapshot** |
| Real guest isolation and end-to-end behavior of an explicitly selected AIVM session | Joint acceptance on disposable VM | Existing standalone real-VM fixtures are not a substitute for the eventual AIVM CLI acceptance |

**Test execution caveat:** `tests/conftest.py` excludes most
`test_secrets_*.py`, `test_cli_vm_identity.py`, and the secrets E2E module
when `aivm_secrets` is not installed. AIVM's ordinary CI deliberately does
not install that package. Consequently, the integration tests remain in the
repository but are **not being exercised in ordinary core CI**. When the
optional integration becomes a supported feature, add a separately triggered
or separately provisioned integration job with compatible, pinned revisions;
leave the secrets-free core job in place.

Do not delete AIVM-owned adapter tests simply because a similarly named test
exists in the secrets repository: tests of the AIVM CLI, machine-store
identity, guest provisioning, SSH forwarding and teardown are AIVM's
responsibility. Conversely, secrets protocol and proof-document validation
should be maintained in its own repository.
