Experimental secret-use sessions (local development)
====================================================

``aivm-secrets`` is a **separate, unreleased** project under active local
development. Its aim is to let VM-resident tools request selected
host-mediated provider operations without giving the guest its provider
credentials. AIVM contains an experimental opt-in foreground ``aivm ssh``
integration for developer checkouts; this is **not a supported or generally
available optional add-on**. The component will **always be optional**:
ordinary AIVM installation, SSH, Code launch, repository credentials and VM
management do not use or require the broker.

The Python reference, native Rust implementation, Garrett identity services,
protocol and formal-assurance work live in the sibling ``../aivm-secrets``
repository. See its ``README.md``, ``docs/planning/`` and ``docs/assurance/``
for current support, policies, limitations, examples and proofs. The
AIVM-specific contract is in
``docs/reference/aivm-secrets-repository-boundary.md``.

The existing AIVM ``--secrets_policy`` session adapter invokes a separately
installed **Python reference broker**; it does not automatically select the
standalone native Rust service. This development-only integration has not
received an independent end-to-end security audit. The commands below are
local-development examples, not released installation instructions.

Local-development session example
---------------------------------

For explicit local testing, install ``aivm-secrets`` separately in a **trusted
host environment** from a checkout the guest cannot modify. For example,
from the AIVM checkout with a sibling project::

    python -m pip install -e ../aivm-secrets

Create a private policy file using a manifest from the secrets repository
(e.g., ``../aivm-secrets/docs/examples/``), edit its service, scope and
credential source for your use case, and validate it with that project's
``aivm-secrets policy-check`` command. Keep credential and policy files
outside guest-writable shared directories.

Then, for an already configured VM and a local project directory::

    aivm ssh . --secrets_policy="$HOME/.config/aivm/secrets/policy.json" \
        --secrets_writes=deny

In the guest, the explicit client offers named operations::

    aivm-secrets operations
    aivm-secrets invoke mr.view --arguments '{"project":278964,"mr":101}'

The example operation is only available when your host policy explicitly
names it. The host checks requests regardless of the guest client used.
The broker and guest-forwarding session end when the foreground SSH session
ends. AIVM does not automatically enable this for ``aivm code`` or detached
sessions.

Optional SSH flags
------------------

* ``--secrets_policy``: explicitly opt in with a host JSON policy.
* ``--secrets_token_file``: use an explicitly selected private host token
  file instead of the credential source named in the policy.
* ``--secrets_writes``: ``deny`` (default), ``approve`` (each exact permitted
  write requires host approval), or ``allow`` (policy-listed writes need no
  further per-write approval). These settings cannot grant an operation the
  policy does not authorize.
* ``--secrets_identity_root``: select the separately enrolled,
  certificate-bound identity transport. It requires ``--secrets_policy`` and
  never forwards the unbound broker socket.
* ``--secrets_oauth_vault`` and ``--secrets_oauth_provider_config``: select
  a host-side OAuth vault and provider configuration together. Both require
  ``--secrets_identity_root`` and ``--secrets_policy``; a token file cannot
  be combined with this mode.

The managed-VM identity verbs are explicit commands such as::

    aivm vm identity_enroll --vm=VM --identity_root=HOST_AUTHORITY_DIR
    aivm vm identity_renew  --vm=VM --identity_root=HOST_AUTHORITY_DIR

They require a separately configured authority and compatible guest helper;
they do not form part of ordinary AIVM user/access-identity enrollment.
Detailed CA, key rotation, OAuth, policy and rollback guidance is maintained
by **aivm-secrets** (not duplicated here).

Security and ownership boundaries
---------------------------------

A broker policy authorizes only calls made through that broker. It does not
constrain an independent SSH deploy key, forwarded agent, writable host
attachment or guest internet access. Minimize independent guest credentials
and shared directories when assessing the effective trust boundary.

No secrets service or credential is activated by default. Missing optional
packages must cause an explicit request to fail rather than weaken the
requested protection. For the precise AIVM integration rules, see
``docs/reference/aivm-secrets-repository-boundary.md``; for current
implementation and assurance evidence, consult ``../aivm-secrets``.
Future AIVM adapter work, including possible native-session support and
locally run cross-repository compatibility checks, is tracked in
``docs/planning/optional-secrets-integration.md``. The secrets integration
tests are optional and intentionally not part of CI while the separate
project is unreleased. The native-session AIVM flag described by that project
is not implemented in the inspected AIVM source.
