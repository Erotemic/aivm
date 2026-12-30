# Optional AIVM / aivm-secrets integration boundary

**Current AIVM policy (2026-11-18).** `aivm-secrets` is an unreleased project
under active local development, not a supported AIVM add-on. Its
implementation, protocol, provider-policy engine, identity authority,
assurance work, and historical design documents are maintained in the
separate sibling `../aivm-secrets` repository. AIVM owns only the
experimental opt-in VM integration code and its behavior when that package
is absent. **That separation is permanent:** AIVM remains a complete,
independent VM manager even if future adapters become supported.

This supersedes the October pre-extraction plan previously stored at this
path. The full extraction history and original decisions remain in Git and
in `../aivm-secrets/docs/extraction.md` and
`../aivm-secrets/docs/planning/aivm-secrets-repository-boundary.md`.
The [document relocation record](../history/2026-11-secrets-document-extraction.md)
lists every AIVM document removed after confirming its counterpart in the
standalone project.

## Current boundary

1. **AIVM works without aivm-secrets.** Normal installation, CLI imports,
   configuration, VM creation/join, SSH, Code launch, attachments and
   repository deploy-key/SSH-agent workflows must neither require nor start
   `aivm_secrets` or its cryptographic dependencies. There is no automatic
   broker installation and no mandatory `aivm[secrets]` dependency.
2. **Only existing explicit opt-ins integrate the projects.** For local
   development, foreground `aivm ssh --secrets_policy` and the explicitly
   selected managed-identity commands may invoke experimental services from
   a separately installed checkout. These are not a generally available or
   supported integration. If the selected component is absent, the request
   fails visibly rather than falling back to unbound or unmediated credential
   use. VS Code and detached sessions do not silently acquire a broker.
3. **Separate authority.** The standalone broker owns credential custody,
   provider requests, authorization, audit, token or certificate lifecycle,
   and the scope of security claims. AIVM resolves VM/access-identity facts
   and manages only the selected session transport and lifetime. It must not
   make independent credential-policy decisions or import broker internals
   during normal startup. A versioned process/wire contract is preferred over
   an in-process Python-object API.
4. **Future integration is allowed, never implicit.** Existing adapters are
   experimental, opt-in paths. New optional adapters may be added following a
   reviewed AIVM-side design, an appropriate interop contract, and explicit
   local cross-project tests during development. These tests are not a core
   CI requirement. Installation must not activate them. Do not introduce
   broker state or provider secrets into ordinary AIVM machine state or
   guest bootstrap.
5. **Broker policy does not confine unrelated guest authority.** An AIVM
   guest may separately have SSH deploy keys, a forwarded agent, writable
   host folders, or network access. A broker policy constrains operations
   through that broker only. Root and unrestricted libvirt administrators
   are outside AIVM's own privilege boundary.
6. **Assurance is claim-specific.** The separate repository contains Python,
   Rust and Lean work with stated scopes and remaining assumptions. Neither
   this integration nor a verified component establishes an independently
   audited, whole-service security guarantee. Follow that project's current
   documentation for exact proof and validation status.

## Existing AIVM-owned integration locations

- `aivm/cli/vm_connect.py` — `aivm ssh` flags, explicit opt-in and dispatch.
- `aivm/secrets_transport.py` — foreground reference-broker session transport.
- `aivm/secrets_identity_transport.py` and `aivm/secrets_identity_vm.py` —
  optional bound-identity transport and VM-specific coordination.
- `aivm/cli/vm_identity.py` — explicit managed-VM identity operations.
- `aivm/rc/guest/guestctl.py` — existing guest-side identity operations.
- `docs/source/secrets.rst` — the short AIVM operator-facing integration guide.

These are AIVM source locations, not instructions to move the standalone
broker back into this repository. Test default imports and missing-extra
behavior in AIVM; test the broker's policy, assurance ledger, issuer API and
other implementation contracts in **aivm-secrets**.

## Review considerations for future integration support

- Verify normal AIVM operation with `aivm_secrets` unavailable and no secret
  helper/process started by default.
- Verify explicit sessions use the intended host-only credentials and deny
  missing, malformed or mismatched policy/identity material without fallback.
- Review foreground session shutdown, guest socket forwarding, access-identity
  invalidation, audit handling and provider effects across the process
  boundary using independent project versions.
- Do not market an opt-in session as preventing all guest exfiltration or as
  a substitute for VM/network/share isolation.

The [AIVM optional integration plan](../planning/optional-secrets-integration.md)
records the compatibility and test matrix. While `aivm-secrets` remains
unreleased and under local development, its integration tests are optional,
developer-run checks, **not CI jobs**. Normal AIVM CI runs without the package;
its separate core-independence checks remain in CI. There is no expectation to
add integration CI until a later decision to support an optional release.

The standalone secrets project's `docs/aivm-native-session.md` describes a
potential AIVM-native adapter (`--secrets_native_spec`), but the corresponding
AIVM flag and `aivm/secrets_native.py` are **not present** in the inspected
AIVM source. It must not be represented as an implemented AIVM command.

The original extraction-stage decision and its historical test/implementation
inventory belong to the **aivm-secrets** repository, not this AIVM contract.
