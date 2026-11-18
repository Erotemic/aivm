# Optional AIVM / aivm-secrets integration boundary

**Current AIVM policy (2026-11-18).** The `aivm-secrets` implementation,
protocol, provider-policy engine, identity authority, assurance work, and
historical design documents are maintained in the separate sibling
`../aivm-secrets` repository. AIVM owns only its optional VM integration and
its behavior when that package is absent.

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
2. **Only existing explicit opt-ins integrate the projects.** Foreground
   `aivm ssh --secrets_policy` and the explicitly selected managed-identity
   commands may invoke separately installed experimental services. Missing
   extras fail visibly when selected, never falling back to unbound or
   unmediated credential use. VS Code and detached sessions do not silently
   acquire a broker.
3. **Separate authority.** The standalone broker owns credential custody,
   provider requests, authorization, audit, token or certificate lifecycle,
   and the scope of security claims. AIVM resolves VM/access-identity facts
   and manages only the selected session transport and lifetime. It must not
   make independent credential-policy decisions or import broker internals
   during normal startup. A versioned process/wire contract is preferred over
   an in-process Python-object API.
4. **No expansion of the integration surface by implication.** Existing
   adapters are temporary, opt-in exceptions; any new boundary must be
   separately reviewed. In particular, don't introduce broker state or
   provider secrets into the ordinary AIVM machine store or guest bootstrap.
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

## Independent integration review gates

- Verify normal AIVM operation with `aivm_secrets` unavailable and no secret
  helper/process started by default.
- Verify explicit sessions use the intended host-only credentials and deny
  missing, malformed or mismatched policy/identity material without fallback.
- Review foreground session shutdown, guest socket forwarding, access-identity
  invalidation, audit handling and provider effects across the process
  boundary using independent project versions.
- Do not market an opt-in session as preventing all guest exfiltration or as
  a substitute for VM/network/share isolation.

The original extraction-stage decision and its historical test/implementation
inventory belong to the **aivm-secrets** repository, not this AIVM contract.
