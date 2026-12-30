# Changelog
We [keep a changelog](https://keepachangelog.com/en/1.0.0/).
We aim to adhere to [semantic versioning](https://semver.org/spec/v2.0.0.html).

## Version 0.6.3 - Unreleased

### Turning internet access off
* Add `aivm host net wan down|up|status`. `down` cuts internet access and DNS
  for every VM on a network, including connections already open, and keeps SSH
  and shared folders working. Firewall exceptions for host and LAN services
  stay open and are listed.
* Keep the WAN down across host reboots and later firewall updates. A VM on
  that network does not start or restart unless the block can be confirmed,
  even with `--no-ensure_firewall`. Using `wan down` moves the store to schema
  16, which older builds refuse with a request to upgrade.
* Replace firewall rules in one nftables transaction. Rules were previously
  deleted and then reloaded, which left the VM unfiltered in between, or
  indefinitely if the reload failed.
* Name the real command, `aivm host fw`, in firewall warnings.

### Invalid config recovery
* Keep `aivm config edit|paths|show|lint`, `aivm vm edit` and `aivm status`
  working when a store file is invalid. They name the bad file, still show the
  healthy ones, and `status` and `lint` exit nonzero. Commands that act on a VM
  still refuse an invalid store, now with a message instead of a traceback.
* Validate after `aivm config edit` and `aivm vm edit`: report a bad edit at
  once and offer to edit again, revert, or keep it.
* Treat an edited VM name as a request to rename. When `name` or
  `[vms.vm] name` disagrees with the fragment's filename, `aivm config edit`,
  `aivm vm edit` and `aivm vm update` ask whether to rename the VM, then run
  `aivm vm rename` or put the old name back. `--yes` does not confirm this.
* Never save a partially loaded store, which would delete the skipped files.
* Fix `aivm vm rename`: rename the disk and seed files that the domain XML is
  repointed at, update the base-image path stored inside the disk, use sudo for
  storage the caller cannot write, and update the caller's active VM.
* Carry folder attachments and the caller's repository credentials through
  `aivm vm rename`, instead of requiring them to be detached and revoked.
  Another user's credentials still block it.
* Check a rename completely before asking for approval, list every problem at
  once, and reverse every step if one fails, up to and including the store
  write.
* Keep credential ids stable for the life of a grant. Renaming a VM that has
  credentials moves the store to schema 15, which older builds refuse with a
  request to upgrade.
* Keep the recorded access identity when a renamed VM's record is saved, which
  made `aivm vm up` fail after starting it, and never let one VM's identity
  record replace another's.

### Stale attachment cleanup
* Add `aivm detach --missing` to list and detach every attachment of yours
  whose host folder no longer exists. It always asks first, even with `--yes`.

### Command effect classification
* Resolve command roles at request creation. Tolerating a nonzero exit is
  never evidence that a privileged command is read-only; unknown effects
  default to modifying outside an explicitly declared intent. Audit implicit
  call sites and retain the existing visibility and approval rules.

### Compact operator transcript
* Move numbered exit statuses to DEBUG. Keep concise nonzero observations
  and actual failure diagnostics visible; persistent SSH/rsync retries
  announce the next attempt and delay.
* Defer successful routine local read-only probes in automatic plans to DEBUG,
  including all-routine-read step headings. Keep complete approval and dry-run
  previews, privileged and nonroutine commands, and nonzero observations
  visible. Preserve numbered execution records and full diagnostics at -vv.
* Distinguish step headings, concrete command lines, execution results, and
  approval/preview notices using terminal colors without altering plain-text
  transcripts or the existing verbosity policy.
* Use concise INFO-level formatting while retaining diagnostic source locations
  and timestamps at DEBUG/TRACE. Grouped steps preview concrete commands once,
  then identify their execution and exit status by number; late or changed
  commands remain visible. Preserve approval, privilege, and read-only command
  visibility policy. Dry-run previews also include commands appended after an
  earlier preview.

### Steady-state foreground preparation
* Inspect guest SSH-agent routing includes, derived public selectors, managed
  configs and stale selector directories over a single SSH connection on the
  healthy path. Retain live checks, the existing ordered repair and approval
  path on drift, and separate forwarding verification. Incomplete inspection
  results cannot establish readiness.

### Attachment source inventory and diagnostics
* Show saved lifecycle state and current host-source observations in the
  folder inventory, distinguishing persistent identity drift, missing paths,
  and inconclusive inspection from a matching source pin. Never infer guest
  mount health from a host-source check.
* Summarize unrelated degraded host replay diagnostics during foreground VM
  startup and skipped restore paths, retaining per-path detail at -vv and
  individual diagnostics for requested attachments and explicit maintenance.

### Persistent attachment relocation and detach recovery
* Scope persistent detach to its own host export and guest mount; unrelated
  stale sources or pending detaches no longer trigger global reconciliation.
* Preserve persisted source names and filesystem identity pins until explicit
  reauthorization. An explicit attach can update a relocated active source
  without duplicating its record; foreground code/SSH cannot silently repin it.
* Detect bind mounts using kernel mount IDs from held file descriptors; verify
  unmount completion and remove disabled token directories even when empty.
* Preview the conditional persistent-root VM mapping without requesting an
  unavailable `virsh dumpxml` result in dry-run mode.
* Do not refresh NoCloud instance metadata or rebuild a VM's seed when
  attaching a folder to a stopped VM. Reconcile the guest manifest and
  helpers through the existing attached-session path instead; this avoids
  rerunning per-instance SSH host-key initialization.
* Accept existing guest symlink chains that resolve to the expected directory
  without replacing them; retain literal matching for removal of derived links.
* Explain trusted host-key verification before any known-hosts recovery.


## Version 0.6.2 - Released 2026-11-17

### Garrett identity completion (experimental)
* Add durable `write_durable` / `replace_durable` host file helpers (fsync the
  data and its directory entry before a pointer commit names it), and fix a
  section underline that broke the documented `./run_docs.sh` build; a
  dependency-free test now guards RST underlines because CI does not run
  Sphinx.
* Add design policies for Garrett identity (design only; nothing is
  implemented by them). Rollback and clone policy: seven threat cases with
  required outcomes; one host key custody rule (key_sha256 plus at most eight
  retired keys per row, 'denied' refusals, and its stated limits); anchor
  options with a fixed journal, pointer, anchor commit order; the recovery
  epoch rule; and a manual restore recipe. vTPM key policy: swtpm lifecycle,
  key template, TPM2_Certify evidence with AK attribute checks, and the exact
  wording AIVM may claim. Issuer API authorization policy: verb classes, every
  registry write ownership='user', and operator-only confirmations that only
  --yes skips. Operations policy: single-host scope, jti and retry semantics,
  and a daily `aivm vm identity_renew --all` cadence with CA-horizon handling
  and a session-start warning, with no daemon.
* Record open assumption-ledger obligations ROLLBACK-01, CLONE-01, VTPM-01 and
  ISSUER-API-01, and link the four policies from the Garrett identity plan.
* Document known defects these policies depend on. Every `identity_renew`
  after `identity_rotate_key` re-certifies the rotated-away key, because the
  guest re-presents a stale client.csr; a guest-side workaround is documented.
  A restored enrollment registry reactivates revoked enrollments, which stay
  renewable whatever the copy's age. CommandManager's yes_sudo (from
  --yes_sudo, --yes or behavior.yes_sudo) approves every confirmable write,
  not only sudo prompts.
* Test the issuer-API verb table against the real `aivm-secrets identity`
  parser in every direction. A test now fails for an unclassified verb, a
  'planned' row that has shipped, and an 'implemented' row that omits a flag
  the parser now requires.
* Harden the canonical codec for fixed-width ports. `loads` refuses a lone-
  surrogate escape anywhere in a document, so a provider response holding one
  now fails closed as `upstream_response`. `digest` refuses floats, integers
  outside the signed 64-bit range, non-string keys and lone surrogates. `-0`
  is pinned as the integer zero. `v1/codec.json` only gains cases, including
  raw-byte `hex` inputs; the 17 kernel traces and every policy digest are
  byte-identical.
* Bound identity-claim `iat` at `2^63 - 1 - MAX_IDENTITY_LIFETIME`, so `exp`
  always fits a signed 64-bit word. Refuse epochs and epoch maxima outside
  `[0, 2^63 - 1]` instead of comparing them. Boundary rows are added (new rows
  only) to `identity-v1.jsonl` and `garrett-protocol-v1.jsonl`.
* Count the 32,768 frame-capability bound in UTF-8 bytes, not code points, as
  the kernel spec states for every length limit. A non-ASCII capability over
  32,768 bytes now gets `invalid_request` at the frame instead of
  `invalid_capability` from the envelope. Issued `aivs1` capabilities and
  bound JWTs are ASCII and are unaffected.
* Fix the identity conformance runner, which answered an oversized line out of
  order (its reply came out last), and flush every managed-VM runner reply.
  The Rust identity and managed-VM parity gates now also require in-order
  framing and per-line flushing.
* Add `python -m aivm_secrets.primitives_runner` (a closed table of primitive
  names, one flushed reply per line) with per-primitive corpora in
  `tests/secrets_vectors/primitives/` for validity, epochs, binding, digest
  and wire frames. Raw-byte rows pin `-0`, exponent spellings and raw UTF-8.
  The Rust comparison is gated on `AIVM_SECRETS_RUST_PRIMITIVES_RUNNER` and
  skipped when unset; no Rust parity is claimed.
* Compare conformance-runner replies as canonical JSON in the primitives,
  identity and managed-VM parity gates, so a runner answering `"ok": 1` or
  `"value": 2.0` no longer passes as parity (Python's `==` equates `true`, `1`
  and `1.0`).
* aivm-secrets identity: `renew-client` (AIVM `identity_renew`) now re-
  certifies only the enrolled key (REN-07). A CSR for any other key is refused
  with `denied`, and a missing or unparsable stored leaf fails closed. Guests
  rotated with the current helper still send their pre-rotation `client.csr`,
  so they must regenerate it from `client.key` inside the guest before
  renewing (`openssl req -new -key client.key -out client.csr -subj /CN=aivm-
  guest`). Do not rotate again in place of a renewal.
* aivm-secrets identity: added key-fingerprint custody (REN-08). Registry rows
  record `key_sha256` and up to 8 retired key fingerprints (oldest dropped).
  `enroll`, `enroll --replace`, `renew-client` and `rotate-client-key` refuse
  a key retired for that subject, or a key certified for another active
  subject. Retirement is per subject, bounded, and discarded when the row is
  forgotten. The two refusals carry distinct operator-only details; the code
  is `denied`. Breaking for experimental authorities: an `enrollments.json`
  without these fields is refused; initialize a new authority.
* aivm-secrets identity: `identity enroll --replace` accepts an optional
  compare-and-swap, `--expected-epoch N --expected-certificate-sha256 T` (both
  together, only with `--replace`). It refuses the replacement with `revoked`
  if the row changed. Plain `--replace` is unchanged.
* aivm-secrets identity: revocation always deactivates. A row at the maximum
  epoch is deactivated without advancing, and a later enrollment of it is
  `exhausted` (B10). The `revoke_epoch_3` registry vector was edited in place.
* aivm-secrets identity (breaking CLI): `identity rotate-ca` now requires
  `--expected-ca-sha256` (the `ca_sha256` from `identity status`). A stale or
  repeated run is refused with `revoked` before anything is staged. The
  command revokes every registry row (inactive, epoch advanced, saturating)
  instead of erasing the registry, so epochs stay monotonic. It returns the
  revoked `{subject, epoch, certificate_sha256}` list and audits it before the
  registry commit.
* aivm-secrets identity: new locked, audited `identity forget --subject S` and
  `identity prune` verbs remove only inactive rows whose certificate has
  expired, so the 128-row registry can be reused (B9). Forgetting restarts the
  subject at epoch 0, which is harmless because its certificate has expired.
  It also discards the row's retired keys, so before re-enrolling a VM that
  still exists, regenerate its CSR from `client.key` or reset its guest
  identity.
* aivm-secrets identity: `authority_runner` and `registry_runner` refuse a
  list or object `action` instead of crashing the reply stream (B18).
  `authority_runner` gains `require-ca`. `registry_runner` gains `replace-if-
  current`, `revoke-all`, `forget` and `prune`, and accepts a full registry on
  one line. `key_rotation_runner` gains the `reuse` action.
* tests/secrets_vectors: the Garrett/identity JSONL corpora (everything except
  kernel `v1/`) are edited in place until the first release that ships them
  (README updated). In this increment every earlier expectation is unchanged
  except `revoke_epoch_3`. Kernel `v1/` traces and policy digests are byte-
  identical.
* The identity bridge no longer reports a forwarded request that got no usable
  broker answer as `invalid_request`. After its 120 s wait, an EOF, a reset or
  a malformed reply it answers `outcome_unknown`, because the broker may have
  acted. A failure before the frame reaches the broker stays definite
  (`internal_error`). `identity call` and the guest client follow the same
  rule; the guest now waits 150 s.
* The identity bridge serves up to 16 connections at once and no longer exits
  after a fixed number of connections (`--max-connections` is optional,
  default none). A bound session is no longer cut off after about 128 `gh`
  calls. Requests that need the broker still run one at a time.
* Add `identity bridge --subject S` to pin a bridge to one enrolled subject. A
  certificate the same CA enrolled for anyone else is refused with
  `wrong_binding` before anything reaches the broker.
* When its stdin lease closes, the identity bridge stops listening and removes
  its socket at once, then gives calls in flight at most 5 s. Ending a bound
  `aivm ssh` session no longer stalls until AIVM's 10 s stop timeout kills the
  bridge and leaves `identity.sock` behind.
* `identity call` reports a client certificate refused during the TLS 1.3
  handshake (unknown CA, expired, wrong) as `unreachable`, since nothing
  reached the broker, instead of `outcome_unknown`.
* The identity bridge relays broker replies up to the full reply limit (2 MiB
  plus envelope) instead of misreporting anything over the 64 KiB request-
  frame limit.
* Document that `outcome_unknown` does not mean a request is over. The broker
  runs requests one at a time and finishes every frame it has read, so a
  request queued behind a slow one may still be applied after that answer. The
  guest client's hint now says so.
* Never present a possibly consumed rotating OAuth refresh token again without
  an operator's decision. Garrett OAuth vault records move to schema 2 with
  `refresh_state` (`none` / `in_doubt` / `reauth_required`). `in_doubt` is
  made durable before the refresh request and replaced atomically by the
  successor grant. The pure `classify_refresh_failure` lets only a failed
  connect or TLS handshake (`refresh_not_sent`) restore the record, and only a
  400 `invalid_grant` move it to `reauth_required`. Everything else stays in
  doubt: a reply lost or late after the request was read, or an outcome the
  disk refuses to store. Sessions and leases refuse both states. `identity
  oauth-refresh --retry-in-doubt` makes one deliberate retry; `oauth-revoke`
  and `oauth-login --replace` also end them. Pre-deployment schema-1 vault
  records are refused; no migration is provided.
* The vault audit log records every refresh outcome as
  `oauth_refresh_not_sent`, `oauth_refresh_rejected` or
  `oauth_refresh_in_doubt`, with the closed error code `credential_source`.
  `oauth-status` shows `refresh_state`, `generation` and `has_refresh`. A
  grant already at the last refresh generation (2^31-1) is refused with
  `exhausted` before its refresh token is sent.
* An edited OAuth provider profile can inspect, revoke and replace its AEAD-
  authenticated vault record: the epoch advances and the old digest prefix is
  kept. Sessions still require the current profile. Vault revocation at the
  maximum epoch now deactivates instead of failing open. `oauth-login` checks
  the vault before the browser flow. It reports `grant orphaned upstream`
  whenever the provider may hold a grant that nothing stored: the vault
  refused it after the exchange, or the exchange ended `exchange_in_doubt`,
  which now includes a 200 reply the contract refuses. Automatic upstream
  revocation is not implemented.
* The `oauth-login` loopback callback is bounded: 5 s per connection operation
  and an absolute per-request deadline inside the login's own. `--timeout`
  (1..600 s) is now also the authorization lifetime. A matching RFC 6749 / RFC
  9207 error callback, with up to all five parameters, fails fast with
  `authorization_denied` without echoing provider text. A busy port reports
  `callback_port_unavailable`.
* The standalone OAuth token client ignores `SSL_CERT_FILE` and
  `SSL_CERT_DIR`. It trusts only a pinned anchor, read as a trusted host file,
  or OpenSSL's compiled-in roots, and it closes every response. Tests set each
  variable to an impostor's CA, the directory as a correctly hashed CA store.
* The OAuth contract no longer has Python-specific behaviour. Scopes split on
  exactly SP and `,`. `allowed_scopes` must be a list, `expected_issuer` a
  string, and times integers, never booleans. The PKCE verifier and `state`
  are 43..128 unreserved characters. Provider error text is bounded in UTF-8
  bytes with no NUL or lone surrogate, and a classified refresh `error` must
  be RFC 6749 NQSCHAR ASCII. The unshipped `garrett-oauth-v1.jsonl` corpus is
  edited in place: it grows from 70 to 148 rows, adds a `classify` action and
  changes no earlier expectation. 29 mutants cover the new checks.
* Fix `aivm vm identity_renew` and `identity_enroll --replace` after
  `identity_rotate_key` re-certifying the rotated-away guest key (B1). The
  forced helper's `identity-csr` re-signs a fresh CSR with the installed
  `client.key` on every request. Key activation moves `client.rotate.csr` over
  `client.csr`. Before every non-rotating enrollment AIVM runs a fixed step
  over pinned principal SSH that regenerates `client.csr` from `client.key`,
  so guests still on the old helper also present their active key. Every
  certificate install, not only rotation, compares the certificate's public
  key with the key it will be used with before replacing anything; a mismatch
  fails the install and triggers the guarded revocation.
* The guest helper writes a first identity key, or a staged rotation key,
  under per-request scratch names and publishes it with `ln`, which refuses an
  existing name. Concurrent requests can no longer overwrite a key or pair it
  with another request's CSR, and the loser of a first-key race signs with the
  winner's key.
* `identity_enroll`, `identity_renew`, `identity_rotate_key` and bound `aivm
  ssh` now read the libvirt domain UUID through sudo on hosts where `virsh`
  needs it. The read is announced, like every escalated read.
* Principal-account SSH during identity enrollment checks the guest host key
  strictly against the VM's pinned bootstrap `known_hosts`. On a shared
  machine store where that file is root-only, it checks strictly against the
  principal's own `known_hosts`, never trusting a key on first use. A failed
  channel suggests `aivm vm access reconcile`.
* A refusal or interrupt after a certificate is issued now propagates
  unchanged: AIVM runs no further command and logs the exact `python -I -m
  aivm_secrets identity revoke-if-current ...` command at WARNING. Other
  delivery failures run the epoch+thumbprint guarded revocation, and name that
  command if the revocation itself fails.
* If the issuing child fails after it may have committed (timeout, crash,
  failed audit write, malformed reply), AIVM re-reads the registry, comparing
  certificates rather than epochs. When the subject holds a new active
  certificate, the command fails with `outcome_unknown`, naming the subject,
  epoch, thumbprint and guarded revocation command, and says it may be another
  operator's concurrent enrollment. AIVM never revokes it itself. An interrupt
  during issuance logs how to check and what to revoke.
* Fix guarded revocation, renewal and key rotation failing for certificates
  whose base64url thumbprint begins with `-` (about 1 in 64): every identity
  argv now passes it as one `--expected-certificate-sha256=<thumbprint>` word.
* `aivm vm identity_enroll/renew/rotate_key` report an expected failure as one
  `Identity operation failed:` line with its operator detail and exit status
  1, instead of a traceback. A declined prompt still aborts as the user's
  decision. `VMIdentityRotateKeyCLI` is exported from `aivm.cli.vm`.
* Pin the bound-session identity bridge to its VM's subject and drop its
  256-connection cap, which ended a healthy `aivm ssh --secrets_identity_root`
  session after about 128 guest commands; the launcher also refuses a bridge
  whose readiness names a different subject.

### Single-active Garrett CA generations (pre-deployment)
* Replace the flat, original host CA and implicit issuer/server selection
  fallbacks with a strict version-2 authority manifest. One atomic trust
  record selects both active CA and TLS server identity; no migration of
  never-deployed schema-1 authorities is supported.
* Add explicit fail-closed CA rotation. Stage and sync fresh P-256 CA and
  server identities, revoke all enrollments, then switch the single active
  authority record. Old bridges reject subsequent requests, and new bridges
  require re-enrollment; no dual-root transition is promised.
* Move X.509/CSR effects into a certificate adapter; remove undeployed
  identity model facades and retain canonical pure Garrett modules. Add 60
  Rust-targeted trust-state vectors, crash and TLS regression tests.

### Opt-in Garrett managed-VM guest-key rotation
* Add an explicit `aivm vm identity_rotate_key` flow using the authenticated
  forced-bootstrap SSH channel and guest-owned staged P-256 key. The host
  checks different-key proof, current enrollment CAS, and revocation-on-failed
  activation. Keep normal VM/SSH and `identity_renew` behavior unchanged.
* Add an independent, Rust-portable key-rotation decision model with frozen
  vectors, real X.509 and shell activation tests, plus deployment limitations.

### Garrett certificate renewal and host TLS leaf rotation (Python reference)
* Add explicit compare-and-swap client certificate renewal through pinned,
  forced-bootstrap managed-VM SSH, advancing enrollment epochs and invalidating
  old certificate-bound surrogate tokens without altering ordinary VM access.
* Rotate local TLS server leaf certificates and keys under the existing CA
  with immutable generations and atomic selection for newly started bridges.
  Bridge restart remains mandatory; CA rotation and guest key rotation are
  separate future milestones.
* Freeze 48 pure renewal transition vectors for independent future Rust parity,
  with regression tests for stale/revoked identities and failed rotations.

### Garrett host OAuth and certificate-bound substitution (Python reference)
* Add an opt-in host/browser OAuth authorization-code/PKCE issuer with a
  pinned HTTPS token endpoint, strict callback validation and an AES-GCM
  encrypted host-only vault for access and rotating refresh tokens.
* Add host broker credential leases: completed vault revocation or refresh
  prevents a stale bound session from performing further provider effects.
  Preserve the existing policy, approval, budget and egress reference monitor.
* Support JWT signing/encryption issuer key rotation and explicit old-key
  retirement, rechecked on every mTLS presentation. CA/client-key renewal,
  non-exportable keys and snapshot rollback resilience remain future work.
* Permit explicit OAuth-backed managed-VM sessions with the authorized VM
  subject and identity-only forwarded socket. Mixed token sources fail closed;
  ordinary SSH and previously configured credentials do not change.
* Add a provider-neutral OAuth transition vector corpus (unreleased; edited
  in place until it ships) for future Rust parity and document the remaining
  formal and deployment assumptions.

### Garrett protocol modularization (experimental)
* Extract pure Garrett claims, enrollment, VM identity and issue/present
  decisions into the self-contained `aivm_secrets.identity.garrett` package.
  The existing host CA, certificate and broker adapters continue unchanged,
  without granting new VM authority.
* Consolidate shared JSON grammar, canonical encoding and versioned wire
  parsing in `aivm_secrets.primitives`, with old module paths as compatible
  re-exports. Add independent validity, epoch and binding contracts, frozen
  Garrett protocol vectors, structural import checks and mutation targets.
* Keep the Python reference independently maintained and Rust/Lean proof
  verification pending. No claim of end-to-end verification is made.

### Changed
* `aivm-secrets` hardening: disable TLS key-log output even for standalone
  sessions, reject untrusted runtime paths before resolving credentials, and
  launch the credential broker only with isolated Python `-I` (fail closed for
  user-site installations).
* Provider-neutral CLI command tables support bounded JSON projections,
  repository-default inference, and independently authorized alternate reads.
  The GitHub shorthand retains its original digest and CLI behavior unless
  `"gh_compat": 2` is explicitly enabled. See the read-only TauCeti example
  and `docs/planning/aivm-secrets-2026-10-remediation.md`.
* Schema-2 HTTPS manifests can declare one static named GraphQL query with
  typed, allowlisted scalar variables. Query documents are host-controlled,
  never guest input; read-only resolver semantics remain an explicit service
  assumption rather than a formal guarantee. No live GitHub smoke test or
  implementation-linked proof is claimed.

### P4a managed-VM identity binding (experimental)
* New explicit `aivm vm identity_enroll` and `aivm ssh --secrets_identity_root`
  integrate enrolled certificates with authoritative active machine-store
  principals and live libvirt UUIDs through a pinned forced-SSH CSR exchange.
  Only the identity-authenticated Unix socket is forwarded; original broker
  policy still mediates every operation, and writes remain denied by default.
* AIVM remains process-only with respect to credential and identity code.
  Fixed isolated JSON commands perform CA enrollment, public certificate
  retrieval, token issuance, revocation and mTLS bridge startup. The pure
  version-1 managed-VM subject has frozen conformance vectors for a future
  independent Rust implementation.
* Guest CSR generation uses a minimal fixed subprocess environment; failed
  installation revokes enrollment, and host service teardown is fault-tested.
  Old guests require an explicit trusted forced-helper upgrade; no software
  key attestation, automatic guest upgrade, real libvirt smoke or Lean proof
  is claimed. See `docs/planning/aivm-secrets-p4a-managed-vm.md`.

### Added
* Experimental, fully opt-in Garrett P4a **host enrollment**: private local
  certificate authority, P-256 CSR proof of possession, deliberate per-instance
  certificate enrollment, signed/encrypted certificate-bound token issuance,
  per-request enrollment/epoch checks, durable manual revocation and an
  explicitly launched bounded Unix-domain mTLS bridge with a restricted client.
  Existing VMs and the default `aivm ssh` behavior remain unchanged. No VM
  attestation, automatic provisioning, production OAuth, Rust parity or formal
  proof is claimed. See `docs/planning/aivm-secrets-p4a-enrollment.md`.
* A separate pure Python enrollment transition model and 69 frozen JSONL
  conformance cases, ready for independent Rust implementation and differential
  testing. Absence of a Rust runner is an explicit skip, not a passing parity
  gate.
* Experimental secret-use sessions: `aivm ssh --secrets_policy POLICY` lets a
  guest *use* a host-held service credential for a fixed list of named
  operations without ever holding it. Shipped as the independent
  `aivm_secrets` package and `aivm-secrets` CLI behind the optional `secrets`
  extra. Tested Python, **not formally verified**; see `docs/source/secrets.rst`
  and `docs/planning/aivm-secrets-*.md`.
* Declarative HTTPS services (policy schema 2): a manifest pins one TLS
  destination, a host-only credential source, and named operations with typed
  path and query parameters (finite lists or integer ranges) and bounded
  string body fields. Optional operator pins for port, address, trust anchor
  and static headers support private deployments. Reference manifests for
  GitLab, GitHub and a non-Git service are in `docs/examples/`.
* Every manifest operation declares its `effect`, `read` or `write`. It is
  never inferred from the HTTP method: a `GET` that changes state can be
  declared a write and is then gated, approved and reported as one.
* Manifest `checks`: an operation can require facts fetched from the service
  to hold (equal to a literal or to a request parameter) before anything else
  is sent, and can bind a validated fact, such as a commit hash, into a later
  path. Also per-operation `defaults`, case `fold`ing and explicit `page`
  metadata.
* Built-in GitHub pull-request support (policy schema 1) with no
  GitHub-specific code: the short form expands to an ordinary schema-2
  manifest, printed in full by `aivm-secrets policy-check` and shipped as
  `docs/examples/aivm-secrets-github-pr.json`.
* Manifest `cli` tables let the guest client answer to another tool's name.
  The built-in GitHub manifest carries one for `gh`, so `gh pr view 7 --repo
  OWNER/NAME` works in a guest; commands the table does not list are usage
  errors, never a fallback. `aivm-secrets as NAME ...` is the explicit form.
* Host write modes, `--secrets_writes deny|approve|allow`. In `approve` mode
  each exact write waits for a one-shot `aivm-secrets approve` on the host.
* Guest-side delegation: `aivm-secrets delegate` mints a strictly smaller
  capability that spends its parent's budget; `operations` describes a
  capability and `renounce` gives one up.
* Host operator commands: `aivm-secrets sessions`, `pending`, `approve`,
  `deny`, `revoke` and `audit-verify`.
* Hash-chained audit files written before each dispatch, a hard total deadline
  on provider requests, and whole-path ownership checks for policies,
  credentials, trust anchors and resolver programs.
* A failed write is reported as `outcome_unknown` whatever the HTTP status,
  4xx included, because a service may apply a request and then refuse it.
  Only "no connection was made" is treated as definite.
* Host paths are refused if resolving them *visits* the shared workspace at
  any step, including through a symbolic link that leads back out of it, and
  a credential resolver is executed at its verified, link-free location.
* Group-writable policy, credential and resolver paths are accepted only
  when the group is provably the caller's alone (its primary group, no other
  member, no other account using it as a primary group, local account
  database); otherwise they are refused.
* The broker is started with `python -I` and an environment stripped of
  loader variables, and independently refuses to serve if its interpreter,
  module search path or any loaded module comes from the shared workspace.
* A secret session ends when its foreground `aivm ssh` exits or is killed, on
  expiry, on `aivm-secrets revoke`, and when its AIVM access identity is
  disabled or removed from any terminal.
* The broker runs as a separate process bound to the foreground session, so
  the credential never enters the AIVM process. Its kernel
  (`aivm_secrets/kernel/`) is a pure state machine shaped for a later
  verified-Rust port, specified in
  `docs/planning/aivm-secrets-kernel-spec.md` and pinned by the conformance
  vectors in `tests/secrets_vectors/`.
* A real-VM end-to-end suite for secret sessions,
  `tests/e2e/test_secrets.py`, included in `run_e2e_tests.sh`.


## Version 0.6.1 - Released 2026-10-07

### Changed
* Fresh 0.6 bootstrap now makes machine authority placement explicit: users can
  choose a shared machine store at ``/var/lib/aivm/machine`` or a personal
  machine store under their XDG data directory. Unattended/default bootstrap
  chooses shared authority, while an already-established authority is never
  silently replaced by the other scope.
* Host prerequisites are now modeled as named capabilities. VM bootstrap and
  lifecycle paths establish their required host capabilities before config or
  libvirt work begins, and ``--yes`` approves dependency remediation instead of
  skipping it. Low-level domain operations fail with an AIVM capability error
  when required libvirt tooling is absent instead of leaking a raw command-not-
  found failure.
* Shared-machine preparation now separates durable ``libvirt`` group membership
  from membership active in the current process credentials. Preparing a shared
  root remains a durable authority decision, but AIVM refuses machine-store
  writes until the current login session actually carries the required group.

### Fixed
* Dedicated repository ``ssh-agent`` forwarding now keeps VM login credentials
  out of the repository agent. AIVM selects and forwards the dedicated socket
  explicitly, forces ``AddKeysToAgent=no``, retains the explicit VM
  ``IdentityFile`` with ``IdentitiesOnly=yes``, and verifies the exact forwarded
  fingerprint set before enabling credential forwarding.
* Config lint now derives persisted record keys from the same store models used
  by parsing and rendering, including ``agent_credentials`` and attachment
  metadata such as ``source_dev``, ``source_ino``, and ``mirror_home``. Config
  emitted by AIVM no longer fails its own lint because of schema-list drift.
* Generator-based ``@contextmanager`` helpers now use ``Generator`` return
  annotations, removing the deprecated ``Iterator`` overload diagnostics from
  newer ``ty`` / Python 3.14 checks.


## Version 0.6.0 - Released 2026-09-29

### Fixed
* Persistent attachments now recover safely from the host-reboot ordering case
  where guest replay bound an AIVM token before the host replaced that token
  with its approved source directory. Foreground replay may repair only an
  idle stale bind whose ``findmnt`` provenance names the exact requested token;
  busy, foreign, and different-token mounts remain untouched. AIVM-controlled
  starts also stage already-saved host exports before booting the VM, reusing
  that work after startup rather than adding another replay pass or host
  service.
* Live ``ssh-agent`` grants no longer fail after the credential is active merely
  because the guest cannot reach the provider SSH endpoint for the final
  read-only repository probe. Clear transport failures such as connection
  refusal, timeout, DNS failure, or no route are reported as warnings while
  forwarding/authentication defects remain hard errors.
* ssh-agent guest public selectors now use mode ``0600`` because OpenSSH
  applies ``IdentityFile`` permission checks even when the file contains only
  a public key used to select an identity from the forwarded agent. Guest file
  reconciliation now repairs mode drift as well as content drift, so existing
  ``0644`` selectors converge in place. Live ssh-agent grants also finish with
  a read-only ``git ls-remote`` through the generated repository route, so the
  command verifies Git rewriting, SSH selector loading, forwarded-agent
  authentication, and repository access before reporting success.
* Dedicated ssh-agent forwarding for AIVM-owned SSH processes now binds the
  dedicated socket through a process-local ``SSH_AUTH_SOCK`` and ordinary
  ``ssh -A`` instead of relying on the explicit-path ``ForwardAgent`` client
  form. New VM cloud-init explicitly allows agent forwarding, and failed
  forwarding preflights report the guest sshd forwarding policy to distinguish
  client transport failures from server-side refusal.
* ``aivm vm creds add --backend ssh-agent`` now makes its connection-scoped
  behavior explicit and verifies the usable path when possible. After the
  provider grant is active and the dedicated host agent is loaded, a live
  SSH-ready VM gets its public selectors/routing reconciled and a temporary
  forwarded-agent fingerprint preflight. Stopped or still-booting VMs defer
  that guest activation without invalidating the grant, and the command always
  points operators at a fresh ``aivm vm ssh`` or ``aivm vm code`` session as
  the reliable way to use the credential.
* Revoking a guest-key credential while its VM is stopped now reports a clean
  recoverable error instead of an internal traceback. Provider revocation is
  still verified and persisted first; the credential remains
  ``revocation-pending`` until the VM is available, and the error explains that
  repository authority is already gone and names the revoke command to rerun.
* ``aivm code --tunnel`` now treats the tunnel request itself as a one-shot
  opt-in for its guest prerequisites. Missing ``code`` or ``tmux`` is installed
  narrowly after approval instead of failing with a separate provisioning
  instruction, and the tunnel launcher uses the inspectable
  ``/usr/local/libexec/aivm/code-tunnel`` helper rather than an anonymous inline
  shell program. This also removes the shell-quoting bug where backticks in the
  old missing-tool diagnostic attempted to execute ``aivm`` inside the guest.
* Foreground ``aivm ssh`` and all ``aivm code`` launch modes now share one
  startup pipeline and preserve live persistent mounts on an already-running
  VM. Guest replay compares bind mounts by underlying directory identity rather
  than ``findmnt``'s presentation-oriented ``SOURCE`` string, and foreground
  replay reports genuine source/access conflicts as degraded warnings without
  unmounting or remounting active workspaces, and foreground SSH/VS Code entry
  continues against the preserved live workspace. Real-bind E2E coverage keeps
  this behavior pinned against the kernel mount semantics that unit fakes can
  miss.
* Foreground ``aivm code``, ``aivm ssh``, and explicit attachment operations
  on an already-running VM now reconcile only the requested persistent
  attachment. Opening another project no longer performs global guest replay,
  replaces unrelated mounts, or restores the VM's broader saved working set.
  Full desired-state reconciliation remains the boot/start and explicit
  maintenance behavior.
* Persistent attachment replay now isolates only pre-mutation source
  unavailability/identity failures, so one stale saved folder no longer aborts
  every other persistent attachment or an otherwise healthy VM session.
  Rejected host tokens are quarantined and old guest binds are removed rather
  than exposing an empty placeholder. Bind, remount, access-mode, verification,
  and cleanup failures still fail replay instead of being converted into
  warnings. Degraded replay is surfaced to interactive callers with the
  affected paths and an explicit recovery command. Operators can deliberately
  accept the objects currently present at their own saved paths with ``aivm vm
  persistent-host-replay --trust_current_paths`` (and preview that recovery
  with ``--dry_run``); cross-principal reauthorization still requires the
  explicit ``--admin_override`` and can descriptor-probe private paths through
  the privileged replay helper.

### Changed
* Made command-log auditability an explicit product principle: ordinary logs
  should expose enough concrete, reproducible operations for an operator to
  understand and, where practical, imitate AIVM manually. Large guest symlink
  and helper-install payloads are now deliberately labeled with ``Elided``
  instead of tripping the unmarked-omission warning, while helper checksum
  probes use a compact copy/pasteable ``sha256sum --check --status`` command
  whose exit status is interpreted by Python instead of logging a multiline
  ``MISSING``/``MATCH``/``MISMATCH`` shell program.
* Renamed the `shared` attachment mode to `direct-virtiofs`, after its cost
  rather than its behavior. Each such attachment gives its folder a dedicated
  virtiofs device, and every device occupies one of the guest's limited PCIe
  slots -- `No more available PCI slots` is how a large attachment set fails --
  while `persistent` and `shared-root` multiplex any number of folders through
  a single device. It remains the only mode needing no host bind mount, and so
  the only one a caller without sudo can create; that is the reason to choose
  it, and the new name is meant to stop it being chosen by default. `--mode
  shared` is rejected with an explanation rather than aliased, so nobody keeps
  selecting a per-folder device by habit. Released pre-0.6 stores still spell
  it `shared`, and migration renames those records.

### Added
* ``aivm vm creds revoke`` now supports bulk cleanup without a preceding list
  step. ``revoke <repository> --all`` revokes every matching backend for that
  repository, while bare ``revoke --all`` revokes every credential owned by
  the current principal on the selected VM. ``--backend`` narrows either form.
  Each selected credential keeps its existing provider-first lifecycle;
  independent domain failures are reported after the remaining matches are
  attempted, and a partial bulk revoke returns nonzero without undoing
  successful revocations.
* Unified repository credential commands under ``aivm vm creds`` while keeping
  ``guest-key`` and ``ssh-agent`` as independently owned backends. New grants
  use ``--backend auto`` by default: an explicit backend wins, then a VM-level
  ``vm.credential_backend`` preference, then the caller profile
  ``credential_backend`` preference, then the package fallback. The fallback
  is intentionally ``guest-key`` for now; the backend name ``ssh-agent`` is
  used throughout the public surface to avoid ambiguity with AI agents.
  ``preference``, ``list``, ``status``, ``revoke``, ``doctor``, and YAML plans
  operate over both backend stores, and the former public ``vm agent_creds``
  modal is gone.
* Added layered mirror-home attachment policy. ``aivm attach`` now accepts
  ``--mirror_home auto|yes|no`` and persists explicit per-attachment overrides.
  ``auto`` resolves through the invoking user's private profile preference and
  then the VM's existing ``mirror_shared_home_folders`` policy. Existing
  attachment records implicitly remain ``auto`` and require no rewrite; only
  explicit attachment overrides require the new store schema field. Explicit
  per-attachment opt-out also safely removes a matching AIVM-derived mirror
  symlink instead of leaving stale presentation state behind.
* Wired independent ``ssh-agent`` credentials into managed SSH and VS Code Remote-SSH
  sessions. AIVM now lazily restores the VM/principal-scoped dedicated
  ``ssh-agent``, forwards that exact socket instead of the caller's ordinary
  agent, installs only public key selectors in the guest, and writes
  repository-specific SSH/Git routing so multiple loaded deploy keys remain
  deterministic. Session preparation preflights the forwarded fingerprints
  before handing control to the shell/editor; private deploy-key material
  remains host-only.
* Added an experimental, independent ``aivm vm agent_creds`` subsystem for
  repository deploy keys whose private halves remain host-only. Agent
  credentials use their own ``agent_credentials`` store collection, separate
  host-only key tree, and a distinct credential id namespace; existing ``aivm vm creds`` guest-key records are never adopted or
  loaded into the dedicated agent. ``add`` creates a fresh provider deploy key,
  ``revoke`` removes provider authority before local key cleanup, and normal
  lifecycle operations converge the dedicated agent automatically.
  ``agent_creds doctor`` is read-only by default; ``--fix`` repairs only derived
  local agent state and refuses provider/key-authority changes. The guest
  capability channel is intentionally deferred, so this release establishes and
  tests the host-side security boundary without replacing the working guest-key
  credential path.
  VM deletion also refuses to proceed while independent host-agent records
  remain, preventing provider deploy keys from being orphaned.
* ``aivm vm provision docker`` now explicitly enables the existing Docker
  provisioning path for that invocation. Docker can be combined with named
  guest tools such as ``aivm vm provision docker rust``; it reuses
  ``provision.install_docker`` rather than introducing a second Docker
  installer or configuration switch.
* Added ``aivm vm creds plan`` / ``apply`` for repositories with many
  initialized submodules. The planner emits a comment-driven YAML document: each
  repository choice is a self-contained one-line row with explicit ``ro``/``rw``
  access, remote, provider, and an informational remote URL. Distinct remote
  destinations are emitted as commented alternatives so choosing one is an
  uncomment operation; apply re-resolves every selected remote and validates the
  full plan before creating credentials.
* `aivm --version` prints the package version. `kwconf.ModalCLI` already grows
  the flag from a `__version__` class attribute, so this is that attribute
  rather than a hand-rolled argument.
* Gave the machine store a personal layout, so a host that never runs `aivm
  host permissions setup` still works. 0.6 moved desired state out of the
  caller's home into a root-owned, `libvirt`-group-writable
  `/var/lib/aivm/machine`, which made trusted-group membership a prerequisite
  for using AIVM at all -- including for a single user with no one to share
  with. Membership in `libvirt` is root-equivalent, and declining it is a
  reasonable position, not a misconfiguration. Sudo cannot stand in for it: the
  store's `flock` scopes need a descriptor held open in-process, its atomic
  replacement writes modes through file descriptors, and a store root written
  by root for a non-member stays unreadable to them afterwards, so every later
  read would escalate too. A host with no shared root therefore keeps its store at
  `~/.local/share/aivm/machine`, owned by the caller at `0700`, with no group
  and no privileged step to create, read, or write it -- including the
  enrollment bootstrap keypair, which is root-owned only in a shared store
  where other trusted-group members can reach it. Host operations that were
  always privileged for a non-`libvirt` account, such as `virsh` and the
  persistent-replay binds, still escalate exactly as before.
  `aivm host permissions setup`
  remains the way to share a host, and `aivm config migrate` moves a personal
  store into a shared one. Only the root path, owning gid, and modes differ
  between the two; the documents, lock order, and every consumer are the same.
* Recorded which machine store owns a libvirt domain, in the domain's own
  `<metadata>`. "One managed domain has at most one authoritative record" used
  to be emergent -- a host held one store, so whatever appeared in it was
  owned by it -- and two possible store layouts removes that guarantee. A
  store now refuses to drive a domain another store stamped, and names the
  owner. Domains created before the marker carry no stamp and are accepted; a
  host with only one store on disk never runs the probe.
* Made a shared workstation usable by host accounts that hold libvirt/machine
  group membership but no sudo, which is the normal arrangement when one
  administrator prepares a host for several users. An unverifiable firewall is
  no longer treated as a missing one: `nft` has no unprivileged read, so an
  ordinary user cannot see the table an administrator installed, and inferring
  "absent" from that silence used to schedule a repair they could not perform
  and abort the session. Such a run now warns that the rules are unverified and
  continues. Starting a VM whose persistent binds are already in place no longer
  invokes the privileged replay helper at all, so an ordinary `vm up` on a VM
  carrying another user's attachments stops requiring root. Attachment modes
  that need a host bind mount fail with the two ways forward named
  (`--mode shared`, or an administrator declaring it), and an administrator can
  now create an attachment *owned by another access identity* with
  `--owner_principal ... --admin_override` instead of having to own it
  themselves. `aivm host permissions check` reports what is unavailable to the
  calling account rather than promising sudo it may not have, and failures to
  obtain sudo say what needed root instead of surfacing a bare `sudo -v` error.
  The shared-workstation setup and its division of labour are now documented in
  the quickstart.
* Added the final shared-machine access lifecycle and operational scope UX.
  `aivm vm access disable` revokes one personal guest key and AIVM sudo policy
  while retaining the account, home, attachments, credentials, and provider
  evidence; `access remove` deletes the machine identity only after owned
  records are resolved. Cross-user and last-access changes require explicit
  overrides, disabled identities require `access reconcile --enable`, and
  list/status plus VM/network lifecycle commands now show trust mode and
  machine-wide impact using the operator-facing term “access identity”.
* Added resumable released-store migration application. Reviewed plans are
  revalidated before ownership-preserving backups, schema-11 machine/profile
  writes, credential and persistent-state copies, restricted guest bootstrap
  installation, and final runtime verification. Durable phase journals support
  status, resume, verify, and reverse-order host rollback while retaining all
  released inputs, provider state, VM disks, domain definitions, and legacy SSH
  access.
* Added a strictly read-only released-store migration planner at
  `aivm config migrate plan`. It fingerprints monolithic or split source files,
  proposes machine/profile records, attributes legacy attachments and
  credentials to their creator identity, reports credential-directory and
  persistent-state moves, and inventories libvirt resources. Multiple old
  stores claiming one VM, divergent machine/profile state, missing identities
  or SSH keys, target-store collisions, and missing runtime domains are
  reported as blockers. Text and JSON reports perform no writes or guest/provider
  operations. The corresponding apply command revalidates this reviewed
  evidence before starting its durable migration transaction.
* Added principal-scoped machine-store repository credentials. Credential
  records now carry `principal_id`, stable IDs include the principal scope,
  and machine writes reject unattributed or dangling owners. Ordinary
  add/list/status/revoke/abandon operations select only the current principal;
  `--all_principals` exposes non-secret machine-wide metadata without probing
  another user's host key, provider login, or guest home. Guest reconciliation
  regenerates Git/SSH routing from only the selected principal's credentials,
  while disabled principals retain provider IDs and fingerprints needed for
  later revocation. Legacy stores retain their released unattributed IDs until
  explicit migration.
* Added principal-owned machine-wide attachments. New machine-store records
  carry `owner_principal_id`; path resolution and session restoration default
  to the current principal, while list/status expose the complete inventory.
  Updates and detaches cannot select another principal's record without an
  explicit `--admin_override`. Persistent replay manifests now live in per-VM
  machine state, contain every owner's declarations exactly once, and are
  generated under the global store/VM lock. Legacy stores retain their
  released unattributed and XDG replay behavior until migration.
* `aivm config init` now creates or joins naturally in shared-machine mode. It
  uses the hostname-qualified VM name as the onboarding key, initializes
  creator defaults only when no managed machine exists, and enrolls a later
  host user through the restricted bootstrap channel when an exact managed
  record exists. Active joins are idempotent, stopped VMs retain a recoverable
  pending principal, failed personal-key verification is not reported as
  success, and unmanaged same-name libvirt domains are never adopted silently.
* Added the restricted shared-machine enrollment channel. New machine-store
  VMs receive a machine-owned bootstrap SSH key and a forced, non-interactive
  `aivm-guestctl` account that can create/repair one guest identity or remove
  that identity's exact key and AIVM sudo policy from a validated JSON request.
  `aivm vm access reconcile` persists pending
  and error states, verifies the caller's personal SSH key before activation,
  and `aivm vm access list` shows the machine-wide access inventory.
* Added ``aivm vm creds`` for VM-scoped repository credentials. The initial
  backend creates one GitHub deploy key per VM/repository pair, keeps a
  protected host copy, installs the private key in the guest, and supports
  ``add``, ``list``, ``status``, and provider-first ``revoke`` workflows.
  Revocation now identifies provider keys by the recorded key id and
  cryptographic fingerprint, malformed credential records fail closed, and
  guest Git authentication is configured for non-interactive first use.
  Persisted credential ids are recomputed from their VM/repository scope before
  any host or guest path is used, configuration fields reject control-character
  injection, status reports malformed host keys without crashing, and explicit
  transport URLs with unsupported ports or a missing ``.git`` suffix are
  rejected rather than silently misconfigured.
  Explicit repository URLs are now limited to canonical HTTPS or ``git``-user
  SSH forms, and guest verification proves that Git rewrote the selected URL
  through the credential-specific SSH alias before contacting the repository.
  Host status validates the private/public keypair, ownership, file type, and
  permissions rather than trusting only the public half. Added an explicit
  provider-unverified ``creds abandon`` recovery path with audit tombstones,
  and VM deletion now aborts instead of forgetting credentials when private-key
  cleanup fails.
* Added ``aivm vm creds setup`` and ``setup --check`` to install missing
  GitHub CLI/OpenSSH prerequisites, authenticate ``gh`` without uploading a
  user SSH key, and optionally verify deploy-key administration for a
  repository. Installs use the host's package backend (apt, dnf5, dnf,
  zypper, pacman, or apk), selected in the new `credentials/gh_install.py`.
* The GitHub CLI is now version-checked. `gh repo deploy-key` requires gh
  2.5.0, and distributions ship much older builds (Ubuntu 22.04 packages
  2.4.0), so `creds setup` reports the installed version, refuses a host whose
  gh cannot manage deploy keys, and installs or replaces gh from GitHub's own
  repository per the official instructions. `--skip-ssh-key` is passed only to
  gh 2.48.0+, which is where that flag was added; older builds get a warning
  instead of a failed login.
* Added GitLab project deploy keys as a second repository-credential provider.
  GitLab.com is inferred from canonical repository URLs, self-managed GitLab
  can be selected with ``--provider gitlab``, nested group namespaces are
  preserved, and direct v4 REST calls manage read-only or read-write deploy
  keys using a host-only ``GITLAB_TOKEN``. The guest still receives only its
  repository-scoped SSH private key; ``glab`` is not required.

* Provider publication is now best effort for both GitHub and GitLab. Missing
  clients, logins, or tokens; insufficient repository permission;
  organization approval requirements; provider refusals; and uncertain
  transport outcomes no longer block ``creds add``. AIVM keeps the generated
  keypair, installs the private half in the VM, records the credential as
  provider-unmanaged, and prints the public half for an administrator to add.
  Local key-generation, ownership, and guest-installation failures remain
  errors.
* A 404 from the deploy-key endpoints is disambiguated instead of surfacing
  raw. GitHub answers 404 rather than 403 on private repositories so a
  response cannot confirm what exists, which makes the status ambiguous
  between "not an admin" and "no such repository". AIVM now probes whether the
  repository is visible to the signed-in account and reports whichever it is:
  the admin-assisted path for a permission failure, or a message naming the
  repository, account, and SAML authorization to check.
* Provider administration failures become a handoff rather than a failure. Deploy-key endpoints need admin
  permission on the repository, which write access does not confer, so AIVM
  generates the keypair, installs the private half in the VM, configures Git,
  and prints the public half for an administrator to add. Nothing else needs
  to run: access begins working as soon as GitHub accepts the key. The denial
  is recognized whether it lands on creating a deploy key or on reading the
  repository's existing ones. Such credentials record
  `provider_managed = false`, are shown as `unregistered` by `creds list`,
  reprint the key to send from `creds status`, and refuse `creds revoke` --
  AIVM never registered the key and will not claim a deletion it cannot
  perform. Installing an unregistered key is safe and deliberate: it
  authenticates against nothing until the provider holds its public half. See
  the policy note in `aivm/credentials/__init__.py`.
* `CommandManager.attempt(...)` for steps whose failure is an expected
  outcome. The block reports its result on an `Attempt` (`.failed`,
  `.reason`) instead of raising, so callers declare that a step may fail
  rather than wrapping manager calls in `try`/`except`, and the log says a
  failure was handled instead of showing what looks like a fatal error.


### Changed
* Hardened destructive and privileged shared-machine lifecycle paths. Caller
  authorization now uses kernel UID/GID plus passwd identity; access disable
  and remove serialize policy checks with verified guest revocation; reconcile
  rejects silent key or guest-account rotation; persistent mount approval is
  bound to held filesystem objects; detach retains a resumable `detaching`
  record until host/guest exposure is gone; and VM deletion uses a durable
  phase journal with strict, verified storage removal. Canonical 0.6 runtime
  paths no longer synthesize pre-0.6 contexts.
* Quarantined compatibility for released pre-0.6 installations under the
  explicit `aivm.legacy.pre_0_6_0` namespace. Migration planning/execution,
  legacy context materialization, store selection and paths, schema upgrades,
  old firewall cleanup, and historical virtiofsd-wrapper recognition now live
  behind that versioned boundary. Mixed parser/render/store surfaces carry a
  searchable no-op compatibility marker, making the eventual removal scope
  explicit. Tests and released fixtures for the same support window live under
  `tests/legacy/pre_0_6_0`, so retiring compatibility removes one production
  subtree and one matching test subtree.
* Added the inactive machine-store filesystem foundation for the shared-host
  architecture. AIVM now has an injectable `/var/lib/aivm` layout, explicit
  `root:aivm`-style directory and file modes, metadata-preserving atomic
  replacement, group-readable split-transaction recovery, a centralized store
  lock, deterministic network/VM lock ordering, and a lock-spanning
  `update_store` mutation primitive. Unit tests exercise real process-level
  contention and interrupted recovery without changing the default per-user
  persistence path.
* Completed the stage 0/1 prerequisites for the shared-machine migration.
  Tests now isolate all implicit HOME/XDG paths, provide Alice/Bob fixtures and
  frozen released-store migration documents, and exercise a captured
  two-principal session path from store loading through attachment resolution.
  The service layer now exposes canonical `ResolvedVMContext` loaders and
  `PreparedSession` retains that selected context through SSH and VS Code
  entry points instead of reconstructing caller identity later.
* Removed the runtime `ubelt` dependency. AIVM now owns the small XDG path
  resolver it needs and calls Pygments directly when optional terminal syntax
  highlighting is available. The replacement modules record the historical
  ubelt symbols they replace and explicitly note that their implementations
  are new rather than copied source.
* Began the shared-machine architecture refactor by introducing explicit
  runtime scopes for machine state, VM principals, and per-user access
  profiles. The existing on-disk schema remains compatible, but post-creation
  guest operations now resolve a `ResolvedVMContext` instead of treating
  `vm.user` and SSH identity paths as intrinsic VM properties. SSH, guest
  provisioning, status probes, credentials, attachment reconciliation,
  persistent replay transport, shared-root operations, cache maintenance, and
  fdguard management all pass through this boundary. Config editing,
  detection, and cloud-init intentionally remain on the legacy schema until
  the machine-global store and principal enrollment work lands.
* A command that changes state now requires confirmation because it is a
  write, not because it needs sudo or happens to be a `virsh` command. The
  previous rule guarded `virsh undefine --remove-all-storage` only by the
  coincidence that it shares a binary with `setvcpus`, while an unprivileged
  command doing the same damage by another route was never guarded, and
  `role='modify'` gated nothing anywhere. `CommandSpec` gains an `ownership`
  field defaulting to `user`; `ownership='tool'` is a per-call-site exemption
  for aivm's own regenerable bookkeeping, so forgetting to mark a bookkeeping
  write costs a prompt rather than costing the user their consent. 53 call
  sites were classified against `docs/planning/command-approval-audit.md`.
* An unknown VM or network name now suggests the likely intended name and
  lists what the store actually defines, instead of only reporting the miss.
  `aivm config edit aivm-2404` on a host whose store has no such VM said only
  `VM not found in config: aivm-2404`, which cannot distinguish a typo from a
  VM that lives on a different machine. Suggestions use containment before
  edit distance, so a name that is a prefix of a longer one is caught while a
  uniformly-named store does not manufacture a confident wrong guess. The
  lookups are centralized in `require_vm` / `require_network`, so all seven
  raise sites report identically.
* Command previews no longer guess which arguments to hide. A call site that
  passes a large payload marks it `Elided(value, label)` and the log prints
  that label; everything else prints verbatim, so the line stays the command
  the user could have typed. The previous rules inferred from an argument's
  shape and position -- `bash -c` tails became `<shell script omitted>`, ssh
  tails `<remote command omitted>` -- which stated as fact something the
  renderer could not know, and silently truncated any other long argument at
  57 characters. An unmarked argument past `PREVIEW_ARG_MAX_LEN` now says only
  that it is too long and asks to be marked, naming the work rather than
  hiding it. Marked so far: the fdguard guest scripts, the shared-root bind
  repair script, the libvirt group adoption program, and cloud-init user-data.
* `RUN:` lines render through the same preview, with the literal command kept
  at `DEBUG` in the same run. `aivm vm update` previously emitted several
  kilobytes of base64 on one line when installing the virtiofs fd guard.
  Anything left out of a line is now announced beneath it rather than only
  marked inline, at `WARNING` when the payload is unmarked, since a quietly
  shortened command is indistinguishable from a faithful one.
* Command log visibility now announces every command that changed state or
  actually escalated, and holds only unprivileged reads for `--verbose 2`.
  Previously a state-changing command was visible only when it happened to
  pass `check=True`, while seven read-only libvirt probes were hidden purely
  because they needed no sudo -- including the `virsh dominfo` that reports
  what a VM actually has. Escalation is always called out even for a read,
  because merely invoking `sudo` on the command line has the potential to
  perform an unbounded privileged operation whatever the program is; see the
  policy note in `CLAUDE.md` and :doc:`privilege-modes`. Quiet is declared
  rather than inferred: a command is demoted only where a call site says
  `role='read'` or runs inside a read intent *and* no `sudo` prefix was
  applied, and an unclassified command defaults to `modify` and stays loud.
* `aivm vm update` groups its planning probes under one read intent. The
  `dominfo`, `domstate`, `dumpxml`, `domblkinfo`, and `qemu-img` probes were
  ungrouped, so each was classified as a state change and prompted separately
  under a header that called a read-only probe a hypervisor mutation.
* `aivm vm creds add` no longer requires the GitHub CLI. Registering a deploy
  key is automation, not a prerequisite: only `ssh` and `ssh-keygen` are
  required, and a missing, outdated, or signed-out `gh` routes into the same
  handoff used when the provider refuses.
* The credential feature no longer sits on the shared CLI option path.
  `cli._common` has no credential imports; it publishes which config store is
  active and `credentials.policy` resolves its own setting from it. VM
  lifecycle code reaches the feature only through `credentials.guards`. The
  audit boundary is documented in `aivm/credentials/__init__.py` and enforced
  by `tests/test_credentials_boundary.py`.
* `aivm vm creds add` now takes `--access read|write` (default `read`) instead
  of the `--write` flag, matching the `--access` option already used by
  `vm attach` and `vm code` and the `read`/`write` values already reported by
  `creds list` and `creds status`. `ro` and `rw` are accepted as aliases.
  `--write` is gone rather than deprecated because it was never released.
* Credential storage directory mode concerns now follow
  ``behavior.credential_directory_permission_policy``: ``warn`` by default,
  ``error`` for strict enforcement, or ``ignore``. The policy covers the AIVM
  application-data root, VM data directory, credential parent, and credential
  leaf directory. Ownership, symlink, file-type, and key-file permission
  checks remain strict failures in every policy mode.


### Fixed
* Fixed a guest starting without its sandbox firewall, silently. The managed
  nftables table lives only in the live kernel ruleset, so a host reboot removes
  it while the VM definition survives, and only *creation* ever installed it --
  the first `aivm vm up` after a reboot booted an unprotected guest and said
  nothing. Starting or restarting a VM now verifies the table first (skip with
  `--no-ensure_firewall`), sharing one decision with the attached-session
  reconcile so the two paths cannot drift.
* Fixed a failed enrollment attempt durably weakening an access identity that
  already had one. `vm access reconcile` recorded `error` whenever the guest
  helper or the personal-key probe failed, but ssh answers the same status for
  an unreachable guest and a rejected key, so a transient failure retired the
  sole active identity from last-access accounting -- a later `access
  disable`/`remove` stopped demanding `--allow_last_access` -- and locked its
  owner out of ordinary commands until some later attempt happened to succeed.
  The persisted state now records the last known grant, which only an
  affirmative revocation lowers; an identity that never held one still records
  the failure.
* Fixed a shared machine store holding several VMs having no way in for a new
  user. `aivm config init` gained `--vm NAME`, and the ambiguity error names it
  instead of `aivm vm access reconcile --vm NAME`, which cannot run before
  `config init` has created the caller's profile SSH key.
* Completed the `LC_ALL=C` pin over the virsh probes whose output decides
  behavior. VM start/resume, live-versus-config virtiofs attach and detach, the
  non-sudo running probe, update planning, drift, discovery, IP discovery, and
  the status probes all match English state names, field labels, or error text;
  on a localized host they previously read an ordinary running VM as an
  unexpected state, or attached a share config-only so it stayed missing until
  the next boot. Every such probe now goes through `runtime.pin_locale`, whose
  argv-level pin also survives the sudo retries that an `env=` override does
  not.
* Hardened destructive recovery against three fail-open/data-loss paths. VM
  directory cleanup now refuses to run when mount enumeration fails; resumed
  deletion recaptures the live libvirt disk inventory immediately before
  `undefine --remove-all-storage` and stops if it differs from the journal;
  and migration rollback now treats released stores and persistent sources as
  evidence-only inputs. Rollback preflights every migration-owned target and
  restores it only when its current digest still matches the exact state
  produced by migration, preserving concurrent or operator edits for manual
  recovery instead of overwriting them.
* Fixed persistent host-bind removal on real Linux hosts. The replay helper no
  longer tries to unmount through an open descriptor for the mountpoint itself,
  which made `umount` report `EBUSY`. It closes that child descriptor, resolves
  the root-owned token through the held export-root descriptor, and falls back
  to a lazy detach only when an active reference keeps the normal unmount busy.
  Running-guest detach now removes the guest bind before pruning the host bind.
* Fixed persistent host replay pruning on real Linux hosts. The export root is
  intentionally held with `O_PATH` to pin the approved directory, but Python
  cannot enumerate an `O_PATH` descriptor directly. Stale-token discovery now
  reopens that same pinned object through `/proc/self/fd` instead of failing
  with `EBADF` or falling back to the mutable original pathname.
* Fixed two recovery holes in the new destructive lifecycle machinery. A
  persistent attachment left in `detaching` state can now rebuild an approved
  disabled replay manifest after its per-VM replay artifacts were removed, so
  retry can prove stale host binds are pruned before deleting the final record.
  VM creation/start paths now refuse unfinished deletion journals, while a
  completed or superseded journal is replaced before deleting a recreated VM
  with the same name. Enrollment is serialized with access disable/remove for
  the full guest transaction, and the shared-host policy is reported as
  `kernel-identity` rather than implying blanket trust of local users.
* Reading a failed command handle no longer executes an unrelated queued
  command. A raise skipped the bookkeeping that resolves the handle, so it
  stayed pending; asking for its result again flushed the queue and ran
  whatever was waiting there -- including state-changing commands -- before
  dying on an assertion that discarded the original failure. Handles now own
  a terminal outcome (`succeeded` / `failed` / `not-executed`) and answer from
  it: a success replays, a failure re-raises the original exception, and a
  command abandoned with its plan raises `CommandNotExecutedError`. Reading a
  resolved handle executes nothing, and `flush_through` refuses to substitute
  some other pending command for the one it was asked about.
* An explicit approval refusal is no longer swallowed as provider bureaucracy.
  Declining "publish this deploy key" raised a bare `AIVMError`, which the
  credential flow's `attempt(catch=AIVMError)` treated as the provider being
  uncooperative -- so saying no still generated the keypair, installed the
  private half in the VM, and printed a handoff telling the user to give the
  public half to an administrator. Refusals now raise typed
  `CommandControlError` subclasses (`UserDeclinedError`,
  `ApprovalUnavailableError`, `CommandNotExecutedError`, and `SudoRequiredError`),
  which `attempt()` re-raises whatever `catch` says, and which broad handlers
  around command-manager calls re-raise explicitly. Provider bureaucracy still
  produces the handoff; a non-interactive run with no `--yes` now stops rather
  than inferring approval from silence.
* A run that could not reach the provider no longer erases the evidence needed
  to revoke a live deploy key. Re-running `creds add` after a token expired
  cleared `provider_key_id` and set `provider_managed = false`, after which
  `creds revoke` permanently refused to delete a key that still existed. A
  recorded key id now survives transient authentication, permission, policy,
  or transport failures; only a verified deletion clears it.
* Self-managed GitLab hosts are recognized without `--provider`. A host named
  `gitlab.<domain>` was resolved to GitHub, which stored a
  `github-deploy-key` for a GitLab project, gated it on `gh`, and named the
  wrong forge in the administrator handoff. The provider decides which API is
  called and is recorded permanently in the credential's `kind`, so guessing
  it is not cosmetic. `--provider` still overrides the inference.
* A nested namespace is rejected on `github.com` rather than silently
  reinterpreted. GitHub has no subgroups, so `github.com/a/b/c` parsed as
  owner `a/b` and recorded a credential naming a repository that cannot exist.
* The GitLab API token is no longer sent over an unencrypted transport. It
  rides in a `PRIVATE-TOKEN` request header on every call, and an explicit
  `GITLAB_API_URL` could downgrade the endpoint to plaintext HTTP. Non-loopback
  endpoints must now be `https`.
* A GitLab token is only valid on the server that issued it, so a host-scoped
  `GITLAB_TOKEN_<HOST>` now takes precedence over the generic `GITLAB_TOKEN`.
  Without one, naming a host was enough to send it a token minted elsewhere.
  The generic variable still serves any host with no scoped token, and setup
  names whichever variables actually apply to the host being checked.
* `ProviderRejectedError` and `ProviderPermissionError` moved to
  `credentials/errors.py`. The GitLab dispatcher had defined a second class of
  the same name, so `except ProviderRejectedError` caught different things
  depending on which module the caller imported.
* A command that raised was never removed from its queue, so the next flush --
  triggered by an unrelated later command -- re-ran it and re-raised its
  failure there. Any caller that caught a `CommandError` was exposed; it
  surfaced as `aivm vm creds add` dying inside an SSH probe that reported a
  `gh` error it never issued. Both queues now mark a command attempted before
  executing it.

## Version 0.5.0 - Released 2026-07-18

### Added
* Guest-side virtiofs fd guard (`aivm vm fdguard`, on by default via the new
  `virtiofs.fd_guard`, `virtiofs.fd_guard_threshold`, and
  `virtiofs.fd_guard_interval_sec` config knobs). Root cause work on the
  long-lived virtiofs EMFILE failure identified that (a) host `virtiofsd`
  holds one `O_PATH` fd per guest-cached inode and only releases it on guest
  inode eviction, and (b) the guest's stock nightly `plocate` updatedb sweep
  walked every attached inode because Ubuntu's default `PRUNEFS` lacks
  `virtiofs`, deterministically saturating the ~1M host fd ceiling. The guard
  is a guest systemd timer that idempotently prunes virtiofs from
  `/etc/updatedb.conf` and flushes guest dentry/inode caches when the
  `fuse_inode` slab count crosses a watermark (default 500k), releasing the
  host-side descriptors before EMFILE. New VMs install it via cloud-init;
  `aivm vm fdguard --action install` retrofits existing VMs and replaces
  host-side periodic `aivm vm flush_caches` jobs. See
  `docs/source/virtiofs.rst`.
* `aivm vm update` now reconciles the virtiofs fd guard against config like
  any other drift: while the VM is running and reachable it probes the guest
  (install state, timer enablement, sha256 of each managed guard file),
  plans an install/refresh when `virtiofs.fd_guard = true` and the guest is
  missing/stale (e.g. threshold changed or aivm's embedded guard script was
  updated), and plans an uninstall when the knob is disabled. Probe failures
  (VM down, SSH unreachable) become diagnostics notes rather than errors, and
  guard reconciliation never requires a restart.
* Privilege-aware operation. A new `behavior.privilege_mode` config knob
  controls when aivm invokes sudo: `as-needed` or `always`, defaulting to
  `as-needed`. The default probes what already works without sudo (libvirt
  group membership for `qemu:///system`, user-writable image trees) and
  escalates only where required; `always` escalates every privileged-capable
  operation. Unknown values, including the experimental `never` value, are
  rejected rather than silently changing the privilege policy. A global
  no-sudo guarantee is not advertised because managed nftables and new host
  bind mounts still require root on the supported runtime.

  Enforcement keys on the command actually being run, never on the feature
  requesting it: a `persistent` attachment needs `mount --bind` only when
  the bind is missing, so reconciling an established attachment issues no
  privileged command and is refused in no mode. Likewise the sudo decision
  for each command is made against the specific path it touches, so on a
  user-owned `paths.base_dir` the bind-mount export directories are created,
  inspected, and removed without privileges; establishing a shared-root
  attachment drops from four privileged commands to one (`mount --bind`).

  State-changing hypervisor commands (`virsh`/`virt-install` with
  role=modify) keep their interactive approval prompt even when they run
  without sudo, so libvirt-group access does not silently drop the
  confirmation contract for destructive operations.
* `aivm host permissions check` reports host permission readiness (libvirt group, live
  libvirt access without sudo, user-writable VM storage, libvirt-qemu
  traversal ACLs, firewall compatibility) and `aivm host permissions setup`
  establishes the host-side prerequisites, using sudo at most once (libvirt
  group membership). Setup changes no configuration: establishing a
  capability and choosing a policy are separate acts, so `privilege_mode`
  and `firewall.enabled` remain the operator's to set. `--persist` opts in
  to writing the single value the host work depends on,
  `defaults.paths.base_dir`.

### Changed
* Attaching directories now has mirrors that resolve to exact path matches on the guest and paths relative to root.
* Added a `persistent` attachment mode that uses its own `persistent-root` virtiofs export, persists desired guest-visible bind mounts as declarations, and replays them from a guest systemd helper instead of reconstructing every attachment on each `aivm code .` / `aivm ssh .` run. New folder attachments now default to this mode when `--mode` is omitted.
* Refreshed README and Sphinx docs to describe the current attachment-first workflow, known long-lived virtiofs file-descriptor growth, and related alternatives (`matchlock`, `jai`).
* Ported command-line configuration declarations to `kwconf` and annotated CLI schema fields so parsing/documentation can use bool/int/list types and closed-value hints.
* New implicit VM names are host-qualified by default (for example `aivm-2404-workstation`) and that same canonical name is used for the VM, guest hostname, and generated SSH alias. Existing explicit config values are not migrated.

### Removed
* Removed the flaky settings-sync feature for now: `aivm vm sync_settings`, `aivm code --sync_settings`, `--sync_paths`, and the `[sync]` config section are no longer supported.

### Fixed
* `aivm vm flush_caches` now quotes the guest script into a single remote
  `sh -c` argument. Previously the remote login shell executed each line
  independently, so `set -eu` never applied and a failed drop_caches write
  (e.g. missing guest passwordless sudo) still exited 0 and was reported as
  success.
* Attaching directories now uses consistent guest locations between different attach modes
* Read-only access is now documented and wired through the new persistent attachment replay path.
* Tightened local annotations in firewall, VM update rendering, and persistent attachment transport helpers so the package is clean for the reported mypy diagnostics.
* Tightened dynamic test helper annotations so `ty check tests` can type-check replay namespaces, fake subprocess hooks, and legacy boolean tool-spec cases.


## [Version 0.4.0] - Released 2026-03-27

### Added
- New `CommandManager` module (`aivm/commands.py`) centralizing all subprocess execution with intent-based approval workflows, command plans, and role annotations (read vs modify).
- VM configuration drift detection (`aivm/vm/drift.py`) with `DriftReport` and `DriftItem` dataclasses covering hardware (CPU/RAM) and share-mapping mismatches.
- Status command now reports whether the current working directory is shared with a VM and flags any detected VM configuration drift.
- Formal attachment model with `AttachmentMode` (shared, shared-root, git), `AttachmentAccess` (rw, ro), and `ResolvedAttachment` dataclasses in `aivm/vm/share.py`.
- Read-only share access mode for folder attachments.
- Directory share status display in `aivm status` output.
- Grouped command approval: related commands are batched into plans with unified previews before execution.
- SSH bootstrap prompting improvements.

### Changed
- All subprocess calls across lifecycle, firewall, host, and network modules now route through `CommandManager` instead of the previous ad-hoc `run_cmd` utility.
- Operations declare explicit intent contexts describing *why* they are happening, improving logs and approval prompts.
- Status and drift probes return tri-state outcomes (True/False/None) to gracefully handle permission or query errors.
- Firewall and network setup operations now show clear intent in command previews.
- Better error classification for apt lock conflicts, missing UEFI firmware, and memory allocation failures.
- Python target version updated from 3.8 to 3.11 in ruff configuration.
- Added mypy configuration section in `pyproject.toml`.
- Bumped project version metadata to `0.4.0`.

### Removed
- Removed legacy `run_cmd`, `CmdResult`, and sudo intent arming from `aivm/util.py`; all command execution now lives in `CommandManager`.

### Fixed
- Fixed mounting issues and improved virtiofs tag alignment across lifecycle operations.
- Fixed auto-approval logic for read-only sudo commands.
- Various type annotation improvements and test fixes.

## [Version 0.3.0] - Released 2026-03-27

### Added
- Added a Git-backed attachment mode that keeps a guest-local repo instead of creating a writable virtiofs share.
- Host repos can now register a Git remote that targets the guest working repo over the managed VM SSH alias.

### Changed
- Folder-oriented `attach` / `code` / `ssh` flows now persist and honor per-attachment mode (`shared` or `git`).
- Bumped project version metadata to `0.3.0`.

### Notes
- Git-backed attachments currently seed committed repository state only; uncommitted host worktree changes are not copied into the guest clone.
- Git-backed attachments currently sync committed branch state; uncommitted host worktree changes are not pushed into the guest repo.

## [Version 0.2.0] - Released 2026-03-27

### Added
- New CLI package and commands: `aivm.cli` with subcommands for `config`, `firewall`, `help`, `host`, `main`, `net`, and `vm`.
- New runtime and state modules: `aivm/runtime.py`, `aivm/status.py`, `aivm/results.py`, and `aivm/store.py`.
- New `aivm/errors.py` and `aivm/resource_checks.py` helpers.
- New `aivm/vm` package with `lifecycle`, `share` and `sync` modules.
- Added many tests covering CLI, config, detect, firewall, host, net, resource checks, status/runtime, store, util and VM helpers.
- Added `AGENTS.md` developer guidance and several developer journal entries.

### Changed
- Major refactor of CLI into a package; removed single-file `aivm/cli.py` in favor of modular commands.
- Refactored submodules and internal structure to improve testability and separation of concerns.
- Consolidated configuration: moved from per-VM config files to a single user-level configuration (reducing per-VM files written under `configs`).
- Improved global configuration handling and color/logging configuration (`loguru` defaults and color config).
- Documentation updates: updated `README.rst` and docs configuration.
- Bumped project version and updated `pyproject.toml` for the 0.2.0 release candidate.

### Fixed
- Fixes to VM creation/management flows and related tests.
- SSH permission and prompt fixes.
- Fixed issues with outdated MAC address handling.
- Various test and lint fixes (formatting, import fixes) to stabilize the test suite.

### Removed
- Removed legacy `aivm/registry.py` and the old `aivm/vm.py` single-file VM implementation.
- Removed `README.md` in favor of the reworked `README.rst`.

### Notes
- Added ability to open firewall ports via CLI.
- UX and provisioning improvements (avoid sudo where possible, better prompts).


## [Version 0.1.0] - 2026-02-25

### Added
- Project scaffold and initial CLI: single-file `aivm/cli.py` providing basic VM lifecycle and host utilities.
- Core modules included: `aivm/config.py`, `aivm/detect.py`, `aivm/firewall.py`, `aivm/host.py`, `aivm/net.py`, `aivm/vm.py`, `aivm/util.py`, and `aivm/registry.py`.
- Packaging and docs: `pyproject.toml`, `requirements.txt`, `README.md` and `README.rst`.
- Initial tests and CI helpers: minimal tests (dry-run/import) under `tests/` and basic CI/workflow files.
- Minimal, experimental release focused on local libvirt/KVM Ubuntu 24.04 VM management; intended as a starting scaffold for subsequent refactors.

### Experimental P4a managed-VM identity integration (2026-10-12)

- Add pure managed-VM certificate subject binding over machine-store, owner,
  guest account and system-libvirt domain UUID; freeze cross-language vectors.
- Add a forced-bootstrap `identity-csr` operation that generates a guest-owned
  CSR as the non-root account and does not return private keys.
- Add explicit `aivm vm identity_enroll` and certificate-bound-only SSH
  launch with separate isolated issuer/bridge processes and existing broker
  enforcement; no change to ordinary VM access or credential defaults.
- Require explicit upgrade of existing guests' forced bootstrap helper;
  preserve the lack of vTPM attestation, OAuth and Rust proofs as documented
  limitations.
