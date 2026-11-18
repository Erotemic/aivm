# AIVM reference and operational contracts

This directory contains implementation-facing behavior and operational
contracts, rather than future design proposals. The larger system model is in
[architecture](../architecture/README.md); unfinished proposals are tracked in
[planning](../planning/README.md).

- [Machine-store filesystem contract](machine-store-filesystem-contract.md)
- [Personal machine-store decision and rationale](personal-machine-store.md)
- [Machine/profile store contract](machine-profile-store-contract.md)
- [Config initialization and join](config-init-create-or-join.md)
- [Released-store migration behavior](released-store-migration-plan.md)
- [Operational lifecycle](operational-lifecycle.md)
- [Pre-0.6 compatibility boundary](pre-0.6-compatibility-boundary.md)

The [AIVM / aivm-secrets integration boundary](aivm-secrets-repository-boundary.md)
is maintained here because it governs **AIVM**. AIVM's forward-looking
[optional integration and compatibility plan](../planning/optional-secrets-integration.md)
remains in planning. The broker's kernel,
assumptions, issuer API, and operational policy now live in ``../aivm-secrets``;
see the [extraction record](../history/2026-11-secrets-document-extraction.md).
