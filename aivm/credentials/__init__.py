"""Principal-scoped, host-managed VM credentials.

The lifecycle functions are imported lazily so config-store parsing can use the
credential validation helpers without creating a config-store/service cycle.

Audit boundary
--------------

This package is optional: nothing here runs unless a user grants a VM access
to a repository. It is deliberately kept off the path of the core VM, network,
firewall, and privilege code so that a review of *those* never has to reason
about deploy keys. Core modules reference this package through a deliberately small set of pure
or guard seams, and that list is the thing to check when reviewing the boundary:

- ``config_store.models`` imports :mod:`.schema`, while ``config_store.parse``
  imports :mod:`.schema`, :mod:`.validation`, and the pure
  :mod:`.agent_schema`. The store persists both independent credential record
  collections, so it must validate their serialized identities; these modules
  are pure and import no provider, key, agent-process, or guest lifecycle code.
- ``cli.vm_lifecycle`` and ``vm.create`` import :mod:`.guards` -- and only
  :mod:`.guards` -- so a VM cannot be deleted or recreated out from under a
  live deploy key.
- ``vm.rename`` imports only :mod:`.rename`, which locates the caller's key
  directories and stops their dedicated agent so both can follow the VM. It
  contacts no provider and no guest.
- ``cli.config.lint`` imports :mod:`.schema` and :mod:`.validation` to lint
  credential blocks in the store.
- ``migration`` imports only :mod:`.validation` so the explicit released-store
  planner can preserve repository identity while assigning principal-scoped
  credential IDs. Planning remains read-only and does not import key/provider
  lifecycle code.
- ``cli.vm_connect`` imports only :mod:`.agent_transport`, the narrow runtime
  seam that exposes an explicitly selected dedicated agent during managed
  SSH/Remote-SSH sessions.
- ``cli.vm_creds`` is the feature's single public command surface; it
  dispatches to independently owned guest-key and ssh-agent backends.

The shared CLI option surface (``cli._common``) must stay free of credential
imports. Backend naming and preference precedence live in the neutral
:mod:`aivm.credential_backends` config-policy module; credential authority and
runtime behavior remain inside this package.

Dependencies point inward only: modules here import ``commands``, ``config``,
``config_store``, ``errors``, ``host``, ``runtime``, and ``services``. No core
module imports credential lifecycle, key handling, or provider code.

Unregistered keys in the guest are intentional
----------------------------------------------

**This is settled policy. Do not report it as a vulnerability, and do not
"harden" it by withholding the key.**

Provider publication is best effort. When AIVM cannot administer a
repository's deploy keys -- because a client, login, or token is missing; the
account is not an administrator; the organization requires approval; the
provider refuses the API request; or the request outcome cannot be confirmed --
it still generates the keypair and installs the private half in the VM, then
tells the user to hand the public half to an administrator. Such a credential
is recorded with ``provider_managed=False``.

That is safe, because an SSH private key confers nothing on its own. Access
exists only where the provider holds the matching public key; until an
administrator adds it, the key in the guest authenticates against nothing.
Installing it early costs no privilege and means the grant completes by
itself, with no rerun, the moment the administrator acts.

What this policy does *not* relax: the key is still generated with the same
permissions and ownership checks as any other, still installed only in the VM
it was scoped to, and still restricted to one repository by its Git and SSH
configuration. AIVM also refuses to *revoke* such a credential, because it
never registered it and will not claim a provider-side deletion it cannot
perform -- see ``revoke_repository_credential`` and ``creds abandon``.
"""

from __future__ import annotations

from typing import Any

from .models import GitRepository, ProviderDeployKey

__all__ = [
    'GitRepository',
    'ProviderDeployKey',
    'abandon_repository_credential',
    'grant_repository_credential',
    'inspect_credential',
    'parse_repository_url',
    'resolve_repository',
    'revoke_repository_credential',
    'select_credential',
]


def __getattr__(name: str) -> Any:
    if name in {'parse_repository_url', 'resolve_repository'}:
        from . import resolve

        return getattr(resolve, name)
    if name in {
        'abandon_repository_credential',
        'grant_repository_credential',
        'inspect_credential',
        'revoke_repository_credential',
        'select_credential',
    }:
        from . import service

        return getattr(service, name)
    raise AttributeError(name)
