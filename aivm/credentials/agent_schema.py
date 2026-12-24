"""Pure schema helpers for ssh-agent repository credentials."""

from __future__ import annotations

import hashlib
import re
from typing import Final, Literal

from .models import GitRepository
from .validation import (
    CredentialValidationError,
    validate_repository_identity,
)

AGENT_CREDENTIAL_STATE_PENDING: Final[Literal['pending']] = 'pending'
AGENT_CREDENTIAL_STATE_ACTIVE: Final[Literal['active']] = 'active'
AGENT_CREDENTIAL_STATE_REVOCATION_PENDING: Final[Literal['revocation-pending']] = 'revocation-pending'
VALID_AGENT_CREDENTIAL_STATES = frozenset(
    {
        AGENT_CREDENTIAL_STATE_PENDING,
        AGENT_CREDENTIAL_STATE_ACTIVE,
        AGENT_CREDENTIAL_STATE_REVOCATION_PENDING,
    }
)
_AGENT_CREDENTIAL_ID_RE = re.compile(r'^agent-git-[0-9a-f]{12}$')


def agent_credential_id(
    vm_name: str, canonical_repo: str, principal_id: str = ''
) -> str:
    """Return the disjoint id to give a new ssh-agent grant.

    Opaque once recorded, like :func:`.validation.credential_id`.
    """
    payload = (
        f'{str(vm_name).strip()}\0{str(principal_id).strip()}\0'
        f'{str(canonical_repo).strip()}'
    ).encode('utf-8')
    return 'agent-git-' + hashlib.sha256(payload).hexdigest()[:12]


def validate_agent_credential_id_format(value: str) -> str:
    text = str(value or '').strip()
    if not _AGENT_CREDENTIAL_ID_RE.fullmatch(text):
        raise CredentialValidationError(
            f'Invalid ssh-agent credential id {text!r}; expected '
            'agent-git-[0-9a-f]{12}.'
        )
    return text


def validate_agent_credential_identity(
    *,
    cred_id: str,
    provider_host: str,
    owner: str,
    repository: str,
) -> GitRepository:
    """Validate one ssh-agent credential's stable identity."""
    validate_agent_credential_id_format(cred_id)
    return validate_repository_identity(provider_host, owner, repository)
