"""Validation for persisted and generated VM credential identities."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Container

from .models import GitRepository

_CREDENTIAL_ID_RE = re.compile(r'^git-[0-9a-f]{12}$')
_HOST_RE = re.compile(r'^[A-Za-z0-9.-]+$')
_REPO_PART_RE = re.compile(r'^[A-Za-z0-9_.-]+$')
_FINGERPRINT_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]+$')


class CredentialValidationError(ValueError):
    """Raised when credential metadata is unsafe or internally inconsistent."""


def _reject_control_characters(field: str, value: str) -> None:
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise CredentialValidationError(
            f'Credential field {field!r} may not contain control characters.'
        )


def credential_id(
    vm_name: str, canonical_repo: str, principal_id: str = ''
) -> str:
    """Return the id to give a new principal/repository grant.

    This only seeds the id. Once recorded it is opaque: renaming the VM keeps
    it, so nothing may recompute it to find or check an existing record.

    Legacy records omit ``principal_id`` and retain the released VM/repository
    digest. Machine-store records include the persisted principal so two users
    may hold independent deploy keys for the same repository.
    """
    principal = str(principal_id or '').strip()
    if principal:
        payload = f'{vm_name}\0{principal}\0{canonical_repo}'.encode('utf-8')
    else:
        payload = f'{vm_name}\0{canonical_repo}'.encode('utf-8')
    return 'git-' + hashlib.sha256(payload).hexdigest()[:12]


def validate_credential_id_format(value: str) -> str:
    """Validate a credential id before using it as a path/config component."""
    text = str(value or '')
    _reject_control_characters('id', text)
    if not _CREDENTIAL_ID_RE.fullmatch(text):
        raise CredentialValidationError(
            f'Invalid credential id {text!r}; expected git-[0-9a-f]{{12}}.'
        )
    return text


def unused_credential_id(
    mint: Callable[[str, str, str], str],
    vm_name: str,
    canonical_repo: str,
    principal_id: str,
    taken: Container[str],
) -> str:
    """Mint an id for a new grant that no other record holds.

    A renamed VM keeps its ids, so a later VM given its old name would seed the
    same ones, and with them the same deploy-key title at the provider.
    """
    result = mint(vm_name, canonical_repo, principal_id)
    attempt = 1
    while result in taken:
        attempt += 1
        result = mint(vm_name, canonical_repo, f'{principal_id}#{attempt}')
    return result


def validate_repository_identity(
    provider_host: str,
    owner: str,
    repository: str,
) -> GitRepository:
    """Validate repository components used in SSH and Git configuration."""
    host = validate_provider_host(provider_host)
    owner_text = str(owner or '').strip()
    repo_text = str(repository or '').strip()
    for field, value in (('owner', owner_text), ('repository', repo_text)):
        _reject_control_characters(field, value)
    owner_parts = owner_text.split('/')
    if not owner_parts or not all(
        _REPO_PART_RE.fullmatch(part) for part in owner_parts
    ):
        raise CredentialValidationError(
            f'Unsupported repository owner syntax: {owner!r}'
        )
    if len(owner_parts) > 1 and host == 'github.com':
        # Nested namespaces exist on GitLab, not GitHub. Accepting one here
        # would record a credential naming a repository that cannot exist,
        # and `github.com/a/b/c` would silently become owner `a/b`.
        raise CredentialValidationError(
            f'github.com has no nested namespaces, so {owner_text!r} is not a '
            'repository owner. Use OWNER/REPO, or name the GitLab host.'
        )
    if not _REPO_PART_RE.fullmatch(repo_text):
        raise CredentialValidationError(
            f'Unsupported repository name syntax: {repository!r}'
        )
    return GitRepository(host=host, owner=owner_text, name=repo_text)


def validate_provider_host(provider_host: str) -> str:
    """Validate a forge hostname before passing it to commands or APIs."""
    host = str(provider_host or '').strip().lower()
    _reject_control_characters('provider_host', host)
    if not host or not _HOST_RE.fullmatch(host):
        raise CredentialValidationError(
            f'Unsupported repository host syntax: {provider_host!r}'
        )
    return host


def validate_credential_identity(
    *,
    cred_id: str,
    provider_host: str,
    owner: str,
    repository: str,
) -> GitRepository:
    """Validate the persisted identity of a credential."""
    validate_credential_id_format(cred_id)
    return validate_repository_identity(provider_host, owner, repository)


def validate_metadata_text(field: str, value: str) -> str:
    """Reject control characters in metadata copied to commands or logs."""
    text = str(value or '').strip()
    _reject_control_characters(field, text)
    return text


def validate_provider_key_id(value: str) -> str:
    """Validate an optional provider deploy-key identifier."""
    text = validate_metadata_text('provider_key_id', value)
    if text and not text.isdigit():
        raise CredentialValidationError(
            f'Invalid provider deploy-key id {text!r}; expected decimal digits.'
        )
    return text


def validate_key_fingerprint(value: str) -> str:
    """Validate the stored OpenSSH SHA256 fingerprint spelling."""
    text = validate_metadata_text('key_fingerprint', value)
    if text and not _FINGERPRINT_RE.fullmatch(text):
        raise CredentialValidationError(
            f'Invalid SSH key fingerprint {text!r}.'
        )
    return text
