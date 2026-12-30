"""What a VM rename needs to know about repository credentials.

This is the only credential module that ``vm.rename`` may import. It contacts
no provider and no guest: credential ids outlive the VM name, so a rename only
relocates the caller's own host-side key directories.
"""

from __future__ import annotations

from pathlib import Path

from ..config_store.models import (
    AgentCredentialEntry,
    CredentialEntry,
    Store,
)
from .agent import stop_agent
from .agent_store import agent_scope_dir
from .keys import host_vm_data_dir


def credential_key_dirs(
    vm_name: str, principal_id: str
) -> tuple[tuple[Path, str], ...]:
    """Return the caller's per-VM directories holding keys, with labels."""
    return (
        (host_vm_data_dir(vm_name), 'per-user VM data and deploy keys'),
        (agent_scope_dir(vm_name, principal_id), 'ssh-agent deploy keys'),
    )


def credentials_owned_by_others(
    reg: Store, vm_name: str, principal_id: str
) -> list[str]:
    """Describe credentials whose keys are in another user's account."""
    entries: list[CredentialEntry | AgentCredentialEntry] = [
        *reg.credentials,
        *reg.agent_credentials,
    ]
    return [
        f'{item.provider_host}/{item.owner}/{item.repository} ({item.id})'
        for item in entries
        if item.vm_name == vm_name
        and item.principal_id
        and item.principal_id != principal_id
    ]


__all__ = [
    'credential_key_dirs',
    'credentials_owned_by_others',
    'stop_agent',
]
