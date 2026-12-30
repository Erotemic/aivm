"""Unprivileged, point-in-time observations of saved attachment sources.

These observations explain the inventory; they neither authorize replay nor
certify that a host export or guest mount is present. Never resolve a saved
persistent source through a symlink or replace its recorded identity here.
"""

from __future__ import annotations

import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..config_store import AttachmentEntry
from ..fs_identity import directory_identity
from .resolve import (
    ATTACHMENT_MODE_DIRECT_VIRTIOFS,
    ATTACHMENT_MODE_PERSISTENT,
    ATTACHMENT_MODE_SHARED_ROOT,
)

SourceHealth = Literal[
    'pin-matches', 'identity-changed', 'unpinned', 'directory-present',
    'missing', 'invalid-path', 'unverified', 'not-checked',
]


@dataclass(frozen=True)
class AttachmentSourceObservation:
    """Current host-source observation, not a guest availability check."""

    health: SourceHealth
    detail: str = ''

    def describe(self) -> str:
        text = f'host_source={self.health}'
        if self.detail:
            text += f' ({self.detail})'
        return text


def inspect_attachment_source(att: AttachmentEntry) -> AttachmentSourceObservation:
    """Inspect the saved source as the invoking user, without sudo or writes."""
    if att.state != 'active' or att.mode not in {
        ATTACHMENT_MODE_DIRECT_VIRTIOFS,
        ATTACHMENT_MODE_PERSISTENT,
        ATTACHMENT_MODE_SHARED_ROOT,
    }:
        return AttachmentSourceObservation('not-checked')

    path = Path(att.host_path)
    if not path.is_absolute():
        return AttachmentSourceObservation('invalid-path', 'expected an absolute path')

    persistent = att.mode == ATTACHMENT_MODE_PERSISTENT
    if persistent and (att.source_dev <= 0 or att.source_ino <= 0):
        return AttachmentSourceObservation('unpinned', 'no approved source identity')
    try:
        if persistent:
            current = directory_identity(path)
            if (current.dev, current.ino) != (att.source_dev, att.source_ino):
                return AttachmentSourceObservation(
                    'identity-changed',
                    f'expected dev={att.source_dev} ino={att.source_ino}; '
                    f'found dev={current.dev} ino={current.ino}',
                )
            return AttachmentSourceObservation('pin-matches')
        if not stat.S_ISDIR(path.stat().st_mode):
            return AttachmentSourceObservation('invalid-path', 'not a directory')
        return AttachmentSourceObservation('directory-present')
    except FileNotFoundError:
        return AttachmentSourceObservation('missing', 'saved path not found')
    except (NotADirectoryError, ValueError) as ex:
        # The descriptor walk also rejects symlink components. Do not
        # reinterpret those as missing or silently canonicalize the path.
        return AttachmentSourceObservation('invalid-path', str(ex))
    except OSError as ex:
        # A shared machine may have sources in another principal's private
        # home. Lack of access is not evidence that their mount is broken.
        return AttachmentSourceObservation('unverified', str(ex))
