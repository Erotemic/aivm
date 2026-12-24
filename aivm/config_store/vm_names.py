"""Read a hand-edited VM name as a request to rename the VM.

A split VM fragment states its VM's name three times: the filename, the
record's ``name``, and ``[vms.vm] name``. AIVM always writes them in
agreement, so a disagreement means someone edited one. The filename is not
part of the text being edited, which makes it the record of the old name.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ..errors import AIVMError

_NAME_LINE = re.compile(r"""^(\s*name\s*=\s*)("[^"]*"|'[^']*')""")
_HEADER_LINE = re.compile(r'^\s*(\[\[?[^\]]+\]\]?)')


@dataclass(frozen=True)
class VMRenameRequest:
    """A VM fragment whose name was edited from ``old`` to ``new``."""

    path: Path
    old: str
    new: str
    # The record's own ``name`` is what the store loads by. While it is
    # unchanged the store still describes the existing VM.
    record_changed: bool
    # Both names were changed alike and nothing else shows that AIVM wrote the
    # file. A hand-made fragment looks the same, so confirm that ``old`` is a
    # VM before acting.
    ambiguous: bool

    def __str__(self) -> str:
        return (
            f'VM {self.old!r} has been given the name {self.new!r} here, but '
            'has not been renamed. Run `aivm vm update` to rename it, or put '
            f'{self.old!r} back.'
        )


def fragment_stem(name: str) -> str:
    """Return a conservative filename stem for a config fragment."""
    return re.sub(r'[^A-Za-z0-9_.-]+', '_', name.strip()).strip('._')


def vm_rename_request(path: Path, text: str) -> VMRenameRequest | None:
    """Return the rename a VM fragment's text asks for, if any."""
    vms = tomllib.loads(text).get('vms', [])
    if not isinstance(vms, list) or len(vms) != 1:
        return None
    record = vms[0]
    if not isinstance(record, dict):
        return None
    name = str(record.get('name', '')).strip()
    section = record.get('vm')
    inner = section.get('name') if isinstance(section, dict) else None
    inner = str(inner or name).strip()
    if not name:
        return None
    if fragment_stem(name) == path.stem:
        if inner == name:
            return None
        return VMRenameRequest(path, name, inner, False, False)
    # Only AIVM writes these, and it always names the file after the VM.
    managed = any(
        record.get(key)
        for key in ('principals', 'credentials', 'agent_credentials')
    )
    return VMRenameRequest(
        path, path.stem, name, True, inner == name and not managed
    )


def with_vm_name(path: Path, text: str, name: str) -> str:
    """Return fragment text with both name fields set to ``name``."""
    lines = text.splitlines(keepends=True)
    header = ''
    for idx, line in enumerate(lines):
        match = _HEADER_LINE.match(line)
        if match:
            header = re.sub(r'\s', '', match.group(1))
        elif header in {'[[vms]]', '[vms.vm]'}:
            lines[idx] = _NAME_LINE.sub(
                lambda found: f'{found.group(1)}"{name}"', line
            )
    result = ''.join(lines)
    record = tomllib.loads(result)['vms'][0]
    if record.get('name') != name or vm_rename_request(path, result):
        raise AIVMError(
            f'Could not restore the name {name!r} in {path}. Edit it by hand.'
        )
    return result
