"""Configuration schema and TOML serialization helpers.

These dataclasses describe user-facing config knobs. ``store.py`` composes them
into the global config registry format.
"""

from __future__ import annotations

import re
import socket
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from loguru import logger as log

from .util import expand

# TODO(design): replace the ad-hoc URL + hash globals here with a network asset
# dataclass/registry that can describe the primary URL, SHA256, mirrors,
# torrent magnet, and IPFS CID for a pinned image artifact.
# Pin a retained release archive rather than a dated daily-build directory.
# Ubuntu garbage-collects old daily directories, while release archives remain
# available and preserve the exact artifact/checksum pairing.
LEGACY_UBUNTU_NOBLE_IMG_URL = (
    'https://cloud-images.ubuntu.com/noble/20260225/'
    'noble-server-cloudimg-amd64.img'
)
DEFAULT_UBUNTU_NOBLE_IMG_URL = (
    'https://cloud-images.ubuntu.com/releases/noble/release-20260225/'
    'ubuntu-24.04-server-cloudimg-amd64.img'
)
DEPRECATED_IMAGE_URL_REPLACEMENTS = {
    LEGACY_UBUNTU_NOBLE_IMG_URL: DEFAULT_UBUNTU_NOBLE_IMG_URL,
}
SUPPORTED_IMAGE_SHA256 = {
    DEFAULT_UBUNTU_NOBLE_IMG_URL: '7aa6d9f5e8a3a55c7445b138d31a73d1187871211b2b7da9da2e1a6cbf169b21',
}

_DEFAULT_VM_NAME_PREFIX = 'aivm-2404-'
_MAX_GUEST_HOSTNAME_LEN = 63


def default_host_label(hostname: str | None = None) -> str:
    """Return the host label used to make default VM names local-host specific.

    The source identity is the host's own short node name, not an FQDN that
    DNS might synthesize later. The returned value is safe for libvirt domain
    names, SSH host aliases, and Linux guest hostnames.
    """
    raw = socket.gethostname() if hostname is None else hostname
    short = str(raw or '').split('.', 1)[0].strip().lower()
    label = re.sub(r'[^a-z0-9-]+', '-', short)
    label = re.sub(r'-+', '-', label).strip('-')
    return label or 'host'


def default_vm_name(hostname: str | None = None) -> str:
    """Return the default canonical VM / guest-host / SSH alias name.

    Existing explicit config values are not migrated. Missing/implicit names use
    this factory, so users relying on the old implicit ``aivm-2404`` default now
    get a host-qualified default such as ``aivm-2404-workstation``.
    """
    label = default_host_label(hostname)
    max_label_len = _MAX_GUEST_HOSTNAME_LEN - len(_DEFAULT_VM_NAME_PREFIX)
    if max_label_len > 0 and len(label) > max_label_len:
        label = label[:max_label_len].rstrip('-') or 'host'
    return f'{_DEFAULT_VM_NAME_PREFIX}{label}'


@dataclass
class NetworkConfig:
    name: str = 'aivm-net'
    bridge: str = 'virbr-aivm'
    subnet_cidr: str = '10.77.0.0/24'
    gateway_ip: str = '10.77.0.1'
    dhcp_start: str = '10.77.0.100'
    dhcp_end: str = '10.77.0.200'


@dataclass
class FirewallConfig:
    enabled: bool = True
    table: str = 'aivm_sandbox'
    block_cidrs: list[str] = field(
        # TODO: document why these are the defaults
        default_factory=lambda: [
            '0.0.0.0/8',
            '10.0.0.0/8',
            '100.64.0.0/10',
            '127.0.0.0/8',
            '169.254.0.0/16',
            '172.16.0.0/12',
            '192.168.0.0/16',
            '224.0.0.0/4',
            '240.0.0.0/4',
        ]
    )
    extra_block_cidrs: list[str] = field(default_factory=list)
    # TODO: rename to allow_any_url_tcp_ports (or better to make it clear
    # these override the block cidrs).
    # Broad escape hatch: these ports are allowed to the host and every
    # otherwise-blocked destination. Prefer allow_tcp_endpoints for narrow
    # destination-specific exceptions.
    allow_tcp_ports: list[int] = field(default_factory=list)
    allow_tcp_endpoints: list[str] = field(default_factory=list)
    allow_udp_ports: list[int] = field(default_factory=list)
    # Emergency-stop state for ``aivm host net wan down``: guests on this
    # network may reach only explicitly allowed host/LAN services. Persisted
    # so a host reboot or a later policy reload cannot quietly restore WAN.
    wan_blocked: bool = False


@dataclass
class ImageConfig:
    ubuntu_img_url: str = DEFAULT_UBUNTU_NOBLE_IMG_URL
    # TODO(design): shift from name-based cache identity toward digest-based
    # identity so content-addressable image fallback paths are first-class.
    cache_name: str = 'noble-base.img'
    redownload: bool = False


@dataclass
class VMConfig:
    name: str = field(default_factory=default_vm_name)
    user: str = 'agent'
    cpus: int = 4
    ram_mb: int = 8192
    disk_gb: int = 40
    # Optional software TPM; state belongs to libvirt, never to a workspace.
    # TODO: this doesn't enumerate what the valid settings for tpm are.
    # Another valid setting is "emulator", so we could do Literal['emulator',
    # 'none'], it would be a good idea to ensure we have a single authority
    # for such configuration settings.
    tpm: str = 'none'
    allow_password_login: bool = True
    password: str = 'agent'
    # IANA timezone name for the guest (e.g. "America/New_York"). Empty
    # means "match the host at cloud-init time"; see
    # aivm.detect.detect_host_timezone. Set explicitly (e.g. "UTC") to
    # pin the guest to a specific timezone regardless of the host's.
    timezone: str = ''
    # Create the guest user with the host invoking-user's numeric UID/GID
    # so files shared via virtiofs have matching ownership on both sides.
    # The host UID is captured at create-time and baked into cloud-init;
    # changing this on an existing VM requires recreation.
    match_host_user_ids: bool = True
    # Maintain a host-side symlink that mirrors the layout of folders
    # shared into the guest, so guest-side absolute paths resolve to the
    # same host-side filesystem location. Off by default for backwards
    # compatibility with existing setups.
    mirror_shared_home_folders: bool = False
    # Backend preference used when `aivm vm creds ... --backend auto` is used.
    # `auto` defers to the caller profile, then the stable package fallback.
    credential_backend: str = 'auto'


@dataclass
class ProvisionConfig:
    enabled: bool = True
    install_docker: bool = True
    packages: list[str] = field(
        default_factory=lambda: [
            'git',
            'jq',
            'ripgrep',
            'fd-find',
            'tmux',
            'htop',
            'unzip',
            'ca-certificates',
            'curl',
        ]
    )


ToolSpec = str | bool


@dataclass
class ToolsConfig:
    """Configuration values for registry-defined guest developer tools.

    The registry owns the set of known tools and their defaults. This object
    stores only explicit overrides plus shared settings, so adding a tool does
    not require another dataclass field. Attribute access such as
    ``cfg.tools.rust`` remains supported and resolves through the registry.
    """

    specs: dict[str, ToolSpec] = field(default_factory=dict, repr=False)
    bin_dir: str = '~/.local/bin'

    def get(self, name: str, default: ToolSpec) -> ToolSpec:
        """Return an explicit tool spec or the registry-provided default."""
        return self.specs.get(name, default)

    def set(self, name: str, value: ToolSpec) -> None:
        """Set one known tool override, rejecting misspelled names."""
        from .vm.guest_tools import GUEST_TOOL_REGISTRY

        definition = GUEST_TOOL_REGISTRY.require(name)
        if value == definition.config_default:
            self.specs.pop(name, None)
        else:
            self.specs[name] = value

    def update(self, values: dict[str, object]) -> None:
        """Load flattened ``[tools]`` values from TOML."""
        from .vm.guest_tools import GuestToolSpecError

        for name, value in values.items():
            if name == 'bin_dir':
                self.bin_dir = str(value or '~/.local/bin')
            else:
                if not isinstance(value, (str, bool)):
                    raise GuestToolSpecError(
                        f'Invalid config value [tools] {name} = {value!r}: '
                        'guest tool specs must be strings or booleans, '
                        f'not {type(value).__name__}'
                    )
                self.set(name, value)

    def as_flat_dict(self) -> dict[str, ToolSpec]:
        """Return the released flat ``[tools]`` TOML representation."""
        from .vm.guest_tools import GUEST_TOOL_REGISTRY

        result = GUEST_TOOL_REGISTRY.config_values(self)
        result['bin_dir'] = self.bin_dir
        return result

    def __getattr__(self, name: str) -> ToolSpec:
        """Preserve ``cfg.tools.<name>`` for registry-defined tools."""
        from .vm.guest_tools import GUEST_TOOL_REGISTRY

        definition = GUEST_TOOL_REGISTRY.get(name)
        if definition is None:
            raise AttributeError(name)
        return self.get(name, definition.config_default)

    def __setattr__(self, name: str, value: object) -> None:
        if name in {'specs', 'bin_dir'} or 'specs' not in self.__dict__:
            object.__setattr__(self, name, value)
            return
        from .vm.guest_tools import GUEST_TOOL_REGISTRY

        if GUEST_TOOL_REGISTRY.get(name) is None:
            raise AttributeError(name)
        if not isinstance(value, (str, bool)):
            raise TypeError(
                f'guest tool {name!r} must be a string or boolean, '
                f'not {type(value).__name__}'
            )
        self.set(name, value)


@dataclass
class PathsConfig:
    base_dir: str = '/var/lib/libvirt/aivm'
    state_dir: str = '~/.cache/aivm'
    ssh_identity_file: str = ''
    ssh_pubkey_path: str = ''


@dataclass
class BehaviorConfig:
    yes_sudo: bool = False
    auto_approve_readonly_sudo: bool = True
    verbose: int = 1
    # When aivm invokes sudo for privileged host operations:
    #   'as-needed' - probe what works without sudo (libvirt group membership,
    #                 user-writable image trees) and escalate only when needed.
    #   'always'    - use sudo for every privileged-capable operation.
    # A global no-sudo mode is intentionally not exposed: managed nftables and
    # new host bind mounts still require root on the supported runtime.
    # See `aivm host permissions check` for what this host still needs.
    privilege_mode: str = 'as-needed'
    # How credential storage reacts when managed directories have broader
    # group/other mode bits than recommended. This policy never weakens
    # ownership, symlink, file-type, or key-file permission checks.
    credential_directory_permission_policy: str = 'warn'


@dataclass
class VirtiofsConfig:
    """Per-VM virtiofs compatibility knobs.

    ``inode_file_handles`` is kept for config-file compatibility with a
    short-lived experimental wrapper strategy. Normal managed-libvirt mode
    intentionally ignores non-empty values for now: AIVM must not silently
    generate host-side executables/scripts and configure libvirt to run them.

    See ``docs/planning/external-virtiofsd.md`` before
    re-enabling any strategy for passing ``--inode-file-handles``.
    """

    # Empty means: use libvirt's managed virtiofsd invocation. If an older
    # config contains ``prefer``/``never``/``mandatory``, current update logic
    # treats it as disabled and removes old AIVM-managed wrapper paths from
    # domain XML.
    inode_file_handles: str = ''
    # Guest-side virtiofs fd guard (see docs/source/virtiofs.rst and
    # aivm/fdguard.py). Host virtiofsd pins one O_PATH fd per inode the
    # guest keeps cached and hits EMFILE at min(RLIMIT_NOFILE, fs.nr_open),
    # typically 1,048,576. The guard runs inside the guest from a systemd
    # timer: it keeps updatedb from sweeping virtiofs shares nightly and
    # flushes guest dentry/inode caches when the fuse inode count crosses
    # ``fd_guard_threshold``. New VMs get it via cloud-init when enabled;
    # existing running VMs are reconciled by ``aivm vm update`` (install,
    # refresh on config/version change, uninstall when disabled), and
    # ``aivm vm fdguard`` offers direct manual control.
    fd_guard: bool = True
    fd_guard_threshold: int = 500_000
    fd_guard_emergency_threshold: int = 750_000
    fd_guard_interval_sec: int = 600


@dataclass
class AgentVMConfig:
    vm: VMConfig = field(default_factory=VMConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    firewall: FirewallConfig = field(default_factory=FirewallConfig)
    image: ImageConfig = field(default_factory=ImageConfig)
    provision: ProvisionConfig = field(default_factory=ProvisionConfig)
    tools: ToolsConfig = field(default_factory=ToolsConfig)
    paths: PathsConfig = field(default_factory=PathsConfig)
    virtiofs: VirtiofsConfig = field(default_factory=VirtiofsConfig)
    verbosity: int = 1

    def expanded_paths(self) -> 'AgentVMConfig':
        self.paths.base_dir = expand(self.paths.base_dir)
        self.paths.state_dir = expand(self.paths.state_dir)
        self.paths.ssh_identity_file = (
            expand(self.paths.ssh_identity_file)
            if self.paths.ssh_identity_file
            else ''
        )
        self.paths.ssh_pubkey_path = (
            expand(self.paths.ssh_pubkey_path)
            if self.paths.ssh_pubkey_path
            else ''
        )
        return self


def _toml_escape(s: str) -> str:
    return s.replace('\\', '\\\\').replace('"', '\\"')


def agent_vm_config_asdict(cfg: AgentVMConfig) -> dict[str, object]:
    """Serialize config while preserving the flat registry-backed tools table."""
    d: dict[str, object] = {**asdict(cfg)}
    d['tools'] = cfg.tools.as_flat_dict()
    return d


def dump_toml(cfg: AgentVMConfig) -> str:
    d = agent_vm_config_asdict(cfg)
    lines: list[str] = []
    verbosity = d.get('verbosity', 1)
    if isinstance(verbosity, int) and verbosity != 1:
        lines.append(f'verbosity = {verbosity}')
        lines.append('')
    for section, body in d.items():
        if section == 'verbosity':
            continue
        if isinstance(body, dict):
            lines.append(f'[{section}]')
            for k, v in body.items():
                if isinstance(v, bool):
                    lines.append(f'{k} = {"true" if v else "false"}')
                elif isinstance(v, int):
                    lines.append(f'{k} = {v}')
                elif isinstance(v, list):
                    parts = [f'"{_toml_escape(str(item))}"' for item in v]
                    lines.append(f'{k} = [{", ".join(parts)}]')
                else:
                    lines.append(f'{k} = "{_toml_escape(str(v))}"')
            lines.append('')
    return '\n'.join(lines).rstrip() + '\n'


def load(path: Path) -> AgentVMConfig:
    raw = tomllib.loads(path.read_text(encoding='utf-8'))
    cfg = AgentVMConfig()
    for section in (
        'vm',
        'network',
        'firewall',
        'image',
        'provision',
        'tools',
        'paths',
        'virtiofs',
    ):
        if section in raw and isinstance(raw[section], dict):
            sec = raw[section]
            obj = getattr(cfg, section)
            if section == 'tools':
                obj.update(sec)
                continue
            for k, v in sec.items():
                if hasattr(obj, k):
                    setattr(obj, k, v)
    if 'verbosity' in raw:
        cfg.verbosity = raw['verbosity']
    return cfg


def save(path: Path, cfg: AgentVMConfig) -> None:
    log.info('Writing VM config to {}', path)
    path.write_text(dump_toml(cfg), encoding='utf-8')
