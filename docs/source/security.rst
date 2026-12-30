Security Model (Malicious-Guest Focus)
=======================================

Purpose and scope
-----------------

This document describes the security model for ``aivm`` under its intended use:
running potentially untrusted agent code inside a local libvirt/KVM VM while
preserving host safety and reasonable operator usability.

The primary question this model answers:

* If the guest is malicious, what paths exist for it to affect or learn about
  the host beyond explicitly shared resources?

This document is about *threats and mitigations* at the VM boundary. It is not
a complete operational hardening guide for all host services.

References:

* QEMU security guide: `QEMU Security`_
* libvirt QEMU/KVM driver overview: `libvirt QEMU driver`_


Threat model
------------

Primary attacker:

* Malicious code running inside the guest VM as the configured guest user
  (which may have root/sudo inside the VM).

In-scope goals:

* Prevent guest code from reading/modifying host data outside explicitly shared
  host folders during normal operation.
* Reduce guest access to host-local/private networks by default (when firewall
  isolation is enabled and correctly applied).
* Keep host-privileged operations explicit, observable, and user-approved.

Out-of-scope assumptions (but see notes below):

* The host user account is trusted.
* The operator keeps the host OS, kernel, and virtualization stack patched.
* Physical/firmware attacks are not addressed here.

Important nuance:

* ``aivm`` cannot “prove” the absence of VM-escape bugs. Even with correct
  configuration, a sufficiently capable attacker may escape via vulnerabilities
  in the virtualization stack (QEMU device emulation, KVM, vhost backends,
  virtiofsd, microarchitectural side-channels). See `Historical examples`_.

References:

* QEMU’s statement on attack surface (emulated devices, monitor): `QEMU Security`_
* KVM escape case study (example of kernel-level breakout): `Project Zero EPYC escape (CVE-2021-29657)`_


Turning WAN access off
----------------------

.. code-block:: bash

   aivm host net wan down     # cut internet access, keep SSH
   aivm host net wan status   # check against the live rules; exits 1 if unsure
   aivm host net wan up       # restore

``wan down`` applies to every VM on the network. The host drops all traffic it
would route for them, including connections already open, and stops answering
their DNS queries. SSH from the host and shared folders keep working.

The state is saved. If the rules are missing after a host reboot, AIVM restores
them before it starts a VM, and refuses to start one if it cannot confirm them.
``--no-ensure_firewall`` does not skip this.

What it does not cover:

* **Host and LAN exceptions stay open.** Ports and endpoints allowed in the
  firewall config still work for private addresses, except DNS. A proxy on one
  of them leads back out. ``wan down`` lists them.
* **SSH tunnels you open.** ``aivm ssh`` requests none, but ``ssh -R`` or a
  ``RemoteForward`` in your SSH config bypasses the firewall. ``wan down`` warns
  about the latter.
* **Delayed effects.** A process can save data and send it after ``wan up``, or
  write to a shared folder something the host later runs.
* **VMs started without AIVM.** After a host reboot, a VM started by
  ``virsh`` or libvirt autostart runs before the rules are restored.
* **Extra network interfaces** added to the VM outside AIVM.

Trust boundaries and data classification
----------------------------------------

Host boundary (trusted):

* Host user account and local filesystem.
* Host ``sudo`` privileges when explicitly approved by the operator.
* ``libvirt`` group membership, when the operator prepares direct
  system-libvirt access. This is effectively root-equivalent: controlling the
  system libvirt daemon lets a principal run arbitrary configuration as root.
  The default ``as-needed`` policy can avoid invoking ``sudo`` for operations
  that already work through that membership, but this reduces prompts rather
  than the account's underlying host authority.

Guest boundary (untrusted):

* All code and data inside the VM, including guest root.
* Guest network traffic and any external inputs it consumes.

Accepted architectural requirement: AIVM agents retain unrestricted guest
administrator capability, including passwordless sudo and arbitrary package
installation. Guest-local restrictions are not the sandbox enforcement
boundary. See ``docs/adr/0001-unrestricted-agent-environment.md``.
The host-side firewall boot/readiness and non-sudo status mechanism remains
an unapproved design issue documented at
``docs/planning/firewall-lifecycle-and-delegation-2026-10.md``.

Shared boundary (explicitly extended trust by user decision):

* Host directories exported into the VM (e.g. virtiofs mounts).
* Anything written into a shared tree by the guest is considered *guest-controlled*.

Network boundary:

* Guest has WAN egress by design (to support development and API access).
  ``aivm host net wan down`` turns it off; see `Turning WAN access off`_.
* When firewall isolation is enabled, guest access to common private/LAN ranges
  is intended to be blocked unless explicitly allowed. Prefer scoped
  ``firewall.allow_tcp_endpoints`` entries such as ``10.50.56.23:14042`` for
  single-service exceptions. The older ``allow_tcp_ports`` /
  ``allow_udp_ports`` settings are intentionally broad port bypasses applying
  to the host and all otherwise-blocked destinations.

References:

* libvirt filesystem sharing + virtiofs configuration: `libvirt Domain XML (filesystems/virtiofs)`_
* libvirt network filtering concepts (optional): `libvirt NWFilter`_


Guest credentials are not secrets; provider credentials are
-----------------------------------------------------------

Two kinds of credential pass through ``aivm``, and only one of them is
protected. The distinction is deliberate and follows from the threat model
above rather than from convenience.

**The guest password is not a secret, by design.** ``vm.password`` is stored in
plaintext in the config store, rendered into cloud-init ``user-data``, and
therefore printed by the ``raw command`` line at ``--verbose 2``. This is
accepted. Guest root is already inside the untrusted boundary: agents running
in the VM are expected to have unrestricted root there, which is what makes the
VM a usable sandbox. A credential that grants what its holder already possesses
protects nothing, so treating it as a secret would add ceremony without moving
the boundary.

Keeping the password declarative in the machine-owned VM configuration is also
part of the reconciliation model: the persisted desired state says what the VM
is, and the VM is reconciled toward it. The 0.6 store may be split across
machine-store fragments, with caller-owned settings kept separately in the
private user profile. Removing the guest password from desired state merely to
hide it would trade a real usability property for no security gain.

The consequence to be aware of is narrow: a ``--verbose 2`` log, or the
cloud-init directory under ``base_dir``, discloses the guest password to anyone
who can read it. On a shared host, or if such a log is attached to a bug
report, treat the guest as compromised -- which, per the model above, it was
always assumed to be.

**Provider credentials are secrets and are handled as such.** A repository
deploy key or a provider token grants access to resources *outside* the trust
boundary, where the "already has it" argument does not apply. These never
appear in a command argument: private keys reach the guest through
``input_text`` on stdin, consumed by a remote ``cat``, and tokens are read from
the environment into direct API calls. Neither can be logged, previewed, or
digested at any verbosity. See "Secrets are kept out of arguments, not out of
logs" in :doc:`design`.

**Future work.** If the guest password ever needs to be a real secret -- a
multi-tenant host, or a guest that stops being disposable -- the fix is not to
redact logs, which cannot work while the value is a command argument. It is to
keep it out of ``user-data`` and inject it by the same route provider
credentials already take.


What “explicitly shared folders” really means (shared-folder pivot risk)
------------------------------------------------------------------------

Even without a hypervisor escape, a malicious guest can compromise the host
*indirectly* by modifying shared content that the host later executes or trusts.

Common examples:

* modifying a repository so the host later runs a poisoned build step
  (Makefiles, build scripts, packaging metadata, test harnesses);
* adding or changing shell/profile files or editor tooling inside shared trees;
* inserting malicious artifacts that are later opened by the host (documents,
  notebooks, model files, etc.).

Guidance:

* Treat shared trees as **untrusted input** to the host.
* Avoid sharing directories that contain host secrets (``~/.ssh``, ``~/.aws``,
  ``~/.kube``, ``.env`` files, password stores).
* Prefer sharing a minimal project subtree rather than ``$HOME``.
* Prefer read-only sharing when possible.

References:

* virtiofs overview and constraints: `libvirt virtiofs guide`_


Guest-to-host attack surface (how escapes and host-impact happen)
-----------------------------------------------------------------

From the guest’s perspective, the host “surface” consists of:

1) QEMU userspace device emulation (and helpers)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The guest interacts with virtual hardware devices (virtio-net, virtio-blk, etc.)
implemented by QEMU and/or related components. Bugs here can allow guest-to-host
code execution in the *QEMU process context*.

Additionally, **QEMU’s monitor interfaces** (QMP/HMP) are extremely sensitive;
if exposed to an attacker, they can instruct QEMU to access host files or spawn
processes (depending on configuration). ``aivm`` should treat QEMU monitor access
as host-privileged.

References:

* QEMU security guide (emulated devices, monitor risk): `QEMU Security`_

2) Kernel virtualization paths (KVM + vhost backends)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Some “fast path” virtio implementations use kernel backends (e.g. vhost-net).
This can shift attack surface into the host kernel, which increases impact if
a kernel bug is exploited.

libvirt documents that for virtio NICs the backend driver can be either:

* ``qemu``: userspace backend
* ``vhost``: kernel backend

and that the default will try ``vhost`` if present and silently fall back to
``qemu`` otherwise.

References:

* libvirt interface driver backend (qemu vs vhost, default behavior):
  `libvirt Domain XML (interface driver backend)`_

3) Host filesystem sharing daemon (virtiofsd)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

virtiofs introduces a shared filesystem daemon (virtiofsd) that must be treated
as security-sensitive: it mediates guest filesystem requests to host storage.

virtiofsd is designed to reduce “escape” risks using:

* seccomp syscall filtering,
* capability dropping, and
* sandbox modes (e.g. “namespace” mode uses ``pivot_root`` so the shared tree
  becomes the daemon’s root).

However, virtiofsd and its configuration remain additional surface area; historic
bugs have existed that allowed a privileged guest to leverage the shared directory
to access host devices.

References:

* virtiofsd security/sandbox behavior: `virtiofsd documentation`_
* libvirt virtiofs config (sandbox mode, idmap, readonly): `libvirt Domain XML (filesystems/virtiofs)`_
* Example virtiofsd privilege-escalation class issue (CVE-2020-35517): `CVE-2020-35517 record`_

4) Microarchitectural side channels (cross-VM or guest→host leakage)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Even without “code execution on the host,” modern CPUs have had speculative-
execution vulnerabilities that can allow information leakage across isolation
boundaries (including VM boundaries), depending on CPU model and mitigation state.

References:

* Linux kernel documentation for L1TF/L1 Terminal Fault: `Linux kernel doc on L1TF (CVE-2018-3646 class)`_
* Ubuntu vulnerability note for L1TF (virtualization impact): `Ubuntu L1TF vulnerability page`_

5) Denial of Service (DoS) against the host
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A malicious guest may attempt to degrade host availability via CPU, memory,
disk, or network exhaustion (fork bombs, memory pressure, disk fill, network
flooding). These are often easier than escapes.

Mitigations typically involve cgroups/resource limits and sensible disk sizing.

References:

* QEMU security guide notes cgroups/resource limits as a control: `QEMU Security`_

6) Long-lived virtiofs file-descriptor retention
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Host-side ``virtiofsd`` keeps one open ``O_PATH`` descriptor per inode the
guest caches, and the guest holds those caches indefinitely on large-RAM
VMs, so long-lived exports historically saturated the daemon's fd limit
(typically 1,048,576) and surfaced in the guest as intermittent
``Too many open files`` / ``OSError: [Errno 24]`` during ordinary
traversal. The dominant trigger was the guest's stock nightly
``updatedb`` sweep, which walks virtiofs mounts because Ubuntu's default
``PRUNEFS`` does not include ``virtiofs``.

This is a reliability and availability risk rather than a security
boundary issue. It is now mitigated automatically by the guest-side
virtiofs guard (updatedb pruning plus a watermark-triggered cache flush);
see :doc:`virtiofs` for the mechanism, tuning, and incident runbook.

Operator guidance:

* keep the guard enabled (``virtiofs.fd_guard``, default on); retrofit
  older VMs with ``aivm vm fdguard --action install``
* keep shared folders narrow and explicit
* avoid leaving stale attachments exposed
* prefer Git-mode handoff when live writable sharing is unnecessary
* if traversal still fails with ``Too many open files``, follow the
  incident runbook in :doc:`virtiofs`; a VM restart remains the
  last-resort reset


.. _Historical examples:

Historical examples (selected)
------------------------------

This section exists to justify a cautious stance: VM escapes and boundary bugs
have happened repeatedly across hypervisors and device stacks.

Examples relevant to KVM/QEMU/libvirt-style deployments:

* **VENOM / QEMU FDC (CVE-2015-3456)**: a guest-triggerable bug in QEMU’s floppy
  disk controller emulation, widely referenced as a “guest to host” risk class.
  (`CVE-2015-3456 (NVD)`_, `Red Hat VENOM advisory`_)

* **vhost-net guest→host kernel escape during migration (CVE-2019-14835)**:
  a kernel vhost-net issue demonstrating the risk of kernel backends in some
  configurations. (`Red Hat vhost-net CVE-2019-14835`_)

* **KVM breakout not relying on QEMU userspace (CVE-2021-29657)**: a KVM/AMD
  vulnerability writeup and exploitation discussion. (`Project Zero EPYC escape (CVE-2021-29657)`_,
  `CVE-2021-29657 (NVD)`_)

* **QEMU virtio-net use-after-free (CVE-2021-3748)**: a virtio device bug that
  could allow a malicious guest to crash QEMU or potentially execute code in the
  QEMU process context depending on conditions and versions.
  (`CVE-2021-3748 (NVD)`_)

* **virtiofsd host escalation via device special files (CVE-2020-35517)**:
  illustrates why virtiofs shares must be treated as a security boundary extension.
  (`CVE-2020-35517 record`_)

* **virglrenderer / 3D acceleration guest→host escape (CVE-2019-18389)**:
  highlights why enabling graphics/3D acceleration increases surface area.
  (``aivm`` defaults should avoid graphics/3D for untrusted guests.)
  (`Ubuntu advisory for CVE-2019-18389`_)

These are *examples*, not an exhaustive list.


Current design posture
----------------------

The current ``aivm`` security posture is intentionally pragmatic:

* Guest root/sudo is allowed to preserve agent functionality.
* WAN egress is allowed by default to preserve LLM/API and development
  workflows.
* Host-folder sharing is supported for in-place development and is therefore an
  explicit trust extension.
* Firewall isolation is available to reduce guest access to host-local/private
  networks, but it must be enabled and successfully applied.
* A global no-sudo mode is intentionally not supported. ``nft`` requires
  ``CAP_NET_ADMIN`` and new bind mounts require root; silently skipping either
  would weaken the configured isolation or attachment contract. The default
  ``as-needed`` policy instead avoids sudo where host permissions permit and
  escalates for the operations that still require it.
* The explicit-consent contract survives operation without sudo: state-changing
  hypervisor commands (``virsh``/``virt-install``) prompt for approval even
  when group membership means they no longer need sudo. Destructive
  operations never become promptless because escalation stopped being
  necessary.
* QEMU runs as the dedicated ``libvirt-qemu`` user, not as the invoking
  user, so a hypervisor escape lands in an account that cannot read the
  host user's home directory, SSH keys, or source trees. This is a
  deliberate reason to prefer the root system daemon over a per-user
  ``qemu:///session`` daemon, which would run QEMU under the invoking
  user's own UID.
* Long-lived virtiofs-backed shares have a known file-descriptor growth/retention
  failure mode that has been mitigated through persistent replay and better
  cleanup paths, but not solved.

Security consequence:

* ``aivm`` reduces risk of accidental broad host exposure compared with running
  directly on host, but it does not guarantee containment against virtualization
  escape vulnerabilities and does not protect host data intentionally shared
  into the guest.


Future Security Work
--------------------

This section describes potential security improvements for future releases.
Items below are *not* guaranteed current behavior.

Near-term improvements (low UX impact):

* Add explicit fail-closed checks for workflows that assume firewall isolation
  (for example, abort/warn before ``code``/``ssh`` when expected rules are
  missing).
* Improve runtime visibility when writable host shares are active.
* Tighten SSH probing defaults to avoid insecure host-key modes in routine
  checks.

Medium-term improvements (some UX tradeoff):

* Add optional egress policy modes (for example, allowlist-oriented networking
  for high-risk sessions while keeping standard mode for normal development).
* Add profile-style presets in config (for example ``balanced`` vs
  ``high_isolation``) that map to documented security/UX tradeoffs.

Longer-term / ecosystem-dependent improvements:

* Expose advanced libvirt/QEMU hardening knobs where portable support is
  available (sVirt confinement visibility, backend selection controls,
  virtiofs-specific hardening options).
* Add stronger validation and reporting around host isolation primitives
  (AppArmor/SELinux status, relevant kernel/hypervisor hardening state).

Design options under consideration (deeper technical context)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The items provide details about *why* certain knobs matter.  We emphasize that
these are design directions rather than current guarantees.

Device minimization
^^^^^^^^^^^^^^^^^^^

Current state:

* ``aivm`` already avoids many high-surface features by default in typical
  workflows (for example no explicit graphics/3D acceleration path is required
  for headless agent usage).

Potential direction:

* Add explicit hardening toggles and validation that continue to keep the VM
  “boring” (no optional device classes unless requested).

Why it matters:

* Each additional emulated/passthrough device can increase guest-facing parser
  and emulation surface.

Networking backend posture
^^^^^^^^^^^^^^^^^^^^^^^^^^

Current state:

* ``aivm`` relies on libvirt defaults for interface backend behavior.

Potential direction:

* Expose a high-isolation option that prefers userspace backend behavior
  (``driver name='qemu'`` style) when users accept possible performance cost.

Why it matters:

* Kernel backend paths (for example vhost-based fast paths) may increase
  kernel-facing attack surface.

Virtiofs sharing controls
^^^^^^^^^^^^^^^^^^^^^^^^^

Current state:

* Writable sharing is supported because it is central to developer workflow.

Potential direction:

* Explore exposing virtiofs-related hardening knobs when reliably portable
  across supported host stacks (sandbox/idmap controls).

Why it matters:

* Shared folders are a deliberate trust boundary extension and the primary
  non-escape path for host-impact by malicious guest code.

Host confinement and blast-radius controls
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Current state:

* ``aivm`` does not currently manage host MAC policy frameworks or cgroup
  policy as first-class configuration primitives.

Potential direction:

* Add host posture detection/reporting and optional policy checks for
  AppArmor/SELinux confinement and resource-limit enforcement.

Why it matters:

* Confinement and resource controls reduce impact if guest-triggered host-side
  compromise or DoS occurs.

Possible profile model (future UX packaging)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A future profile model may package combinations of controls and tradeoffs:

* ``high_isolation``: minimal/no sharing, stronger network restrictions, and
  stricter validation checks.
* ``balanced``: current default posture oriented to developer productivity.
* ``convenience``: explicitly reduced safeguards with additional warnings.

This profile model is not currently a stable interface; it is included here as
planning context.

References:

* QEMU hardening controls and attack surface notes: `QEMU Security`_
* libvirt driver/domain options relevant to networking/filesystems:
  `libvirt QEMU driver`_
* libvirt network filtering concepts: `libvirt NWFilter`_


Use of SSH keys
---------------

What ``aivm`` does:

* Reads configured key *paths* to run local ``ssh/scp`` commands.
* Injects the configured public key into cloud-init for guest access.
* Stores identity/public key *paths* in config, not private key contents.

What ``aivm`` does not do:

* Copy private key material into the VM.
* Intentionally persist private key contents in the config store.

Default password login (important):

* The default config also enables SSH *password* authentication for the guest
  user with a well-known default password (``vm.allow_password_login = true``,
  ``vm.password = "agent"``). This is a deliberate convenience for local
  console/SSH recovery, but it means any principal that can reach the VM's
  address on the libvirt NAT network can log in with ``agent``/``agent``.
* On a single-user host with the default NAT network this is reachable only
  from the host itself and from the guest. Change the password or set
  ``allow_password_login = false`` (key-only) before exposing the VM network
  more widely; password changes are baked into cloud-init at create time, so
  this is best decided before VM creation.

Operator guidance:

* Do not use SSH agent forwarding into the VM.
* Keep per-VM ``known_hosts`` files; avoid disabling host key checking.
* Prefer key-only login (``allow_password_login = false``) when the default
  password convenience is not needed.

(See also QEMU security notes about “sensitive configuration” patterns when
management channels are overly powerful.)

References:

* QEMU security guide (sensitive management interfaces): `QEMU Security`_


Host package installation and supply chain
------------------------------------------

``aivm host install_deps`` may install host packages (e.g. libvirt, qemu, nftables,
SSH client tools).

Operational UX note:

* ``aivm`` now previews grouped host-operation plans before execution.
* Approval is typically granted once per step/plan, not once per individual
  command.
* The approved privilege boundary is still the exact set of commands shown in
  that step preview; grouped approval is intended to reduce prompt fatigue, not
  to hide additional commands.
* Interactive approval uses ``y`` for the current step only, ``a`` for the
  current plus later steps, and ``s`` to reveal the full exact commands for the
  current step before deciding.
* Full executed command lines are always logged for audit/debug use, and raw
  command previews remain available at higher verbosity.
* Shared-root host setup is intended to preserve the ownership and permissions
  of the user's original source tree rather than recursively rewriting
  bind-mounted project paths.

Risks introduced:

* Expanded host attack surface from additional privileged services/binaries.
* Supply-chain and package trust risk inherited from host repositories.

Operational expectation:

* Treat host patch cadence and repository trust as part of the security posture.

References:
* libvirt QEMU driver overview and deployment prerequisites: `libvirt QEMU driver`_


Operator checklist (current practical baseline)
-----------------------------------------------

For malicious-guest scenarios with today’s ``aivm`` behavior:

* Keep host kernel, qemu, and libvirt updated.
* Keep firewall isolation enabled and verify it is active.
* Share only minimal project subtrees; keep secrets outside shared trees.
* Treat shared content as untrusted: do not auto-execute artifacts from shares.
* Use disposable VMs for unknown workloads.
* Restart or recreate long-lived VMs when virtiofs traversal begins reporting
  ``Too many open files``.
* If using additional host hardening controls (AppArmor/SELinux/cgroups), treat
  them as defense-in-depth external to ``aivm``.


.. _QEMU Security: https://www.qemu.org/docs/master/system/security.html

.. _libvirt QEMU driver: https://libvirt.org/drvqemu.html

.. _libvirt virtiofs guide: https://libvirt.org/kbase/virtiofs.html

.. _libvirt Domain XML (filesystems/virtiofs): https://libvirt.org/formatdomain.html#filesystems

.. _libvirt Domain XML (interface driver backend): https://libvirt.org/formatdomain.html#setting-nic-driver-specific-options

.. _libvirt NWFilter: https://libvirt.org/formatnwfilter.html

.. _virtiofsd documentation: https://qemu.weilnetz.de/doc/7.1/tools/virtiofsd.html

.. _CVE-2015-3456 (NVD): https://nvd.nist.gov/vuln/detail/CVE-2015-3456
.. _Red Hat VENOM advisory: https://access.redhat.com/articles/1444903

.. _Red Hat vhost-net CVE-2019-14835: https://access.redhat.com/security/vulnerabilities/kernel-vhost

.. _Project Zero EPYC escape (CVE-2021-29657): https://projectzero.google/2021/06/an-epyc-escape-case-study-of-kvm.html
.. _CVE-2021-29657 (NVD): https://nvd.nist.gov/vuln/detail/CVE-2021-29657

.. _CVE-2021-3748 (NVD): https://nvd.nist.gov/vuln/detail/CVE-2021-3748

.. _CVE-2020-35517 record: https://www.cve.org/CVERecord?id=CVE-2020-35517

.. _Linux kernel doc on L1TF (CVE-2018-3646 class): https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/l1tf.html
.. _Ubuntu L1TF vulnerability page: https://ubuntu.com/security/vulnerabilities/l1tf

.. _Ubuntu advisory for CVE-2019-18389: https://ubuntu.com/security/CVE-2019-18389


Scoped provider credential use
------------------------------

The opt-in :doc:`secrets` integration keeps provider credentials host-side and
limits their use to explicitly granted operations. It is an experimental Python
broker, not a formally verified subsystem. Its separate design and assurance
plans describe the proposed Rust/Lean boundary and deployment assumptions.
