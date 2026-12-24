Workflows
=========

Common daily workflows.

New configs derive the default VM name from the host's own ``$HOSTNAME``. On a
host named ``workstation``, the canonical VM name, guest hostname, and SSH alias are
all ``aivm-2404-workstation``. Existing explicit config values are left alone; omitted
implicit names use the new host-qualified default.

Open project in VM
------------------

.. code-block:: bash

   aivm code .
   aivm vm code .

These shortcut flows now report progress as grouped steps. Expect a current
step title, a short explanation of why that step is happening, semantic command
summaries, and the exact commands that will run. Privileged host changes prompt
once for the whole step when approval is required.

For the default ``persistent`` attachment path, the current implementation
usually breaks reconciliation into:

* inspect persistent host bind state
* prepare persistent-root bind targets
* inspect/ensure the VM persistent-root virtiofs mapping
* sync the persisted attachment manifest
* mount and verify the bind inside the guest

Attachment recording during ``aivm ssh .`` and ``aivm code .`` skips its config
store write when it produces no persisted changes. New attachments
and changed records still use the locked store transaction. Live workspace
checks continue on each entry; this optimization does
not cache mount readiness or change filesystem identity handling.

Guest manifest synchronization also starts with a read-only directory check
and ``rsync --dry-run --checksum --itemize-changes`` preview. If content and
the metadata preserved by the transfer already match, AIVM skips directory
creation, transfer, and their approval. Missing state or drift still takes the
approved repair path. The preview uses the same transfer options so a matching
checksum cannot hide permission or timestamp drift. Inspection failures are
reported as errors, not treated as an unchanged manifest. Live mount inspection
and helper checks still run; this is not a cached readiness result.

For an already-running VM using persistent attachments, one live inspection
now combines requested companion/mirror symlinks, helper hashes, the manifest
directory, and mount identity. Logs show the ordinary arguments to
``/usr/local/libexec/aivm/session-inspect``; its root-owned source stays on disk
for inspection. The manifest's rsync preview and access-identity credential
routing remain separate checks.

Replay's ``--check --only-guest-dst PATH`` mode reads live state without
creating directories, locks, provenance references, or mounts. Healthy state
needs no repair approval. Missing bindings or provenance require an approved
repair; unavailable sources and genuine conflicts remain diagnostic. Repairs
recheck under the existing replay lock. A manifest/helper update or symlink
repair invalidates the earlier mount result and triggers fresh inspection.
This is a per-entry live result, not a remembered success from a previous boot
or session. New guests receive the helpers through cloud-init; existing guests
install/update them during normal entry with the usual approval, without a VM
restart.

Foreground entry preserves an existing live workspace. Virtiofs can recreate
a source submount with a different device number while the old workspace bind
remains valid. Guest replay now retains a private bind reference for each
verified attachment under ``/run/aivm-persistent-mounts`` (root-only, mode
``0700``). These kernel-held references associate the original directory object
with its exact attachment token and destination; they are not cached inode
numbers or host config-store records. Replay serializes reference updates and
prunes obsolete references during lifecycle replay.

When that proof identifies an idle stale bind for the requested token,
foreground entry may use one ordinary unmount/rebind. Busy mounts, access-mode
conflicts, and mounts whose provenance cannot be established remain untouched
with a diagnostic. It never forces or lazily unmounts a foreground workspace.
An older, already-stale mount with no reference cannot be safely adopted by
guessing; normal lifecycle replay, including replay after a VM reboot,
establishes references automatically. A healthy existing mount acquires its
reference through approved repair during ordinary entry. References disappear
with the guest's ``/run`` filesystem at reboot and are recreated from verified
mounts.

Companion symlinks use the inspectable guest program
``/usr/local/libexec/aivm/attachment-symlink``. Repair logs show its explicit
``--link`` and ``--target`` arguments. Its ``--check`` mode reads only; a
correct link needs no repair approval. Missing links or empty directories
take the approved repair path, which checks again before changing anything.
Unrelated links, files, and nonempty directories are preserved. Helper updates
show ordinary checksum, directory preparation, and file-transfer commands
rather than an omitted inline installer. To inspect the installed logic in
the guest::

   cat /usr/local/libexec/aivm/attachment-symlink
   cat /usr/local/libexec/aivm/session-inspect
   cat /usr/local/libexec/aivm-persistent-attachment-replay

Provision specific guest tools
------------------------------

A bare ``aivm vm provision`` runs the configured full provisioning pass. When
one or more positional targets are supplied, AIVM provisions only those
one-shot requirements instead of rerunning unrelated configured packages and
tools:

.. code-block:: bash

   aivm vm provision pi
   aivm vm provision antigravity
   aivm vm provision rust
   aivm vm provision docker rust

Google Antigravity CLI is an opt-in user-local tool. Run
``aivm vm provision antigravity`` to install ``agy`` using Google's official
installer at ``https://antigravity.google/cli/install.sh``. The executable is
installed under ``~/.local/bin/agy`` in the guest regardless of the shared
``tools.bin_dir`` setting. AIVM adds that directory to the guest's ``.profile``
without changing aliases. A later login shell can run ``agy``; interactive
sign-in happens when the CLI is first started. For full provisioning, configure
``antigravity = "latest"`` under ``[tools]`` (the default is ``"off"``).
Version pins are not supported by the official install script.

This distinction is useful when a guest has unrelated package-manager drift.
For example, provisioning ``pi`` does not perform the full baseline APT pass;
its Node.js fallback is installed under the guest user's AIVM data directory so
an unrelated broken APT source cannot block the Pi-specific operation.

SSH into mapped directory
-------------------------

.. code-block:: bash

   aivm vm ssh .
   aivm vm ssh_config

Rename a VM
-----------

.. code-block:: bash

   aivm vm down --vm old-name          # renaming needs a shut-off VM
   aivm vm rename new-name --vm old-name
   aivm vm rename new-name --dry_run   # preview every move first

The VM name is an identity, not a label: it names the libvirt domain, the
disk file, the AIVM-owned storage tree, the machine-state and bootstrap
directories, and the ``vm_name`` on every attachment, credential, and
principal record. ``aivm vm rename`` moves all of them together, then
rewrites the store last, so a failure part-way is rolled back and leaves the
VM under its original name.

This is why renaming is not a ``aivm vm update`` drift dimension: ``update``
locates its subject *by* name, so a changed name leaves it nothing to compare
against.

The rename refuses rather than guessing when it cannot do the job safely --
a running VM, a name already taken by another VM or libvirt domain, or mounts
under the storage tree that AIVM did not make. It lists every problem at once,
before asking for approval.

Folder attachments and your own repository credentials carry over. The rename
unmounts the host-side binds, which the next ``aivm vm up`` restores, and
replaces the boot-time replay service. Deploy keys stay valid at the provider
and in the guest, and credential ids do not change. If someone else has a
credential on a shared VM, they must revoke it first: their keys are in their
own account.

You can also ask for a rename by changing either ``name`` in the VM's config
file. ``aivm config edit`` asks about it when the editor closes, and ``aivm vm
update`` asks if you used another editor. Answering yes runs ``aivm vm
rename``, with the same requirements as above; answering no puts the old name
back. Until you answer, other VM commands refuse a changed top-level ``name``.

The guest's *own* hostname is not changed. AIVM only sets it through
cloud-init's ``local-hostname`` on first boot and does not manage it
afterwards, so update it inside the guest if you want it to match::

   aivm vm ssh --vm new-name -- sudo hostnamectl set-hostname new-name

Attach folders
--------------

.. code-block:: bash

   aivm attach .
   aivm detach .
   aivm vm attach --vm aivm-2404-$HOSTNAME --host_src . --guest_dst /workspace/project
   aivm attach . --mode git

``aivm code`` / ``aivm ssh`` restore the requested folder and attempt to
remount the VM's other saved folder attachments after reboot.

Attachment modes:

* ``persistent`` (default for new attachments): a dedicated ``persistent-root``
  virtiofs export plus a persisted attachment manifest and guest systemd replay
  helper. This keeps host-side staged binds stable and restores guest-visible
  bind mounts at boot or during reconcile.
* ``shared-root``: the legacy single-export backend with one VM virtiofs mapping
  and per-folder host/guest bind mounts. Existing saved ``shared-root``
  attachments continue to use it; new attachments can request it explicitly
  with ``--mode shared-root``.
* ``direct-virtiofs``: its own virtiofs device per folder. Named for its
  cost: each one occupies a guest PCIe slot (see below). The only mode
  needing no host bind mount, so the only one a caller without sudo can
  create.
* ``git``: guest-local Git repo bootstrap plus host/guest remote plumbing.
  It does not automatically synchronize worktree contents.

The ``persistent`` and ``shared-root`` backends stage host bind mounts, so
establishing a *new* one runs ``mount --bind`` and needs root. Reconciling an
already-established attachment issues no privileged command at all, and is
therefore unaffected by ``privilege_mode``. Only ``direct-virtiofs`` never
needs a bind mount.

``--mode git`` switches the attachment to a normal guest-local repo. That
avoids a writable host share and adds a host-side Git remote pointing at the
guest repo. ``aivm`` configures the guest side with
``receive.denyCurrentBranch=updateInstead`` so the host can push committed
branch state into the checked-out guest repo and fetch guest commits later.
Git-mode default guest paths match the exact host path unless ``--guest_dst``
overrides them.

Major limitation: direct-virtiofs folder count
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Each ``direct-virtiofs`` folder consumes a dedicated virtiofs device mapping,
and each mapping occupies one of the guest's limited PCIe slots. Large
attachment sets can exhaust VM device-slot capacity (for example PCI/PCIe
slots), causing attach/restore failures such as
``No more available PCI slots``.

``shared-root`` and ``persistent`` reduce this pressure by using a single
persistent virtiofs mapping per VM.

If this happens, move folders to ``persistent`` or ``shared-root``, which
multiplex any number of them through one device, prefer ``--mode git`` for
some, detach unused ones, or split the workload across multiple VMs.

Major limitation: long-lived virtiofs FD growth
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Long-lived virtiofs-backed VMs historically hit a file-descriptor failure:
host-side ``virtiofsd`` keeps one descriptor per guest-cached inode, the
guest never evicts on its own, and the guest's stock nightly ``updatedb``
sweep walked every attached inode — so the daemon marched to its fd ceiling
and normal traversal failed with ``Too many open files`` /
``OSError: [Errno 24]``.

This is now prevented automatically by the guest-side virtiofs guard: new
VMs install it via cloud-init, and ``aivm vm update`` reconciles existing
running VMs against the ``virtiofs.fd_guard*`` config (install, refresh
after config/version changes, or uninstall when disabled). The guard prunes
``updatedb`` and flushes guest dentry/inode caches when the cached-inode
watermark is crossed. See :doc:`virtiofs` for the full analysis and tuning.

Operational guidance:

* verify the guard with ``aivm vm fdguard`` (status is the default action)
  and retire any periodic host-side ``aivm vm flush_caches`` jobs
* keep attachments narrow and remove stale attachment records when possible
* prefer ``--mode git`` for repositories that can tolerate explicit Git
  handoff instead of live host sharing
* ``aivm vm flush_caches`` remains available as a manual recovery command;
  restart the VM only if flushing is not enough
* use ``dev/devcheck/debug-harness.sh`` or
  ``dev/devcheck/virtiofsd-emfile/fd_postmortem.py`` to collect host/guest
  evidence when debugging

Attachment mode rules:

* New folder defaults to ``persistent`` when ``--mode`` is omitted.
* Existing folder reuses its saved mode when ``--mode`` is omitted.
* Changing mode for an existing folder requires explicit detach + reattach.
  Passing a different ``--mode`` directly now returns an error.
* ``shared-root`` is still supported explicitly and for existing saved
  attachments, but ``persistent`` is the default migration target for attachment
  replay instead of repeated host-side mount churn.
* The persistent replay helper is installed as part of VM bootstrap. A stopped-VM
  attach stages the host export without changing the cloud-init seed or instance
  identity. The next ``aivm ssh .``, ``aivm code .``, or running-VM attach syncs
  the guest manifest and repairs outdated replay helpers if needed. Boot-time
  replay can use a previously synchronized guest manifest; a raw VM boot alone
  does not deliver a newly changed host manifest.

Moving an existing persistent attachment to a different filesystem:

* Keep a symlink at the former host path if you want AIVM to find the saved
  record from either path. Run ``aivm attach .`` explicitly to reauthorize the
  current directory object while retaining the saved guest destination and
  access mode. Stop work using the affected attachment first.
* ``aivm detach --missing`` finds your attachments whose host folder no longer
  exists, lists them, and offers to detach them all. It always asks, even with
  ``--yes``, because an unmounted drive also looks missing. Folders that were
  replaced or cannot be checked are left alone.
* If an earlier detach was interrupted, retry ``aivm detach .`` before
  ``aivm attach .``. Invoke both from the usual logical project path; AIVM
  creates the appropriate guest aliases. Reserve ``--guest_dst`` for an
  intentionally non-default destination. Detach reconciles only that
  attachment, not every folder on the VM.
* Ordinary ``aivm code`` and ``aivm ssh`` do not reauthorize changed saved
  source identities. The explicit maintenance command
  ``aivm vm persistent-host-replay --trust_current_paths`` remains available
  for deliberate VM-wide identity refreshes, but is not required to detach a
  single folder. Its ``--dry_run`` previews the operation without changing
  the pins or executing host commands.

``aivm code --mode git .`` specifics:

* New folder: attaches in ``git`` mode, with default guest path matching the
  exact host path.
* Previously attached non-``git`` folder, including ``direct-virtiofs``,
  ``shared-root``, or ``persistent``: errors until you detach and reattach in
  ``git`` mode.
* No explicit mode (``aivm code .``): use saved mode when present, else create a
  new ``persistent`` attachment.

.. code-block:: bash

   aivm detach .
   aivm attach . --mode git

Attachment access modes:

* ``rw`` (default): read-write access to the shared folder.
* ``ro``: read-only access; supported for ``direct-virtiofs``,
  ``shared-root``, and ``persistent`` modes. The old mode name ``shared`` is
  intentionally rejected; use ``direct-virtiofs`` when you want one virtiofs
  device per folder.

Specify access with ``--access``:

.. code-block:: bash

   aivm attach . --access ro

Inspect and list resources
--------------------------

.. code-block:: bash

   aivm status
   aivm status --detail
   aivm list
   aivm list --section vms
   aivm list --section networks
   aivm list --section folders

The folder inventory shows the saved attachment state and a current,
non-privileged host-source observation. For a persistent attachment,
``host_source=pin-matches`` means that the saved directory still has its
approved device/inode identity; it does not prove that an export or guest
mount is present. ``identity-changed``, ``missing``, ``invalid-path`` and
``unpinned`` identify sources needing review. ``unverified`` means the
invoking user could not inspect the path (for example, another user's
private directory). Git clones and inactive records are not probed.

On foreground VM startup, unrelated degraded host replay diagnostics and
missing saved restore paths are summarized; ``-vv`` retains each detailed
warning. Requested attachment failures and explicit maintenance replay
retain their individual diagnostics. Inspect the folder inventory before
explicitly reauthorizing a source; observations never change identity pins.

Manage config store
-------------------

.. code-block:: bash

   aivm config show
   aivm config edit
   aivm config discover
   aivm config lint      # flag unknown/unused keys and sections
   aivm config format    # rewrite into the canonical split-file layout
   aivm config paths     # show config, data, and libvirt-related paths

``aivm config edit`` checks the store when the editor closes and offers to
edit again, revert, or keep a bad edit. If a store file is invalid, commands
that act on a VM refuse to run, but the commands above that inspect or edit the
store, and ``aivm status``, keep working and name the file to fix.

Reconcile VM drift
------------------

.. code-block:: bash

   aivm vm edit     # change the saved VM config fragment in $EDITOR
   aivm vm update   # reconcile live host/libvirt state against saved config

``vm update`` includes the managed nftables firewall. Changes to firewall
ports or policy are applied live and do not require restarting the VM.

Optional virtual TPM
--------------------

Create a new VM with a software TPM 2.0:

.. code-block:: bash

   aivm vm create --vm tpm-lab --tpm emulator

Add one to an existing managed VM without recreating its disk:

.. code-block:: bash

   aivm vm down
   aivm vm update --tpm emulator --dry_run
   aivm vm update --tpm emulator
   aivm vm up

``vm update --dry_run`` previews the inspection and conditional update workflow
without executing host or guest probes or writing configuration. Live drift,
host TPM support and restart requirements remain unknown until an actual run.

Creation and a successful update persist ``vm.tpm = "emulator"``. You can also
select it through ``aivm vm edit`` and apply it with ``aivm vm update``. The default is ``none``.
An omitted request never touches the existing device, and an explicit
``--tpm none`` is rejected with an error: replacement, removal and
TPM-state copying are not provided by this workflow.

The libvirt host needs ``swtpm`` and ``swtpm-tools`` with TPM 2.0
emulator / ``tpm-crb`` support. AIVM checks the selected daemon and does not
install packages or fall back to a weaker device. A physical host TPM and
``/dev/tpm*`` devices are not required for this software backend. To inspect
what the system daemon advertises:

.. code-block:: bash

   sudo virsh -c qemu:///system domcapabilities | sed -n '/<tpm /,/tpm>/p'

Look for ``emulator`` under ``backendModel``, ``2.0`` under ``backendVersion``,
and ``tpm-crb`` under ``model``. Missing values describe what libvirt has not
recognized; installing packages alone does not establish daemon support.
Older libvirt (including 8.0) omits ``backendVersion``. If the daemon advertises
``emulator`` and ``tpm-crb`` but omits this enum, AIVM verifies the local host's
TPM 2.0 support with ``swtpm socket --tpm2 --print-capabilities``. This selects
TPM 2.0 in the library and exits before creating sockets or persistent state.
Older ``swtpm_setup`` may also omit the newer ``tpm-2.0`` feature flag; that
absence alone does not mean TPM 2.0 is unavailable. A failed or invalid probe,
an explicitly empty version enum, or an enum excluding ``2.0`` stops the update.
The domain definition always requests ``version="2.0"`` and ``model="tpm-crb"``;
the probe never substitutes a weaker device.
An upgrade requires a cleanly shut-off VM without a managed-save image; it
preserves the UUID, disk, other devices and domain metadata. AIVM asks libvirt
to validate the new definition.
Deletion and recreation use ``virsh undefine --tpm`` whenever an emulated TPM
is present, including every undefine retry. Unsupported deletion flags fail
closed. Libvirt owns the TPM state and its removal; filesystem removal and
restart persistence still need validation on a real libvirt host. Current
coverage uses a simulated daemon and does not establish live-VM behavior.

Adding the device does not move existing identity keys into it or install guest
TPM tooling. A software vTPM is host-managed state: it does not protect against
an administrator who can copy that state. Broker use remains optional and needs
no TPM. Key generation, enrollment evidence and provider-backed TLS belong to
the independent secrets project's assurance work.

Run without sudo
----------------

.. code-block:: bash

   aivm host permissions check
   aivm host permissions setup
   aivm status            # header shows the active privilege mode

The default ``as-needed`` mode already prefers unprivileged execution and only
escalates where required, so most hosts need no ceremony: joining the
``libvirt`` group removes sudo from every ``virsh``/``virt-install`` call, and
a user-owned ``paths.base_dir`` removes it from image/disk/cloud-init file
work and from creating the bind-mount export directories. What remains is the
set of operations with no unprivileged form at all: ``nft``, ``apt-get``,
``mount --bind``, and ``umount``. ``aivm host permissions setup``
establishes the reusable host permissions and then reports what still needs
escalation. It does not
change your config: ``behavior.privilege_mode`` and ``firewall.enabled`` are
yours to set. Pass ``--persist`` to have it write the one value the host work
depends on, ``defaults.paths.base_dir``.

A global no-sudo policy is not exposed because managed nftables and new host
bind mounts still require root on the supported runtime.

State-changing hypervisor commands keep the same interactive approval prompts
they had under sudo, so unprivileged operation does not make destructive
operations promptless.

Workflow logging model
----------------------

``aivm`` command execution is organized around:

* nested intent context, which keeps the larger goal visible
* step/plan previews, which describe what the current sequence of commands is
  about to do and show the exact commands that will run
* raw commands, which remain visible for deeper inspection at higher verbosity

This is meant to make multi-command workflows easier to follow and safer to
approve than a stream of isolated sudo command prompts. All command execution
now flows through ``CommandManager`` with explicit intent/plan structure.

Interactive approval semantics:

* ``y`` approves the current block only
* ``a`` approves the current block and all later blocks
* ``s`` shows the full exact commands for the current block, then reprompts

Normal previews are intentionally readable and may abbreviate long shell blobs,
but the full exact commands can be shown before approval and are always logged
when they execute. For ``persistent`` and ``shared-root`` attachments, host-side
preparation is designed to avoid mutating ownership or permissions in the
user's source tree.

Get command tree
----------------

.. code-block:: bash

   aivm help tree
   aivm help plan
   aivm help raw
   aivm help completion

Related projects
----------------

See :doc:`alternatives` for related tools (Matchlock, JAI) and how their
tradeoffs compare with ``aivm``'s persistent-VM, attachment-first approach.
