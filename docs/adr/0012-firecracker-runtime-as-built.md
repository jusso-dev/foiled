# ADR 0012: Firecracker runtime as built

## Status

Accepted (24 Dec 2026). Issue #3. Amends [ADR 0002](0002-sandbox-runtime.md) (runtime), [ADR 0003](0003-network-isolation.md) (who applies network rules) and [ADR 0008](0008-sandbox-host-agent.md) (least privilege, testing). Related: #41 (host agent), #4 (network), #6 (images), #8 ([rotation](../rotation.md)), #9 (capture), #30 (emulators).

## Context

ADR 0002 chose Firecracker for internet-facing decoys and sketched the runtime before any of it ran. Building it on a real KVM host showed that some of the sketch was unsafe or did not work:

- The suggested unit checked the agent's VM spec in `ExecStartPre=` and then read the VM's UID from a file the agent can write. systemd reads that file again for each command, so a compromised agent could change the UID to 0 after the check.
- Every `Exec` line of a sandboxed unit gets its own mount namespace, so a network namespace made in `ExecStartPre=` does not exist in `ExecStart=`.
- The shipped ruleset published ports 80 and 443 to the first guest address before any guest was healthy.
- A guest killed without warning loses what is still in its page cache, which is often the file the attacker has just written.

## Decision

### Three units and one root helper

`foiled-hostd` has no privileges. Per decoy it may start and stop three systemd units, allowed by [one polkit rule](../../deploy/polkit/50-foiled-hostd.rules):

| Unit | Runs |
| --- | --- |
| [`foiled-jailer@<id8>`](../../deploy/systemd/foiled-jailer@.service) | `foiled-vmctl run`, which checks, stages and wires the VM, then becomes the jailer, which becomes Firecracker. One process, so the spec is read once. |
| [`foiled-capture@<id8>`](../../deploy/systemd/foiled-capture@.service) | `tcpdump` on `foil-<id8>`. A decoy is published only once packets are on disk, and stopped if recording ends for good. |
| [`foiled-publish@<id8>`](../../deploy/systemd/foiled-publish@.service) | `foiled-vmctl publish`: opens the ports after the health check. Bound to the VM, so the ports close when it ends for any reason. |

`foiled-vmctl` (`crates/vmctl`) is a small crate with no async runtime, no network client and no dependency on the agent. It takes only the short decoy id from its caller and decides everything else from files root owns:

| Rule | Where |
| --- | --- |
| The artefact is in `/etc/foiled/allowlist/`, with exactly the ports that entry names. An operator adds entries with `foiled-vmctl import`; the agent cannot. | `policy.rs` |
| The root image and guest kernel match their SHA-256 at every start. | `jail.rs` |
| UID, address, memory, disk and bandwidth come from `/etc/foiled/vmctl.toml` and the slot. | `policy.rs`, `state.rs` |
| `honeypot.nft` is loaded and no rule lets a new connection out of a decoy, other than to the resolver and proxy. | `ruleset.rs` |
| A generation runs at most once on this host, whatever the agent or the control plane asks. | `state.rs` |
| Nothing in a jail is trusted after its VM has run. A writable drive that is no longer the plain file root made is discarded. | `jail.rs` |

This replaces the plan in ADR 0003 for the agent to hold `CAP_NET_ADMIN` and edit nftables itself.

A check at start says nothing about later, so [`foiled-watchdog.timer`](../../deploy/systemd/foiled-watchdog.timer) repeats the ruleset check every 10 seconds as root. If it fails, IP forwarding goes off and every decoy stops. Restarting nftables stops them too.

### Network

The host side is as ADR 0003 describes: `foil-<id8>` holds the `.1` address of the decoy's /29. For a micro-VM it is one end of a veth pair rather than the tap. The other end is bridged to the tap inside a network namespace that has no address and no route, and the VMM runs there. A process that escapes the guest into Firecracker still has no network of its own.

### Guest

The root image is exported from the same OCI image the catalogue pins ([`build/rootfs/build-rootfs.sh`](../../build/rootfs/build-rootfs.sh)), with a small static init (`crates/guest-init`) added. It is attached read-only and shared by every VM that uses it. The init overlays it with a fresh writable drive per generation, runs the image's entry point as the image's user, and stops the VM when that process ends.

- **The writable drive is mounted synchronously**, so a completed write is on the host before the guest continues. Memory-mapped writes can still lag by a few seconds.
- **Logs come over the serial console.** A process without privileges writes them to a size-capped pair of files (32 MiB each) that the agent follows. They are attacker-controlled input.

### Emulators and modules run in micro-VMs too

ADR 0002 planned a host process under systemd for emulators and `runc` or gVisor for modules, and allowed a micro-VM for high-risk parsers. The micro-VM is now the only path on a Firecracker host, for both decoy kinds. It is a stronger boundary than either, there is one path to test instead of three, and a Redis emulator fits in 128 MiB. `foiled-emulator` (`crates/emulators`) serves one built-in profile and writes capture envelopes to the console; the agent replaces every identity field in them.

**Third-party modules are not ready to run.** The runtime would boot one from an image built the same way, but nothing in the guest puts the module's own log file on the console, and the agent does not apply the event mapping in its manifest (`foiled_emulators::manifest`). A Cowrie decoy would therefore record packets and no events. Its catalogue entry stays a draft with no pinned image, so it cannot be launched by accident. A decoy made of several containers (SNARE with TANNER) is not supported either.

### Stop, snapshot and restore

- **Stop kills.** The ports close, then the VMM gets `SIGKILL`. There is no pause, so Firecracker runs with no API socket at all (`--no-api`).
- **A forensic snapshot is the writable drive** of the stopped guest, copied read-only to `/var/lib/foiled/capture/forensics/<decoy_id>/g<generation>/` with a hashed manifest. It holds every change made to the image. **Guest memory is not captured**, so an implant that never touches disk is seen only in the packet capture and the logs.
- **Lost evidence is reported.** Containment never waits for a snapshot, but if one fails the job result says so, and the original drive stays in `/srv/jailer/evidence/` next to a file named `KEEP` instead of being wiped. Delete both once you have dealt with it.
- **There is no baseline restore.** Every rotation is a cold build from the image. A guest boots in a few seconds.

### Evidence upload

Finished packet capture files go straight to R2 ([ADR 0005](0005-capture-layer.md), #41). `tcpdump` reuses its file names, so the agent first renames each full file out of its reach, and never touches one it may still be writing. Every minute it hashes what is finished, asks `POST /v0/uploads` for a URL, sends the file, puts a small envelope with the `payload_ref` in its event buffer, and deletes the local copy. The object key and the event id both come from the content, so a repeat after a crash changes nothing.

The envelope is marked `evidence_object` in `data`. Its source is the guest's own address, so the control plane never treats it as an attacker: the attempt that was active at the time gains the `payload_ref`, and nothing else changes.

While uploads are off or failing, files stay on the host up to a cap, and the oldest go first. The cap is enforced while an upload runs.

**Forensic drives are not uploaded.** A whole guest drive is the most intrusive thing Foiled can hold. [Rotation](../rotation.md#forensic-snapshots) and [retention](../privacy-and-retention.md) give it a separate private bucket, 7 days, and an audited `forensics:read` scope, and the control plane has none of those yet. Until it does, drives stay on the sandbox host, readable only by `foiled-agent` and root. Nothing deletes them: an operator copies what is needed and removes the rest within the retention period.

**File diffs and quarantine are not built.** [ADR 0005](0005-capture-layer.md) lists the `filesystem` and `quarantine` channels as MVP. The control plane accepts events on both, but the agent produces neither: it does not compare the writable drive with the image, and it does not extract dropped files. Until it does, a file an attacker writes is found by examining the forensic drive by hand.

### Limits

The systemd unit sets memory, CPU and task limits, and the VMM stays in the unit's cgroup so that stopping the unit always reaches it. Firecracker's own rate limiters cap network and disk, and no file the VMM writes can grow past the size of its drive. Each decoy also has an event rate (2,000 at once, then 40 a second), so flooding one decoy cannot push the evidence of the others out of the buffer.

## Consequences

- `foiled-hostd` runs on a publicly exposed host with KVM. Without KVM it refuses to start, for edge sensors as well: a sensor with no KVM can only use the Docker lab runtime, which is refused on a public host.
- An operator has to approve each image on each host. That is deliberate: a compromised control plane and agent together still cannot run an image root has not seen.
- `foiled-vmctl` is privileged code that must stay small. A change to it needs a test for what it refuses.
- CI runs the whole path on every pull request ([`scripts/firecracker-lab.sh`](../../scripts/firecracker-lab.sh)): the shipped units and ruleset, a real attack from another network namespace, a guest that tries to get out, rotation, forensics and teardown. ADR 0008 said this could not be tested in CI; GitHub's Linux runners have KVM.
- The logging resolver and egress proxy from ADR 0003 are still set up by hand from its worked example. Without them a decoy has no DNS and no way out, which is safe.

## Alternatives considered

- **Give the agent `CAP_NET_ADMIN`.** Rejected: a compromised agent could then remove the rules that contain its decoys.
- **Pause and take a full Firecracker snapshot, with memory.** Deferred. It needs an API socket in the jail that the agent can reach, and snapshot files written by the VMM's own user. Worth a separate decision if memory-only implants turn out to matter.
- **Let the agent import images.** Rejected: it would make the root-owned allow-list a formality.
- **vsock for logs.** Rejected for now: one more device in the VMM, for something the serial console already does.
