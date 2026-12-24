//! Files for one VM: staged into the jail before it runs, and taken out of
//! it, as hostile data, after it has stopped.

use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown, lchown};
use std::path::Path;

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::layout::Layout;
use crate::policy::{Config, ImageEntry};
use crate::state::VmState;
use crate::{Context, Error, Result};

/// Names inside the jail root, as Firecracker sees them after the chroot.
pub const KERNEL: &str = "vmlinux";
pub const ROOTFS: &str = "rootfs.ext4";
pub const WRITABLE: &str = "rw.ext4";
pub const VM_CONFIG: &str = "vm.json";

/// Copy `from` to `to` (or nowhere) and return its SHA-256, so what was
/// checked is exactly what was written.
pub fn hash_copy(from: &Path, mut to: Option<&mut File>) -> Result<String> {
    let mut f = File::open(from).context(from.display())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).context(from.display())?;
        if n == 0 {
            return Ok(hex::encode(h.finalize()));
        }
        h.update(&buf[..n]);
        if let Some(out) = to.as_deref_mut() {
            out.write_all(&buf[..n]).context("copy")?;
        }
    }
}

fn new_file(path: &Path, mode: u32) -> Result<File> {
    let f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .context(path.display())?;
    f.set_permissions(Permissions::from_mode(mode))
        .context(path.display())?;
    Ok(f)
}

/// The guest MAC: QEMU's prefix, as most KVM guests have, plus the address.
fn mac(vm: &VmState) -> String {
    let o = vm.guest_v4.octets();
    format!("52:54:00:{:02x}:{:02x}:{:02x}", o[1], o[2], o[3])
}

/// Firecracker's configuration. No API socket, no vsock, no metadata
/// service: one network device, a read-only root and one writable drive.
pub fn vm_config(cfg: &Config, entry: &ImageEntry, vm: &VmState) -> serde_json::Value {
    let boot_args = format!(
        "console=ttyS0 quiet loglevel=1 reboot=k panic=1 pci=off ipv6.disable=1 init=/sbin/init \
         ip={}::{}:255.255.255.248:srv-{:04x}:eth0:off",
        vm.guest_v4,
        vm.gateway_v4,
        vm.slot + 0x1000,
    );
    // Token buckets refill once a second. A burst of two seconds is allowed.
    let bucket =
        |per_sec: u64| json!({"size": per_sec, "one_time_burst": per_sec, "refill_time": 1000});
    let net = || json!({ "bandwidth": bucket(u64::from(cfg.net_mbit) * 1_000_000 / 8) });
    let disk = json!({"bandwidth": bucket(100 << 20), "ops": bucket(5_000)});
    json!({
        "boot-source": { "kernel_image_path": KERNEL, "boot_args": boot_args },
        "machine-config": {
            "vcpu_count": cfg.vcpus,
            "mem_size_mib": entry.mem_mib.unwrap_or(cfg.mem_mib),
        },
        "drives": [
            {
                "drive_id": "root", "path_on_host": ROOTFS,
                "is_root_device": true, "is_read_only": true,
                "rate_limiter": disk,
            },
            {
                "drive_id": "data", "path_on_host": WRITABLE,
                "is_root_device": false, "is_read_only": false,
                "rate_limiter": disk,
            }
        ],
        "network-interfaces": [{
            "iface_id": "eth0", "guest_mac": mac(vm), "host_dev_name": "tap0",
            "rx_rate_limiter": net(), "tx_rate_limiter": net(),
        }],
        "entropy": {},
    })
}

/// Size of the writable drive, and the most the VMM may write to any file.
pub fn disk_bytes(cfg: &Config, entry: &ImageEntry) -> u64 {
    u64::from(entry.disk_mib.unwrap_or(cfg.disk_mib)) << 20
}

/// Build the jail root: a verified kernel and image, an empty writable
/// drive owned by the VM's UID, and the VM configuration.
pub fn stage(
    layout: &Layout,
    cfg: &Config,
    entry: &ImageEntry,
    vm: &VmState,
    id: &str,
    decoy_gid: u32,
) -> Result<()> {
    let root = layout.jail_root(id);
    if root.exists() {
        return Err(Error::new("a jail for this decoy already exists"));
    }
    fs::create_dir_all(&root).context(root.display())?;

    // Images are root-owned and read-only, so every jail shares one inode.
    // Hashed on each start: a disk fault or tampering must not go unseen.
    let image = layout.image(&entry.rootfs_sha256);
    if hash_copy(&image, None)? != entry.rootfs_sha256 {
        return Err(Error::new("image does not match its approved digest"));
    }
    fs::hard_link(&image, root.join(ROOTFS)).context("link image")?;

    let mut kernel = new_file(&root.join(KERNEL), 0o444)?;
    if hash_copy(&cfg.kernel, Some(&mut kernel))? != cfg.kernel_sha256 {
        return Err(Error::new("guest kernel does not match kernel_sha256"));
    }

    let rw = root.join(WRITABLE);
    new_file(&rw, 0o600)?
        .set_len(disk_bytes(cfg, entry))
        .context(rw.display())?;
    lchown(&rw, Some(vm.uid), Some(decoy_gid)).context(rw.display())?;

    let conf = serde_json::to_vec_pretty(&vm_config(cfg, entry, vm)).context("encode")?;
    new_file(&root.join(VM_CONFIG), 0o444)?
        .write_all(&conf)
        .context(VM_CONFIG)
}

/// Give the drive to the agent, if it is still the plain file root made.
fn hand_over(path: &Path, vm_uid: u32, agent: (u32, u32)) -> Result<()> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("open")?;
    let m = f.metadata().context("stat")?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != vm_uid {
        return Err(Error::new("it was replaced"));
    }
    f.set_permissions(Permissions::from_mode(0o400))
        .context("chmod")?;
    fchown(&f, Some(agent.0), Some(agent.1)).context("chown")
}

/// After the VM has stopped: hand its writable drive to the agent as
/// evidence, then delete the jail. The jail belonged to the VMM's UID, so a
/// drive that is not the plain file we created is not touched.
pub fn retire(layout: &Layout, id: &str, vm: Option<&VmState>, agent: (u32, u32)) -> Result<()> {
    let rw = layout.jail_root(id).join(WRITABLE);
    if let Some(vm) = vm
        && fs::symlink_metadata(&rw).is_ok()
    {
        let dir = layout.evidence(id, vm.generation);
        fs::create_dir_all(&dir).context(dir.display())?;
        // Moved out of the VMM's reach first, then judged by descriptor.
        // Renaming moves a link itself, never what it points at.
        let kept = dir.join(WRITABLE);
        fs::rename(&rw, &kept).context("keep the writable drive")?;
        if let Err(e) = hand_over(&kept, vm.uid, agent) {
            eprintln!("foiled-vmctl: {id}: writable drive not kept as evidence: {e}");
            fs::remove_file(&kept).context(kept.display())?;
            fs::remove_dir(&dir).context(dir.display())?;
        } else {
            // Last: from here on the directory is the agent's to empty, and
            // root does not write in it again.
            fs::set_permissions(&dir, Permissions::from_mode(0o700)).context(dir.display())?;
            lchown(&dir, Some(agent.0), Some(agent.1)).context(dir.display())?;
        }
    }
    let jail = layout.jail(id);
    match fs::remove_dir_all(&jail) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(Error(format!("{}: {e}", jail.display())))
        }
        _ => Ok(()),
    }
}

/// Remove evidence directories the agent has emptied. `remove_dir` refuses
/// anything that still holds a file and does not follow links.
pub fn sweep_evidence(layout: &Layout) {
    let base = layout.jail_base.join("evidence");
    for d in fs::read_dir(base).into_iter().flatten().flatten() {
        let _ = fs::remove_dir(d.path());
    }
}

/// Install an approved image: copy it under its own digest and add the
/// allow-list entry. An operator runs this; the agent cannot.
pub fn import(layout: &Layout, rootfs: &Path, entry: &ImageEntry) -> Result<()> {
    entry.check()?;
    let dir = layout.images();
    fs::create_dir_all(&dir).context(dir.display())?;
    let to = layout.image(&entry.rootfs_sha256);
    let tmp = to.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = new_file(&tmp, 0o444)?;
    if hash_copy(rootfs, Some(&mut f))? != entry.rootfs_sha256 {
        let _ = fs::remove_file(&tmp);
        return Err(Error::new(
            "image does not match rootfs_sha256 in its entry",
        ));
    }
    f.sync_all().context(tmp.display())?;
    fs::rename(&tmp, &to).context(to.display())?;
    let name = &hex::encode(Sha256::digest(entry.artefact.as_bytes()))[..16];
    let path = layout.allowlist().join(format!("{name}.json"));
    crate::state::write_file(
        &path,
        &serde_json::to_vec_pretty(entry).context("encode")?,
        0o640,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Port, Proto};
    use crate::state::slot_host;

    const ID: &str = "0a1b2c3d";

    fn me(dir: &Path) -> (u32, u32) {
        let m = fs::metadata(dir).unwrap();
        (m.uid(), m.gid())
    }

    struct Host {
        _dir: tempfile::TempDir,
        layout: Layout,
        cfg: Config,
        entry: ImageEntry,
        vm: VmState,
        ids: (u32, u32),
    }

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        for d in [layout.allowlist(), layout.run.clone()] {
            fs::create_dir_all(d).unwrap();
        }
        let kernel = dir.path().join("vmlinux");
        fs::write(&kernel, "kernel").unwrap();
        let mut cfg = Config::parse(&format!(
            "frontend_v4 = \"203.0.113.20\"\nkernel_sha256 = \"{}\"\ndisk_mib = 16",
            sha(b"kernel")
        ))
        .unwrap();
        cfg.kernel = kernel;
        let entry = ImageEntry {
            artefact: format!("sha256:{}", "a".repeat(64)),
            rootfs_sha256: sha(b"image"),
            ports: vec![Port {
                port: 8080,
                protocol: Proto::Tcp,
            }],
            mem_mib: None,
            disk_mib: None,
        };
        let src = dir.path().join("rootfs.ext4");
        fs::write(&src, "image").unwrap();
        import(&layout, &src, &entry).unwrap();
        let ids = me(dir.path());
        let vm = VmState {
            decoy_id: format!("{ID}4e5f60718293a4b5c6d7e8f9"),
            generation: 3,
            artefact: entry.artefact.clone(),
            rootfs_sha256: entry.rootfs_sha256.clone(),
            slot: 0,
            uid: ids.0,
            guest_v4: slot_host(0, 2),
            gateway_v4: slot_host(0, 1),
            frontend_v4: cfg.frontend_v4,
            ports: entry.ports.clone(),
            unpublished: false,
        };
        Host {
            _dir: dir,
            layout,
            cfg,
            entry,
            vm,
            ids,
        }
    }

    impl Host {
        fn stage(&self) -> Result<()> {
            stage(
                &self.layout,
                &self.cfg,
                &self.entry,
                &self.vm,
                ID,
                self.ids.1,
            )
        }
        fn retire(&self) -> Result<()> {
            retire(&self.layout, ID, Some(&self.vm), self.ids)
        }
        fn in_jail(&self, name: &str) -> std::path::PathBuf {
            self.layout.jail_root(ID).join(name)
        }
        fn kept(&self) -> std::path::PathBuf {
            self.layout.evidence(ID, 3).join(WRITABLE)
        }
    }

    #[test]
    fn imported_images_are_listed_and_staged_read_only() {
        let h = host();
        assert_eq!(
            crate::policy::load_allowlist(&h.layout).unwrap(),
            vec![h.entry.clone()]
        );
        h.stage().unwrap();
        for f in [ROOTFS, KERNEL, VM_CONFIG] {
            let mode = fs::metadata(h.in_jail(f)).unwrap().mode();
            assert_eq!(mode & 0o777, 0o444, "{f}");
        }
        assert_eq!(fs::metadata(h.in_jail(WRITABLE)).unwrap().len(), 16 << 20);
        assert!(h.stage().is_err(), "never stage over an existing jail");
    }

    #[test]
    fn a_changed_image_or_kernel_never_starts() {
        let h = host();
        let image = h.layout.image(&h.entry.rootfs_sha256);
        fs::set_permissions(&image, Permissions::from_mode(0o644)).unwrap();
        fs::write(&image, "tampered").unwrap();
        assert!(h.stage().unwrap_err().0.contains("approved digest"));

        let h = host();
        fs::write(&h.cfg.kernel, "other kernel").unwrap();
        assert!(h.stage().unwrap_err().0.contains("kernel_sha256"));

        let mut e = h.entry.clone();
        e.rootfs_sha256 = "c".repeat(64);
        assert!(import(&h.layout, &h.cfg.kernel, &e).is_err());
        assert!(!h.layout.image(&e.rootfs_sha256).exists());
    }

    #[test]
    fn the_vm_has_no_extra_devices() {
        let h = host();
        let v = vm_config(&h.cfg, &h.entry, &h.vm);
        for absent in ["vsock", "mmds-config", "balloon", "logger", "metrics"] {
            assert!(v.get(absent).is_none(), "{absent}");
        }
        assert_eq!(v["drives"][0]["is_read_only"], true);
        assert_eq!(v["drives"].as_array().unwrap().len(), 2);
        assert_eq!(v["network-interfaces"].as_array().unwrap().len(), 1);
        let args = v["boot-source"]["boot_args"].as_str().unwrap();
        assert!(args.contains("ip=10.85.1.2::10.85.1.1:255.255.255.248:"));
        assert!(args.contains("ipv6.disable=1"));
    }

    #[test]
    fn the_writable_drive_becomes_evidence_and_the_jail_goes() {
        let h = host();
        h.stage().unwrap();
        fs::write(h.in_jail(WRITABLE), "attacker data").unwrap();
        h.retire().unwrap();
        assert_eq!(fs::read(h.kept()).unwrap(), b"attacker data");
        assert!(!h.layout.jail(ID).exists());
        h.retire().unwrap();
        sweep_evidence(&h.layout);
        assert!(
            h.kept().exists(),
            "evidence is kept until the agent drops it"
        );
        fs::remove_file(h.kept()).unwrap();
        sweep_evidence(&h.layout);
        assert!(!h.layout.evidence(ID, 3).exists());
    }

    #[test]
    fn a_swapped_drive_cannot_hand_over_another_file() {
        // A symlink planted by an escaped VMM.
        let h = host();
        h.stage().unwrap();
        let target = h.layout.etc.join("secret");
        fs::write(&target, "secret").unwrap();
        fs::remove_file(h.in_jail(WRITABLE)).unwrap();
        std::os::unix::fs::symlink(&target, h.in_jail(WRITABLE)).unwrap();
        h.retire().unwrap();
        assert!(!h.kept().exists());
        assert_eq!(fs::read(&target).unwrap(), b"secret");

        // A hard link to the shared image.
        let h = host();
        h.stage().unwrap();
        fs::remove_file(h.in_jail(WRITABLE)).unwrap();
        fs::hard_link(h.in_jail(ROOTFS), h.in_jail(WRITABLE)).unwrap();
        h.retire().unwrap();
        assert!(!h.kept().exists());
        let image = h.layout.image(&h.entry.rootfs_sha256);
        assert_eq!(fs::metadata(image).unwrap().mode() & 0o777, 0o444);
    }
}
