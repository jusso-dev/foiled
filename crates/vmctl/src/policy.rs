//! What a micro-VM on this host may be. Pure checks, no side effects.

use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::layout::{Layout, short_id};
use crate::{Context, Error, Result};

/// The agent's spec is a few hundred bytes. Anything larger is not one.
const MAX_SPEC_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    pub port: u16,
    pub protocol: Proto,
}

/// What the agent asks for. Untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmSpec {
    pub decoy_id: String,
    pub generation: u32,
    /// The allow-listed artefact, exactly as the signed job names it.
    pub artefact: String,
    pub ports: Vec<Port>,
}

/// One approved image: `allowlist/<name>.json`, root-owned. Written by
/// `foiled-vmctl import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageEntry {
    /// `sha256:<hex>`, `emulator:<id>/<profile>` or
    /// `module:<id>/<profile>@sha256:<hex>`, as in `hostd.toml`.
    pub artefact: String,
    /// SHA-256 of the ext4 root image built from that artefact.
    pub rootfs_sha256: String,
    /// The ports in the catalogue entry. Nothing else is ever published.
    pub ports: Vec<Port>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_mib: Option<u32>,
}

/// `/etc/foiled/vmctl.toml`, root-owned.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The decoy frontend address, the same one `honeypot.nft` defines.
    pub frontend_v4: Ipv4Addr,
    pub kernel_sha256: String,
    #[serde(default = "default_kernel")]
    pub kernel: PathBuf,
    #[serde(default = "default_firecracker")]
    pub firecracker: PathBuf,
    #[serde(default = "default_jailer")]
    pub jailer: PathBuf,
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,
    #[serde(default = "default_mem")]
    pub mem_mib: u32,
    #[serde(default = "default_disk")]
    pub disk_mib: u32,
    /// First UID of the reserved per-VM range. One UID per slot.
    #[serde(default = "default_uid_base")]
    pub uid_base: u32,
    /// Bandwidth cap for each direction of a guest's network device.
    #[serde(default = "default_net_mbit")]
    pub net_mbit: u32,
}

fn default_kernel() -> PathBuf {
    "/usr/local/lib/foiled/vmlinux".into()
}
fn default_firecracker() -> PathBuf {
    "/usr/local/lib/foiled/firecracker".into()
}
fn default_jailer() -> PathBuf {
    "/usr/local/lib/foiled/jailer".into()
}
fn default_vcpus() -> u8 {
    1
}
fn default_mem() -> u32 {
    256
}
fn default_disk() -> u32 {
    512
}
fn default_uid_base() -> u32 {
    200_000
}
fn default_net_mbit() -> u32 {
    20
}

/// The unit's `MemoryMax` leaves room for this much guest memory plus the
/// VMM's own overhead.
pub const MAX_MEM_MIB: u32 = 2048;
/// A forensic copy has to fit in one 5 GiB upload.
pub const MAX_DISK_MIB: u32 = 4096;

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Policy only counts if nobody but root could have written it. An operator
/// who makes `/etc/foiled` writable for some other file would otherwise hand
/// the agent its own allow-list.
pub fn check_trusted(layout: &Layout, path: &Path) -> Result<()> {
    let m = std::fs::symlink_metadata(path).context(path.display())?;
    if m.uid() != layout.owner || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
        return Err(Error(format!(
            "{} must be owned by root and writable by nobody else",
            path.display()
        )));
    }
    Ok(())
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let c: Config = toml::from_str(text).context("vmctl.toml")?;
        if !is_sha256(&c.kernel_sha256) {
            return Err(Error::new(
                "vmctl.toml: kernel_sha256 must be 64 lowercase hex characters",
            ));
        }
        // The jailer needs `firecracker` in the name and derives the chroot
        // path from it (`Layout::jail`).
        if c.firecracker.file_name().and_then(|n| n.to_str()) != Some("firecracker") {
            return Err(Error::new(
                "vmctl.toml: the firecracker binary must be named `firecracker`",
            ));
        }
        if !(1..=8).contains(&c.vcpus) {
            return Err(Error::new("vmctl.toml: vcpus must be 1 to 8"));
        }
        check_size("vmctl.toml", c.mem_mib, c.disk_mib)?;
        // The last UID (all bits set) means "no change" to the kernel.
        let last = c.uid_base.checked_add(crate::state::MAX_SLOTS);
        if c.uid_base < 100_000 || last.is_none() {
            return Err(Error::new(
                "vmctl.toml: uid_base must be 100000 or more, clear of real accounts, with room for 1000 UIDs",
            ));
        }
        if c.net_mbit == 0 || c.frontend_v4.is_unspecified() || c.frontend_v4.is_loopback() {
            return Err(Error::new(
                "vmctl.toml: net_mbit and frontend_v4 must be set to real values",
            ));
        }
        Ok(c)
    }

    pub fn load(layout: &Layout) -> Result<Self> {
        let path = layout.config();
        check_trusted(layout, &layout.etc)?;
        check_trusted(layout, &path)?;
        let text = std::fs::read_to_string(&path).context(path.display())?;
        Self::parse(&text)
    }
}

fn check_size(what: &str, mem: u32, disk: u32) -> Result<()> {
    if !(64..=MAX_MEM_MIB).contains(&mem) || !(16..=MAX_DISK_MIB).contains(&disk) {
        return Err(Error(format!(
            "{what}: mem_mib must be 64 to {MAX_MEM_MIB} and disk_mib 16 to {MAX_DISK_MIB}"
        )));
    }
    Ok(())
}

impl ImageEntry {
    pub fn check(&self) -> Result<()> {
        let bad = |m: &str| Err(Error(format!("allow-list entry {}: {m}", self.artefact)));
        if self.artefact.is_empty() || self.artefact.len() > 256 {
            return bad("artefact must be 1 to 256 characters");
        }
        if !is_sha256(&self.rootfs_sha256) {
            return bad("rootfs_sha256 must be 64 lowercase hex characters");
        }
        if self.ports.is_empty() || self.ports.len() > 16 || self.ports.iter().any(|p| p.port == 0)
        {
            return bad("needs 1 to 16 ports");
        }
        check_size(
            &self.artefact,
            self.mem_mib.unwrap_or(default_mem()),
            self.disk_mib.unwrap_or(default_disk()),
        )
    }
}

/// Every entry in the root-owned allow-list directory. One bad file fails
/// the lot: a host whose policy cannot be read runs nothing.
pub fn load_allowlist(layout: &Layout) -> Result<Vec<ImageEntry>> {
    let dir = layout.allowlist();
    check_trusted(layout, &layout.etc)?;
    check_trusted(layout, &dir)?;
    let mut out: Vec<ImageEntry> = Vec::new();
    for f in std::fs::read_dir(&dir).context(dir.display())? {
        let path = f.context(dir.display())?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        check_trusted(layout, &path)?;
        let text = std::fs::read_to_string(&path).context(path.display())?;
        let e: ImageEntry = serde_json::from_str(&text).context(path.display())?;
        e.check()?;
        if out.iter().any(|o| o.artefact == e.artefact) {
            return Err(Error(format!(
                "allow-list names {} more than once",
                e.artefact
            )));
        }
        out.push(e);
    }
    Ok(out)
}

/// Read the agent's spec once. The final component must be a regular file,
/// and parse errors never quote its content.
pub fn read_spec(path: &Path) -> Result<VmSpec> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("VM spec")?;
    if !f.metadata().context("VM spec")?.is_file() {
        return Err(Error::new("VM spec is not a regular file"));
    }
    let mut text = Vec::new();
    f.take(MAX_SPEC_BYTES + 1)
        .read_to_end(&mut text)
        .context("VM spec")?;
    if text.len() as u64 > MAX_SPEC_BYTES {
        return Err(Error::new("VM spec is too large"));
    }
    serde_json::from_slice(&text).map_err(|_| Error::new("VM spec is not valid"))
}

/// Check a spec for the unit instance `id` against the allow-list. Returns
/// the approved entry, whose ports and image are used from here on.
pub fn approve<'a>(id: &str, spec: &VmSpec, list: &'a [ImageEntry]) -> Result<&'a ImageEntry> {
    if short_id(&spec.decoy_id) != Some(id)
        || spec.decoy_id.len() > 64
        || !spec.decoy_id.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(Error::new("VM spec names another decoy"));
    }
    if spec.generation == 0 {
        return Err(Error::new("VM spec has no generation"));
    }
    let entry = list
        .iter()
        .find(|e| e.artefact == spec.artefact)
        .ok_or_else(|| {
            Error::new("artefact has no approved image on this host (foiled-vmctl import)")
        })?;
    let sorted = |p: &[Port]| {
        let mut p = p.to_vec();
        p.sort();
        p.dedup();
        p
    };
    if sorted(&spec.ports) != sorted(&entry.ports) {
        return Err(Error::new(
            "requested ports differ from the approved image's ports",
        ));
    }
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0a1b2c3d";

    fn tcp(port: u16) -> Port {
        Port {
            port,
            protocol: Proto::Tcp,
        }
    }

    fn entry() -> ImageEntry {
        ImageEntry {
            artefact: format!("sha256:{}", "a".repeat(64)),
            rootfs_sha256: "b".repeat(64),
            ports: vec![tcp(8080), tcp(22)],
            mem_mib: None,
            disk_mib: None,
        }
    }

    fn spec() -> VmSpec {
        VmSpec {
            decoy_id: format!("{ID}4e5f60718293a4b5c6d7e8f9"),
            generation: 1,
            artefact: entry().artefact,
            ports: vec![tcp(22), tcp(8080)],
        }
    }

    #[test]
    fn approves_only_listed_artefacts_with_their_own_ports() {
        let list = [entry()];
        assert_eq!(approve(ID, &spec(), &list), Ok(&list[0]));

        let mut s = spec();
        s.artefact = format!("sha256:{}", "c".repeat(64));
        assert!(approve(ID, &s, &list).unwrap_err().0.contains("approved"));

        for ports in [vec![], vec![tcp(22)], vec![tcp(22), tcp(8080), tcp(2222)]] {
            let mut s = spec();
            s.ports = ports;
            assert!(approve(ID, &s, &list).unwrap_err().0.contains("ports"));
        }
        let mut s = spec();
        s.ports[0].protocol = Proto::Udp;
        assert!(approve(ID, &s, &list).is_err(), "protocol counts too");
    }

    #[test]
    fn a_spec_only_speaks_for_its_own_unit() {
        let list = [entry()];
        for id in ["ffffffff", "0a1b2c3", ""] {
            assert!(approve(id, &spec(), &list).is_err(), "{id}");
        }
        for decoy in ["0a1b2c3d/../../etc", "0a1b2c3d\n", "0a1b2c3"] {
            let mut s = spec();
            s.decoy_id = decoy.into();
            assert!(approve(ID, &s, &list).is_err(), "{decoy:?}");
        }
        let mut s = spec();
        s.generation = 0;
        assert!(approve(ID, &s, &list).is_err());
    }

    #[test]
    fn specs_are_read_without_following_links_or_echoing_content() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        std::fs::write(&real, serde_json::to_vec(&spec()).unwrap()).unwrap();
        assert_eq!(read_spec(&real), Ok(spec()));

        let link = dir.path().join("spec.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_spec(&link).is_err(), "symlink");
        assert!(read_spec(dir.path()).is_err(), "directory");

        std::fs::write(&real, "root:x:secret").unwrap();
        assert_eq!(read_spec(&real).unwrap_err().0, "VM spec is not valid");
        std::fs::write(&real, vec![b' '; MAX_SPEC_BYTES as usize + 1]).unwrap();
        assert_eq!(read_spec(&real).unwrap_err().0, "VM spec is too large");
    }

    #[test]
    fn a_broken_allowlist_approves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        assert!(load_allowlist(&layout).is_err(), "missing directory");
        std::fs::create_dir_all(layout.allowlist()).unwrap();
        assert_eq!(load_allowlist(&layout), Ok(vec![]));
        let put = |name: &str, e: &ImageEntry| {
            std::fs::write(
                layout.allowlist().join(name),
                serde_json::to_vec(e).unwrap(),
            )
            .unwrap();
        };
        put("a.json", &entry());
        std::fs::write(layout.allowlist().join("README"), "notes").unwrap();
        assert_eq!(load_allowlist(&layout).unwrap().len(), 1);
        put("b.json", &entry());
        assert!(load_allowlist(&layout).unwrap_err().0.contains("once"));
        let mut e = entry();
        e.artefact = "emulator:redis/redis-7.0".into();
        e.rootfs_sha256 = "../../etc/shadow".into();
        put("b.json", &e);
        assert!(load_allowlist(&layout).is_err(), "bad digest");
    }

    #[test]
    fn policy_somebody_else_could_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut layout = Layout::under(dir.path());
        std::fs::create_dir_all(layout.allowlist()).unwrap();
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        assert!(load_allowlist(&layout).is_ok());
        for open in [layout.etc.clone(), layout.allowlist()] {
            mode(&open, 0o775);
            assert!(load_allowlist(&layout).is_err(), "{}", open.display());
            mode(&open, 0o755);
        }
        let file = layout.allowlist().join("a.json");
        std::fs::write(&file, serde_json::to_vec(&entry()).unwrap()).unwrap();
        mode(&file, 0o666);
        assert!(load_allowlist(&layout).is_err());
        mode(&file, 0o640);
        assert!(load_allowlist(&layout).is_ok());
        layout.owner += 1;
        assert!(
            load_allowlist(&layout)
                .unwrap_err()
                .0
                .contains("owned by root")
        );
    }

    #[test]
    fn config_defaults_and_refusals() {
        let base = format!(
            "frontend_v4 = \"203.0.113.20\"\nkernel_sha256 = \"{}\"\n",
            "d".repeat(64)
        );
        let c = Config::parse(&base).unwrap();
        assert_eq!((c.vcpus, c.mem_mib, c.disk_mib), (1, 256, 512));
        assert_eq!(c.uid_base, 200_000);
        for bad in [
            "uid_base = 0",
            "uid_base = 4294967295",
            "uid_base = 4294966296",
            "vcpus = 0",
            "mem_mib = 1",
            "mem_mib = 999999",
            "net_mbit = 0",
            "firecracker = \"/tmp/fc\"",
            "extra = 1",
        ] {
            assert!(Config::parse(&format!("{base}{bad}\n")).is_err(), "{bad}");
        }
        assert!(Config::parse("frontend_v4 = \"203.0.113.20\"\nkernel_sha256 = \"x\"").is_err());
    }

    #[test]
    fn shipped_example_parses() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/vmctl.example.toml"
        ))
        .unwrap();
        // The example ships a placeholder digest, so it cannot be used as is.
        assert!(Config::parse(&text).is_err());
        let text = text.replace("<sha256 of the guest kernel>", &"d".repeat(64));
        assert!(Config::parse(&text).is_ok());
    }
}
