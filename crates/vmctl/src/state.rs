//! Root-owned state: which slot each VM holds, and which generations of
//! each decoy have already run.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::layout::Layout;
use crate::policy::Port;
use crate::{Context, Error, Result};

/// One UID and one /29 per slot. The UID range is documented as 1,000 wide.
pub const MAX_SLOTS: u32 = 1000;
/// A released slot rests this long so conntrack and ARP entries for its
/// address age out before another decoy gets it (ADR 0003).
pub const SLOT_COOL_DOWN_MS: i64 = 60_000;

/// One running VM, for the agent (read only) and later `vmctl` steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmState {
    pub decoy_id: String,
    pub generation: u32,
    pub artefact: String,
    pub rootfs_sha256: String,
    pub slot: u32,
    pub uid: u32,
    pub guest_v4: Ipv4Addr,
    pub gateway_v4: Ipv4Addr,
    pub frontend_v4: Ipv4Addr,
    pub ports: Vec<Port>,
    /// Its ports have been closed once, so they never open again.
    #[serde(default)]
    pub unpublished: bool,
}

/// Slot `n` is `10.85.1.0 + 8n`: `.1` is the host, `.2` the guest.
pub fn slot_net(slot: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 85, 1, 0)) + 8 * slot)
}

pub fn slot_host(slot: u32, host: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(slot_net(slot)) + host)
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slots {
    /// Short id to slot.
    used: BTreeMap<String, u32>,
    /// Slot to release time, Unix ms.
    released: BTreeMap<u32, i64>,
}

impl Slots {
    pub fn load(layout: &Layout) -> Result<Self> {
        read_json(&layout.slots()).map(Option::unwrap_or_default)
    }

    pub fn save(&self, layout: &Layout) -> Result<()> {
        write_json(&layout.slots(), self, 0o600)
    }

    pub fn allocate(&mut self, id: &str, now: i64) -> Result<u32> {
        if self.used.contains_key(id) {
            return Err(Error::new("decoy already holds a network slot"));
        }
        // A clock that jumped backwards must not strand a slot for ever.
        self.released
            .retain(|_, at| (0..SLOT_COOL_DOWN_MS).contains(&(now - *at)));
        let slot = (0..MAX_SLOTS)
            .find(|s| !self.released.contains_key(s) && !self.used.values().any(|u| u == s))
            .ok_or_else(|| Error::new("no free network slot on this host"))?;
        self.used.insert(id.to_string(), slot);
        Ok(slot)
    }

    pub fn release(&mut self, id: &str, now: i64) {
        if let Some(slot) = self.used.remove(id) {
            self.released.insert(slot, now);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LastRun {
    decoy_id: String,
    generation: u32,
}

/// Record that `generation` of `decoy_id` is about to run, or refuse if that
/// generation (or a later one) already has. This is what stops a bug or a
/// forged instruction from bringing back a guest that may be compromised.
pub fn claim_generation(layout: &Layout, id: &str, decoy_id: &str, generation: u32) -> Result<()> {
    let path = layout.generation(id);
    if let Some(last) = read_json::<LastRun>(&path)? {
        if last.decoy_id != decoy_id {
            return Err(Error::new(
                "another decoy with the same short id has run on this host",
            ));
        }
        if generation <= last.generation {
            return Err(Error(format!(
                "generation {generation} may not run: generation {} already has",
                last.generation
            )));
        }
    }
    write_json(
        &path,
        &LastRun {
            decoy_id: decoy_id.into(),
            generation,
        },
        0o600,
    )
}

/// Hold the host-wide lock until the returned file is dropped.
pub fn lock(layout: &Layout) -> Result<File> {
    let path = layout.lock();
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .context(path.display())?;
    f.lock().context(path.display())?;
    Ok(f)
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map(Some).context(path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error(format!("{}: {e}", path.display()))),
    }
}

/// Replace a file in a root-owned directory in one step.
pub fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .context(tmp.display())?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path))
        // Without this a crash can bring the old file back, and with it a
        // generation that has already run.
        .and_then(|()| match path.parent() {
            Some(dir) => File::open(dir)?.sync_all(),
            None => Ok(()),
        })
        .context(path.display())
}

pub fn write_json<T: Serialize>(path: &Path, value: &T, mode: u32) -> Result<()> {
    write_file(path, &serde_json::to_vec(value).context("encode")?, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let l = Layout::under(dir.path());
        std::fs::create_dir_all(&l.run).unwrap();
        std::fs::create_dir_all(l.generation("x").parent().unwrap()).unwrap();
        (dir, l)
    }

    #[test]
    fn slots_follow_the_address_plan() {
        assert_eq!(slot_host(0, 1), Ipv4Addr::new(10, 85, 1, 1));
        assert_eq!(slot_host(0, 2), Ipv4Addr::new(10, 85, 1, 2));
        assert_eq!(slot_host(1, 2), Ipv4Addr::new(10, 85, 1, 10));
        assert_eq!(slot_host(31, 2), Ipv4Addr::new(10, 85, 1, 250));
        assert_eq!(slot_host(32, 1), Ipv4Addr::new(10, 85, 2, 1));
        let last = slot_host(MAX_SLOTS - 1, 7).octets();
        assert_eq!((last[0], last[1]), (10, 85), "stays in the honeypot range");
    }

    #[test]
    fn slots_are_unique_and_rest_after_release() {
        let mut s = Slots::default();
        assert_eq!(s.allocate("aaaaaaaa", 0), Ok(0));
        assert_eq!(s.allocate("bbbbbbbb", 0), Ok(1));
        assert!(s.allocate("aaaaaaaa", 0).is_err(), "one slot per decoy");
        s.release("aaaaaaaa", 1_000);
        assert_eq!(s.allocate("cccccccc", 2_000), Ok(2), "0 is resting");
        assert_eq!(s.allocate("dddddddd", 1_000 + SLOT_COOL_DOWN_MS), Ok(0));
        s.release("dddddddd", 500_000);
        assert_eq!(s.allocate("eeeeeeee", 10), Ok(0), "clock went backwards");
    }

    #[test]
    fn slots_run_out_rather_than_overlap() {
        let mut s = Slots::default();
        for i in 0..MAX_SLOTS {
            s.allocate(&format!("{i:08x}"), 0).unwrap();
        }
        assert!(s.allocate("ffffffff", 0).is_err());
    }

    #[test]
    fn a_generation_runs_once_and_never_goes_back() {
        let (_d, l) = layout();
        let decoy = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        claim_generation(&l, "0a1b2c3d", decoy, 1).unwrap();
        assert!(claim_generation(&l, "0a1b2c3d", decoy, 1).is_err());
        claim_generation(&l, "0a1b2c3d", decoy, 4).unwrap();
        assert!(claim_generation(&l, "0a1b2c3d", decoy, 3).is_err());
        let twin = "0a1b2c3dffffffffffffffffffffffff";
        assert!(claim_generation(&l, "0a1b2c3d", twin, 9).is_err());
        std::fs::write(l.generation("0a1b2c3d"), "{").unwrap();
        assert!(
            claim_generation(&l, "0a1b2c3d", decoy, 9).is_err(),
            "an unreadable record is not a clean slate"
        );
    }

    #[test]
    fn state_survives_a_round_trip() {
        let (_d, l) = layout();
        let mut s = Slots::load(&l).unwrap();
        s.allocate("aaaaaaaa", 5).unwrap();
        s.save(&l).unwrap();
        assert_eq!(Slots::load(&l).unwrap(), s);
        let _held = lock(&l).unwrap();
    }
}
