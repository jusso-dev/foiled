//! Where things live on a sandbox host (`docs/deploy/vps.md`).

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// The host side of one decoy is keyed by the first 8 hex characters of its
/// id, so that `foil-<id>` fits a Linux interface name (ADR 0003).
pub const SHORT_ID_LEN: usize = 8;

/// The short id for a decoy id, or `None` when the id does not start with 8
/// lowercase hex characters. Decoy ids are UUIDs without dashes.
pub fn short_id(decoy_id: &str) -> Option<&str> {
    decoy_id.get(..SHORT_ID_LEN).filter(|s| is_short_id(s))
}

pub fn is_short_id(s: &str) -> bool {
    s.len() == SHORT_ID_LEN && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// Root-owned policy: `vmctl.toml` and `allowlist/`.
    pub etc: PathBuf,
    /// Root-owned, readable by the agent: live VM state and last errors.
    pub run: PathBuf,
    /// Root-owned: jails, images, generation records and evidence.
    pub jail_base: PathBuf,
    /// Written by the agent: one directory per decoy. Never trusted.
    pub decoys: PathBuf,
    /// Who must own the policy files: root, or the user running the tests.
    pub owner: u32,
}

impl Default for Layout {
    fn default() -> Self {
        Layout {
            etc: "/etc/foiled".into(),
            run: "/run/foiled-vm".into(),
            jail_base: "/srv/jailer".into(),
            decoys: "/var/lib/foiled/guests/decoys".into(),
            owner: 0,
        }
    }
}

impl Layout {
    /// The same tree below `root`, for tests.
    pub fn under(root: &std::path::Path) -> Self {
        Layout {
            etc: root.join("etc"),
            run: root.join("run"),
            jail_base: root.join("jailer"),
            decoys: root.join("decoys"),
            owner: std::fs::metadata(root).map_or(0, |m| m.uid()),
        }
    }

    pub fn config(&self) -> PathBuf {
        self.etc.join("vmctl.toml")
    }
    pub fn allowlist(&self) -> PathBuf {
        self.etc.join("allowlist")
    }
    pub fn decoy(&self, id: &str) -> PathBuf {
        self.decoys.join(id)
    }
    pub fn spec(&self, id: &str) -> PathBuf {
        self.decoy(id).join("spec.json")
    }
    /// Serial console output, written with the agent's own UID.
    pub fn console(&self, id: &str, generation: u32) -> PathBuf {
        self.decoy(id).join(format!("console-g{generation}.log"))
    }
    pub fn state(&self, id: &str) -> PathBuf {
        self.run.join(format!("{id}.json"))
    }
    /// Why the last run failed, for the job result.
    pub fn error(&self, id: &str) -> PathBuf {
        self.run.join(format!("{id}.error"))
    }
    pub fn slots(&self) -> PathBuf {
        self.run.join("slots.json")
    }
    pub fn lock(&self) -> PathBuf {
        self.run.join("lock")
    }
    pub fn images(&self) -> PathBuf {
        self.jail_base.join("images")
    }
    pub fn image(&self, rootfs_sha256: &str) -> PathBuf {
        self.images().join(format!("{rootfs_sha256}.ext4"))
    }
    pub fn generation(&self, id: &str) -> PathBuf {
        self.jail_base
            .join("generations")
            .join(format!("{id}.json"))
    }
    /// `<base>/firecracker/<id>`, the path the jailer derives itself.
    pub fn jail(&self, id: &str) -> PathBuf {
        self.jail_base.join("firecracker").join(id)
    }
    pub fn jail_root(&self, id: &str) -> PathBuf {
        self.jail(id).join("root")
    }
    /// The writable drive of a stopped generation, handed to the agent.
    pub fn evidence(&self, id: &str, generation: u32) -> PathBuf {
        self.jail_base
            .join("evidence")
            .join(format!("{id}-g{generation}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_ids_are_eight_lowercase_hex() {
        assert_eq!(
            short_id("0a1b2c3d4e5f60718293a4b5c6d7e8f9"),
            Some("0a1b2c3d")
        );
        for bad in [
            "",
            "0a1b2c3",
            "0A1B2C3D",
            "../../et",
            "dcy-0001",
            "0a1b2c3é",
        ] {
            assert_eq!(short_id(bad), None, "{bad}");
        }
        assert!(format!("foil-{}", "0a1b2c3d").len() <= 15);
    }
}
