//! Fixed host policy for Firecracker decoys (ADR 0002, ADR 0003).
//!
//! `foiled-hostd` runs without any privilege. It asks for a micro-VM by
//! writing a small [`policy::VmSpec`] and starting `foiled-jailer@<id>`
//! through systemd. That unit runs `foiled-vmctl` as root, which trusts
//! nothing in the spec: the artefact must be on the root-owned allow-list,
//! the ports must be the ones that list names, and the address, UID, paths,
//! kernel and limits are all chosen here.
//!
//! The rules that keep root safe from a compromised agent or VMM:
//!
//! - The agent's spec is read once, without following a symlink.
//! - Root only ever writes below directories root owns ([`layout::Layout`]).
//! - A jail is hostile once its VM has run: nothing in it is followed.
//! - A generation runs at most once (`docs/rotation.md`, rule 2).

pub mod jail;
pub mod layout;
pub mod net;
pub mod policy;
pub mod ruleset;
pub mod state;

/// A refusal or failure, worded for the job result an operator reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl Error {
    pub fn new(m: impl Into<String>) -> Self {
        Error(m.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Attach what was being done to an I/O or parse error.
pub trait Context<T> {
    fn context(self, what: impl std::fmt::Display) -> Result<T>;
}

impl<T, E: std::fmt::Display> Context<T> for std::result::Result<T, E> {
    fn context(self, what: impl std::fmt::Display) -> Result<T> {
        self.map_err(|e| Error(format!("{what}: {e}")))
    }
}
