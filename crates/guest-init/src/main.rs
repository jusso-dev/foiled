//! PID 1 inside a micro-VM (ADR 0002). Installed as `/sbin/init` in the
//! read-only root image by `build/rootfs/build-rootfs.sh`.
//!
//! 1. Overlay the writable drive (`/dev/vdb`) on the read-only root, so every
//!    change an attacker makes lands on the drive the host keeps as evidence.
//! 2. Run the image's own entry point as its own user, with its output on
//!    the serial console, which is how the host reads the decoy's log.
//! 3. When that process ends, stop the VM. The host rebuilds it from the
//!    image and never restarts it in place.
//!
//! Addresses come from the kernel's `ip=` argument, so there is no DHCP
//! client and no network code here.

// Everything here runs on Linux only. Other targets build it for the tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use serde::Deserialize;

/// `/etc/init.json`, written by the image builder from the OCI config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    argv: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default = "root_dir")]
    cwd: String,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
}

fn root_dir() -> String {
    "/".into()
}

fn parse(text: &str) -> Result<Entry, String> {
    let e: Entry = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if e.argv.first().is_none_or(String::is_empty) {
        return Err("no command".into());
    }
    Ok(e)
}

/// `KEY=value` pairs. A value may hold `=`; an entry without one is skipped.
fn env_pairs(env: &[String]) -> impl Iterator<Item = (&str, &str)> {
    env.iter()
        .filter_map(|e| e.split_once('='))
        .filter(|(k, _)| !k.is_empty())
}

#[cfg(target_os = "linux")]
mod vm {
    use std::fs::{self, File, OpenOptions};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
    use rustix::process::{WaitOptions, pivot_root, wait};
    use rustix::system::{RebootCommand, reboot};

    use super::{Entry, env_pairs, parse};

    type Res<T> = Result<T, String>;

    fn at<T, E: std::fmt::Display>(what: &str, r: Result<T, E>) -> Res<T> {
        r.map_err(|e| format!("{what}: {e}"))
    }

    fn mount_fs(source: &str, target: &str, kind: &str, flags: MountFlags, data: &str) -> Res<()> {
        let data = std::ffi::CString::new(data).map_err(|e| e.to_string())?;
        at(
            target,
            mount(
                source,
                target,
                kind,
                flags,
                (!data.is_empty()).then_some(data.as_c_str()),
            ),
        )
    }

    fn quiet() -> MountFlags {
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC
    }

    /// Swap the read-only root for an overlay backed by the writable drive.
    fn overlay_root() -> Res<()> {
        // Scratch mount points in memory: the root image cannot be written.
        mount_fs("tmpfs", "/mnt", "tmpfs", quiet(), "mode=0700")?;
        for d in ["/mnt/rw", "/mnt/root"] {
            at(d, fs::create_dir(d))?;
        }
        // Synchronous: the host kills this VM without warning, and a write
        // still in the guest's page cache would be lost as evidence.
        let flags = MountFlags::NODEV | MountFlags::SYNCHRONOUS;
        mount_fs("/dev/vdb", "/mnt/rw", "ext4", flags, "")?;
        for d in ["/mnt/rw/upper", "/mnt/rw/work"] {
            at(d, fs::create_dir_all(d))?;
        }
        mount_fs(
            "overlay",
            "/mnt/root",
            "overlay",
            MountFlags::empty(),
            "lowerdir=/,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work",
        )?;
        at("chdir", std::env::set_current_dir("/mnt/root"))?;
        // Stack the old root on the new one, then detach it.
        at("pivot_root", pivot_root(".", "."))?;
        at("detach old root", unmount(".", UnmountFlags::DETACH))?;
        at("chdir", std::env::set_current_dir("/"))
    }

    fn start() -> Res<std::process::Child> {
        let text = at("/etc/init.json", fs::read_to_string("/etc/init.json"))?;
        let entry: Entry = at("/etc/init.json", parse(&text))?;
        overlay_root()?;
        for d in ["/proc", "/sys", "/dev", "/tmp"] {
            let _ = fs::create_dir(d);
        }
        mount_fs("proc", "/proc", "proc", quiet(), "")?;
        mount_fs("sysfs", "/sys", "sysfs", quiet() | MountFlags::RDONLY, "")?;
        mount_fs(
            "devtmpfs",
            "/dev",
            "devtmpfs",
            MountFlags::NOSUID,
            "mode=0755",
        )?;
        at("/dev/pts", fs::create_dir_all("/dev/pts"))?;
        mount_fs(
            "devpts",
            "/dev/pts",
            "devpts",
            MountFlags::NOSUID | MountFlags::NOEXEC,
            "mode=0620,ptmxmode=0666",
        )?;
        // The decoy binds its product's real port without being root.
        at(
            "ip_unprivileged_port_start",
            fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", "0"),
        )?;
        // The logging resolver (ADR 0003). An image may ship this as a link.
        // It answers at once or not at all, and many servers look a name up
        // before they listen, so do not sit through the default 15 seconds.
        let _ = fs::remove_file("/etc/resolv.conf");
        at(
            "/etc/resolv.conf",
            fs::write(
                "/etc/resolv.conf",
                "nameserver 10.85.0.2\noptions timeout:1 attempts:1\n",
            ),
        )?;

        let console = || {
            at(
                "/dev/ttyS0",
                OpenOptions::new().write(true).open("/dev/ttyS0"),
            )
        };
        let mut cmd = Command::new(&entry.argv[0]);
        cmd.args(&entry.argv[1..])
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .envs(env_pairs(&entry.env))
            .current_dir(&entry.cwd)
            .stdin(Stdio::from(at("/dev/null", File::open("/dev/null"))?))
            .stdout(console()?)
            .stderr(console()?)
            .process_group(0);
        if entry.uid != 0 || entry.gid != 0 {
            // Also drops root's supplementary groups.
            cmd.gid(entry.gid).uid(entry.uid);
        }
        at(&entry.argv[0], cmd.spawn())
    }

    pub fn main() {
        match start() {
            Ok(child) => {
                let main = child.id() as i32;
                // Reap everything; stop when the entry point ends.
                loop {
                    match wait(WaitOptions::empty()) {
                        Ok(Some((pid, status))) if pid.as_raw_nonzero().get() == main => {
                            eprintln!("init: main process ended: {status:?}");
                            break;
                        }
                        Ok(_) | Err(rustix::io::Errno::INTR) => {}
                        Err(e) => {
                            eprintln!("init: wait: {e}");
                            break;
                        }
                    }
                }
            }
            Err(e) => eprintln!("init: {e}"),
        }
        // Flush the writable drive: it is evidence. Then `reboot=k` makes the
        // reset end the VMM.
        rustix::fs::sync();
        let e = reboot(RebootCommand::Restart);
        eprintln!("init: reboot: {e:?}");
        // PID 1 must not exit: `panic=1` would also stop the VM.
        std::process::exit(1);
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::process::id() == 1 {
        vm::main();
    }
    eprintln!("init: must run as PID 1");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_the_image_builder_writes() {
        let e = parse(
            r#"{"argv": ["python3", "-I", "/app/server.py"], "env": ["A=1", "B=x=y", "junk", "=z"],
                "cwd": "/", "uid": 10001, "gid": 10001}"#,
        )
        .unwrap();
        assert_eq!(e.uid, 10001);
        assert_eq!(
            env_pairs(&e.env).collect::<Vec<_>>(),
            [("A", "1"), ("B", "x=y")]
        );
        let e = parse(r#"{"argv": ["/bin/app"]}"#).unwrap();
        assert_eq!((e.cwd.as_str(), e.uid, e.gid), ("/", 0, 0));
    }

    #[test]
    fn refuses_an_entry_without_a_command() {
        for bad in ["", "{}", r#"{"argv": []}"#, r#"{"argv": [""]}"#] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
