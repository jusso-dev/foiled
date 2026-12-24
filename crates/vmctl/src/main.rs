//! ```text
//! foiled-vmctl run <id>        set up one VM, then become its jailer (foiled-jailer@)
//! foiled-vmctl cleanup <id>    after it stops, however it stopped (foiled-jailer@)
//! foiled-vmctl publish <id>    open its ports on the frontend (foiled-publish@)
//! foiled-vmctl unpublish <id>  close them and cut live sessions (foiled-publish@)
//! foiled-vmctl import <rootfs.ext4> <entry.json>   approve an image (operator)
//! foiled-vmctl check           is this host ready to run decoys? (operator)
//! foiled-vmctl watch           stop everything if the ruleset is gone (foiled-watchdog)
//! ```
//!
//! Everything but the short decoy id comes from root-owned files.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, lchown};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use foiled_vmctl::layout::{Layout, is_short_id};
use foiled_vmctl::policy::{self, Config, Proto};
use foiled_vmctl::state::{self, Slots, VmState};
use foiled_vmctl::{Context, Error, Result, jail, net, ruleset};

/// Console output kept on disk per decoy: this much, twice over.
const CONSOLE_BYTES: u64 = 32 << 20;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Run a host tool with a fixed search path and return its stdout.
fn sh(argv: &[String], input: Option<&str>) -> Result<String> {
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context(&argv[0])?;
    if let (Some(text), Some(mut pipe)) = (input, child.stdin.take()) {
        pipe.write_all(text.as_bytes()).context(&argv[0])?;
    }
    let out = child.wait_with_output().context(&argv[0])?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(Error(format!("{}: {}", argv.join(" "), err.trim())))
    }
}

fn words(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// A numeric id from `/etc/passwd` (field 2) or `/etc/group` (field 2).
fn lookup(file: &str, name: &str) -> Result<u32> {
    fs::read_to_string(file)
        .context(file)?
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.first() == Some(&name))
        .and_then(|f| f.get(2)?.parse().ok())
        .ok_or_else(|| Error(format!("{file} has no {name}")))
}

fn agent_ids() -> Result<(u32, u32)> {
    Ok((
        lookup("/etc/passwd", "foiled-agent")?,
        lookup("/etc/group", "foiled-agent")?,
    ))
}

/// Every failure here starts with the same words: the agent reports it as an
/// unverified egress block.
fn check_ruleset() -> Result<()> {
    let listing = sh(&words("nft -j list table inet foiled"), None).map_err(|e| {
        let why = e.0.lines().next().unwrap_or_default().to_string();
        Error(format!("isolation ruleset: not loaded ({why})"))
    })?;
    ruleset::verify(&listing)
}

/// VM state is root's to write and the agent's to read.
fn save_state(layout: &Layout, id: &str, vm: &VmState) -> Result<()> {
    let path = layout.state(id);
    state::write_json(&path, vm, 0o640)?;
    lchown(&path, None, Some(agent_ids()?.1)).context("VM state")
}

/// Tell systemd the VM is about to start, so `systemctl start` returns only
/// once every check has passed.
fn notify_ready() -> Result<()> {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let sock = std::os::unix::net::UnixDatagram::unbound().context("notify")?;
    sock.send_to(b"READY=1", Path::new(&path))
        .context("notify systemd")?;
    Ok(())
}

/// Only returns on failure: on success this process is the jailer.
fn run(layout: &Layout, id: &str) -> Result<()> {
    let _ = fs::remove_file(layout.error(id));
    let cfg = Config::load(layout)?;
    let agent = agent_ids()?;
    let decoy_gid = lookup("/etc/group", "foiled-decoy")?;
    let spec = policy::read_spec(&layout.spec(id))?;
    let list = policy::load_allowlist(layout)?;
    let entry = policy::approve(id, &spec, &list)?;
    check_ruleset()?;

    // systemd runs one instance per id, so anything left over belongs to a
    // VM that died without its cleanup step, for example in a power cut.
    cleanup(layout, id)?;
    jail::sweep_evidence(layout);

    let vm = {
        let _lock = state::lock(layout)?;
        state::claim_generation(layout, id, &spec.decoy_id, spec.generation)?;
        let mut slots = Slots::load(layout)?;
        let slot = slots.allocate(id, now_ms())?;
        slots.save(layout)?;
        VmState {
            decoy_id: spec.decoy_id,
            generation: spec.generation,
            artefact: spec.artefact,
            rootfs_sha256: entry.rootfs_sha256.clone(),
            slot,
            uid: cfg.uid_base + slot,
            guest_v4: state::slot_host(slot, 2),
            gateway_v4: state::slot_host(slot, 1),
            frontend_v4: cfg.frontend_v4,
            ports: entry.ports.clone(),
            unpublished: false,
        }
    };
    // Written before anything else exists, so cleanup always knows the slot.
    save_state(layout, id, &vm)?;

    jail::stage(layout, &cfg, entry, &vm, id, decoy_gid)?;
    let rw = layout.jail_root(id).join(jail::WRITABLE);
    sh(
        &[
            words("mkfs.ext4 -q -F -m 0"),
            vec![rw.display().to_string()],
        ]
        .concat(),
        None,
    )?;
    for argv in net::setup(id, &vm) {
        sh(&argv, None)?;
    }
    // Safe only now that the ruleset is known to be in place.
    sh(&words("sysctl -qw net.ipv4.ip_forward=1"), None)?;

    // The guest's console is hostile output. A child without privileges
    // writes it to the agent's directory; this process never reads it.
    let mut console = Command::new(std::env::current_exe().context("current_exe")?)
        .args(["console", id, &vm.generation.to_string()])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .uid(agent.0)
        .gid(agent.1)
        .spawn()
        .context("console writer")?;
    let pipe: OwnedFd = console
        .stdin
        .take()
        .ok_or_else(|| Error::new("console writer has no pipe"))?
        .into();

    // Errors go to the same capped log. In the journal, a hostile VMM could
    // push out the host's own records.
    let errors = pipe.try_clone().context("console writer")?;

    notify_ready()?;
    let e = Command::new(&cfg.jailer)
        .args(["--id", id])
        .arg("--exec-file")
        .arg(&cfg.firecracker)
        .args(["--uid", &vm.uid.to_string()])
        .args(["--gid", &decoy_gid.to_string()])
        .arg("--chroot-base-dir")
        .arg(&layout.jail_base)
        .args(["--netns", &net::netns_path(id)])
        // Limits come from the systemd unit, so the VMM stays in its cgroup.
        .args(["--cgroup-version", "2"])
        // An escaped VMM could otherwise grow its drive until the host's
        // system disk is full.
        .arg("--resource-limit")
        .arg(format!("fsize={}", jail::disk_bytes(&cfg, entry)))
        .args(["--", "--no-api", "--config-file", jail::VM_CONFIG])
        .args(["--level", "Error"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(pipe)
        .stderr(errors)
        .exec();
    Err(Error(format!("{}: {e}", cfg.jailer.display())))
}

/// Copy the console to a size-capped pair of files until the VM exits.
fn console(layout: &Layout, id: &str, generation: &str) -> Result<()> {
    let path = layout.console(id, generation.parse().context("generation")?);
    let open = || {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
            .context("console log")
    };
    let mut out = open()?;
    let mut size = out.metadata().map_or(0, |m| m.len());
    let mut stdin = std::io::stdin().lock();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error(format!("console: {e}"))),
        };
        // Keep draining on a full disk: a blocked pipe would stall the VM.
        if out.write_all(&buf[..n]).is_ok() {
            size += n as u64;
        }
        if size >= CONSOLE_BYTES {
            let _ = fs::rename(&path, path.with_extension("log.1"));
            out = open()?;
            size = 0;
        }
    }
}

/// Remove every published port that leads to this guest, then prove it.
/// Callers hold the host lock: when a VM ends by itself, systemd stops the
/// publish unit and cleans up the VM at the same moment.
fn unpublish(vm: &VmState) -> Result<()> {
    let open = || -> Result<Vec<_>> {
        let mut all = Vec::new();
        for p in [Proto::Tcp, Proto::Udp] {
            let json = sh(&net::list_published(p), None)?;
            all.extend(net::published_to(&json, p, vm.guest_v4)?);
        }
        Ok(all)
    };
    let mine = open()?;
    if !mine.is_empty() {
        sh(&words("nft -f -"), Some(&net::unpublish(&mine)))?;
        if !open()?.is_empty() {
            return Err(Error::new("ports are still published after removal"));
        }
    }
    for argv in net::flush_conntrack(vm) {
        match sh(&argv, None) {
            // Exits 1 when nothing matched, which is the usual case.
            Err(e) if !e.0.contains("0 flow entries") => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

fn unpublish_unit(layout: &Layout, id: &str) -> Result<()> {
    let _lock = state::lock(layout)?;
    // No state means it is already cleaned up, which closes the ports first.
    let Some(mut vm) = state::read_json::<VmState>(&layout.state(id))? else {
        return Ok(());
    };
    // Recorded before the ports close, so there is no moment when a second
    // start of the unit could open them again (`docs/rotation.md`, rule 2).
    vm.unpublished = true;
    save_state(layout, id, &vm)?;
    unpublish(&vm)
}

fn publish(layout: &Layout, id: &str) -> Result<()> {
    let _lock = state::lock(layout)?;
    let vm: VmState = state::read_json(&layout.state(id))?
        .ok_or_else(|| Error::new("no running VM to publish"))?;
    if vm.unpublished {
        return Err(Error::new("a generation is published at most once"));
    }
    check_ruleset()?;
    sh(&words("nft -f -"), Some(&net::publish(&vm))).map(|_| ())
}

/// End every process of this VM's UID before touching its files. The VMM is
/// dead by now, but one that was taken over may have left a child behind.
fn kill_all(uid: u32) -> Result<()> {
    for _ in 0..50 {
        // Both exit 1 when there is nothing to match, the usual case.
        if sh(&words(&format!("pgrep -u {uid}")), None).is_err() {
            return Ok(());
        }
        let _ = sh(&words(&format!("pkill -KILL -u {uid}")), None);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(Error(format!("processes of UID {uid} survive SIGKILL")))
}

/// ADR 0003, requirement 7: fail closed. Guests that are already running are
/// only contained while the ruleset is loaded.
fn watch() -> Result<()> {
    let Err(e) = check_ruleset() else {
        return Ok(());
    };
    let forwarding = sh(&words("sysctl -qw net.ipv4.ip_forward=0"), None);
    sh(
        &words("systemctl stop foiled-publish@* foiled-jailer@*"),
        None,
    )?;
    forwarding?;
    Err(Error(format!("stopped every decoy: {e}")))
}

/// Safe to repeat. Every step is tried even when an earlier one fails, and
/// the slot is only given back once the guest is unreachable.
fn cleanup(layout: &Layout, id: &str) -> Result<()> {
    let _lock = state::lock(layout)?;
    let vm: Option<VmState> = state::read_json(&layout.state(id))?;
    if let Some(vm) = &vm {
        kill_all(vm.uid)?;
    }
    let unpublished = vm.as_ref().map_or(Ok(()), unpublish);
    // The kernel removes the pair by itself once the VMM's namespace is gone,
    // which can happen between looking and deleting.
    let iface = Path::new("/sys/class/net").join(net::iface(id));
    if iface.exists()
        && let Err(e) = sh(&net::teardown(id), None)
        && iface.exists()
    {
        return Err(e);
    }
    // The namespace itself was mounted only for the VM's own process and went
    // with it. The empty file `ip netns add` mounted it on stays behind, and
    // would stop the next generation from starting.
    match fs::remove_file(net::netns_path(id)) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            return Err(Error(format!("{}: {e}", net::netns_path(id))));
        }
        _ => {}
    }
    jail::retire(layout, id, vm.as_ref(), agent_ids()?)?;
    unpublished?;
    let mut slots = Slots::load(layout)?;
    slots.release(id, now_ms());
    slots.save(layout)?;
    match fs::remove_file(layout.state(id)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(Error(format!("VM state: {e}"))),
        _ => Ok(()),
    }
}

fn import(layout: &Layout, rootfs: &str, entry: &str) -> Result<()> {
    let text = fs::read_to_string(entry).context(entry)?;
    let e: policy::ImageEntry = serde_json::from_str(&text).context(entry)?;
    jail::import(layout, Path::new(rootfs), &e)?;
    println!("approved {} (rootfs {})", e.artefact, e.rootfs_sha256);
    Ok(())
}

/// Report every problem, not only the first.
fn check(layout: &Layout) -> Result<()> {
    let mut failed = 0;
    let mut report = |what: &str, r: Result<String>| match r {
        Ok(detail) => println!("ok    {what}: {detail}"),
        Err(e) => {
            failed += 1;
            println!("FAIL  {what}: {e}");
        }
    };
    report(
        "kvm",
        fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .context("/dev/kvm")
            .map(|_| "present".into()),
    );
    report(
        "isolation ruleset",
        check_ruleset().map(|()| "loaded".into()),
    );
    report(
        "users",
        agent_ids()
            .and_then(|_| lookup("/etc/group", "foiled-decoy"))
            .map(|_| "foiled-agent, foiled-decoy".into()),
    );
    for tool in ["ip -V", "mkfs.ext4 -V", "conntrack -V", "pgrep -V"] {
        report(tool, sh(&words(tool), None).map(|_| "found".into()));
    }
    let cfg = Config::load(layout);
    report(
        "policy",
        cfg.as_ref()
            .map(|c| format!("frontend {}", c.frontend_v4))
            .map_err(Clone::clone),
    );
    if let Ok(cfg) = &cfg {
        report(
            "guest kernel",
            jail::hash_copy(&cfg.kernel, None).and_then(|h| {
                if h == cfg.kernel_sha256 {
                    Ok(h)
                } else {
                    Err(Error::new("does not match kernel_sha256"))
                }
            }),
        );
        for bin in [&cfg.firecracker, &cfg.jailer] {
            report(
                &bin.display().to_string(),
                sh(&[bin.display().to_string(), "--version".into()], None)
                    .map(|v| v.lines().next().unwrap_or_default().to_string()),
            );
        }
    }
    report(
        "approved images",
        policy::load_allowlist(layout).and_then(|l| {
            for e in &l {
                let p = layout.image(&e.rootfs_sha256);
                fs::metadata(&p).context(p.display())?;
            }
            Ok(l.len().to_string())
        }),
    );
    if failed == 0 {
        Ok(())
    } else {
        Err(Error(format!("{failed} checks failed")))
    }
}

/// Leave the reason where the agent can read it, for the job result.
fn record_error(layout: &Layout, id: &str, e: &Error) {
    let path = layout.error(id);
    if state::write_file(&path, e.0.as_bytes(), 0o640).is_ok()
        && let Ok((_, gid)) = agent_ids()
    {
        let _ = lchown(&path, None, Some(gid));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let layout = Layout::default();
    let result = match args[..] {
        ["import", rootfs, entry] => import(&layout, rootfs, entry),
        ["check"] => check(&layout),
        ["watch"] => watch(),
        // Internal: started by `run`, without privileges.
        ["console", id, generation] if is_short_id(id) => console(&layout, id, generation),
        [cmd, id] if is_short_id(id) => {
            let r = match cmd {
                "run" => run(&layout, id),
                "publish" => publish(&layout, id),
                "unpublish" => unpublish_unit(&layout, id),
                "cleanup" => cleanup(&layout, id),
                _ => Err(Error(format!("unknown command {cmd}"))),
            };
            if let (Err(e), "run" | "publish") = (&r, cmd) {
                record_error(&layout, id, e);
            }
            r
        }
        _ => Err(Error::new(
            "usage: foiled-vmctl run|cleanup|publish|unpublish <8 hex id> | import <rootfs> <entry.json> | check | watch",
        )),
    };
    if let Err(e) = result {
        eprintln!("foiled-vmctl: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn console_files_are_private() {
        // The mode `console` creates files with, not whatever the umask is.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o077, 0);
    }

    #[test]
    fn tools_report_their_own_failure() {
        assert_eq!(sh(&words("echo hi"), None).unwrap().trim(), "hi");
        assert_eq!(sh(&words("cat"), Some("in")).unwrap(), "in");
        assert!(sh(&words("false"), None).is_err());
        assert!(sh(&words("no-such-tool-here"), None).is_err());
    }
}
