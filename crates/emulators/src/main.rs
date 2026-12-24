//! The emulator host: serves one built-in profile on its own ports and
//! writes capture envelopes to stdout, one JSON object per line.
//!
//! ```sh
//! foiled-emulator redis-7.0
//! ```
//!
//! It is the entry point of an emulation decoy's micro-VM (ADR 0002). Stdout
//! is the guest's serial console, which the host agent reads. The agent
//! overwrites every identity field, so the ones set here are placeholders.

use std::collections::BTreeMap;
use std::io::Read;

use foiled_core::canary;
use foiled_emulators::{EventSink, Profile, SinkContext, plugin, sink};
use tokio::net::TcpListener;

/// Envelopes waiting for the console before new ones are dropped.
const QUEUE: usize = 1024;

/// Give every canary slot a fresh value. The value is only planted: until
/// the control plane hands out canaries for emulators (#17), using it
/// elsewhere raises no alert. Reading it is logged by the profile's route.
fn render(profile: &Profile) -> Result<Profile, String> {
    let mut values = BTreeMap::new();
    for slot in &profile.canaries {
        let mut seed = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed))
            .map_err(|e| format!("/dev/urandom: {e}"))?;
        let kind = serde_json::to_value(slot.kind)
            .ok()
            .and_then(|k| serde_json::from_value(k).ok())
            .ok_or_else(|| format!("canary slot {} has an unknown kind", slot.name))?;
        let c = canary::generate(kind, &slot.name, 1, &seed, 0);
        values.insert(slot.name.clone(), c.value);
    }
    profile.render(&values).map_err(|e| e.to_string())
}

async fn serve(id: &str) -> Result<(), String> {
    let profile = Profile::builtin(id).ok_or_else(|| format!("no built-in profile {id}"))?;
    let profile = render(&profile)?;
    let (events, rx) = EventSink::new(SinkContext::new("guest", "guest"), QUEUE);
    // One plug-in instance per port. Kept until the process ends.
    let mut running = Vec::new();
    for p in &profile.listen {
        let listener = TcpListener::bind(("0.0.0.0", p.port))
            .await
            .map_err(|e| format!("port {}: {e}", p.port))?;
        let mut e =
            plugin(&profile.plugin).ok_or_else(|| format!("no plug-in {}", profile.plugin))?;
        e.start(&profile, listener, events.clone())
            .map_err(|e| e.to_string())?;
        running.push(e);
    }
    drop(events);
    // Ends only when the console does, which means the VM is going away.
    sink::write_jsonl(rx, tokio::io::stdout())
        .await
        .map(|_| ())
        .map_err(|e| format!("console: {e}"))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match &args[..] {
        [id] => serve(id).await,
        _ => Err("usage: foiled-emulator <profile id>".into()),
    };
    if let Err(e) = r {
        eprintln!("server: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_profile_renders_with_fresh_canaries() {
        for name in ["redis", "http_portal"] {
            for id in Profile::builtin_ids(name) {
                let p = Profile::builtin(id).unwrap();
                let (a, b) = (render(&p).unwrap(), render(&p).unwrap());
                a.check_ready().unwrap();
                if !p.canaries.is_empty() {
                    assert_ne!(a, b, "{id}: values are per start");
                }
            }
        }
    }
}
