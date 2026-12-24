//! Follow a guest's log and turn its lines into capture envelopes.
//!
//! Everything read here was written by software an attacker may control:
//! lines are capped, and [`line_to_event`] copies only known fields.

use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use foiled_core::agent::DecoyParams;
use foiled_core::capture::{CaptureEvent, MAX_EVENT_BYTES};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::mpsc;

use crate::logcapture::line_to_event;
use crate::runtime::Feed;

/// How often a console file with nothing new is checked again.
const POLL: Duration = Duration::from_millis(250);

/// Send every event in `feed` to `tx` until the log ends.
pub async fn follow(
    feed: Feed,
    decoy_id: String,
    params: DecoyParams,
    tx: mpsc::Sender<CaptureEvent>,
) {
    match feed {
        Feed::Command(argv) => {
            let Some((program, args)) = argv.split_first() else {
                return;
            };
            let child = tokio::process::Command::new(program)
                .args(args)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn();
            let Ok(mut child) = child else { return };
            if let Some(out) = child.stdout.take() {
                pump_events(out, &decoy_id, &params, &tx, false).await;
            }
        }
        Feed::Console { path, live } => {
            let (writer, reader) = tokio::io::duplex(64 * 1024);
            tokio::join!(
                async {
                    if let Err(e) = tail(&path, &live, writer).await {
                        eprintln!("foiled-hostd: console of {decoy_id}: {e}");
                    }
                },
                pump_events(reader, &decoy_id, &params, &tx, true),
            );
        }
    }
}

/// The part of the honeypot range that holds decoys (ADR 0003). The host
/// firewall drops these sources on the way in, so in a micro-VM's log only
/// the agent's own health probes have one. `10.85.0.0/24` is left out: a TLS
/// frontend there passes on real visitors.
fn is_probe(ip: &str) -> bool {
    ip.parse::<Ipv4Addr>()
        .is_ok_and(|a| a.octets()[..2] == [10, 85] && a.octets()[2] != 0)
}

/// Events one decoy may add to the shared buffer: a burst, then a steady
/// rate. Without it, anyone who floods one decoy pushes every other decoy's
/// evidence out of the buffer.
struct Allowance {
    left: f64,
    at: Instant,
    suppressed: u64,
}

impl Allowance {
    const BURST: f64 = 2000.0;
    const PER_SEC: f64 = 40.0;

    fn new(now: Instant) -> Self {
        Allowance {
            left: Self::BURST,
            at: now,
            suppressed: 0,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let earned = now.duration_since(self.at).as_secs_f64() * Self::PER_SEC;
        self.left = (self.left + earned).min(Self::BURST);
        self.at = now;
        if self.left >= 1.0 {
            self.left -= 1.0;
            true
        } else {
            self.suppressed += 1;
            false
        }
    }
}

async fn pump_events<R: AsyncRead + Unpin>(
    from: R,
    decoy_id: &str,
    params: &DecoyParams,
    tx: &mpsc::Sender<CaptureEvent>,
    skip_probes: bool,
) {
    let mut reader = BufReader::new(from);
    let mut line = Vec::new();
    let mut allowance = Allowance::new(Instant::now());
    while let Ok(true) = next_record(&mut reader, &mut line).await {
        let Some(e) = std::str::from_utf8(&line)
            .ok()
            .and_then(|l| line_to_event(decoy_id, params, l))
            .filter(|e| !(skip_probes && is_probe(&e.src.ip)))
        else {
            continue;
        };
        if !allowance.take(Instant::now()) {
            // Still in the console log on this host, up to its size cap.
            if allowance.suppressed.is_power_of_two() {
                eprintln!(
                    "foiled-hostd: decoy {decoy_id} is over its event rate, {} not sent",
                    allowance.suppressed
                );
            }
            continue;
        }
        if tx.send(e).await.is_err() {
            return;
        }
    }
}

/// Consume a whole record even when its untrusted input exceeds the cap.
async fn next_record<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
) -> std::io::Result<bool> {
    line.clear();
    let mut oversized = false;
    loop {
        let bytes = reader.fill_buf().await?;
        if bytes.is_empty() {
            return Ok(oversized || !line.is_empty());
        }
        let newline = bytes.iter().position(|&b| b == b'\n');
        let n = newline.unwrap_or(bytes.len());
        if !oversized {
            if line.len() + n <= MAX_EVENT_BYTES {
                line.extend_from_slice(&bytes[..n]);
            } else {
                oversized = true;
                line.clear();
            }
        }
        reader.consume(n + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(true);
        }
    }
}

/// Copy a growing file to `out`, across the one rotation `foiled-vmctl`
/// keeps, until `live` is gone and there is nothing left to read. Starts
/// with the rotated half, so an agent restart misses nothing still on disk;
/// ingest drops the events it has already seen.
async fn tail<W: AsyncWrite + Unpin>(path: &Path, live: &Path, mut out: W) -> std::io::Result<()> {
    let mut rotated = path.as_os_str().to_owned();
    rotated.push(".1");
    if let Ok(mut old) = tokio::fs::File::open(PathBuf::from(rotated)).await {
        tokio::io::copy(&mut old, &mut out).await?;
    }
    let mut buf = vec![0u8; 32 * 1024];
    let mut current: Option<(tokio::fs::File, u64)> = None;
    let mut started = false;
    loop {
        // Looked at before reading, so nothing written in between is lost.
        let exists = async |p: &Path| tokio::fs::try_exists(p).await.unwrap_or(true);
        let running = exists(live).await;
        // The follower can be here before the VM is. That is not the end,
        // unless the decoy itself has gone.
        started = started || running || exists(path).await;
        let gone = match path.parent() {
            Some(dir) => !exists(dir).await,
            None => true,
        };
        let ended = !running && (started || gone);
        if let Some((file, inode)) = &mut current {
            let n = file.read(&mut buf).await?;
            if n > 0 {
                out.write_all(&buf[..n]).await?;
                continue;
            }
            match tokio::fs::metadata(path).await {
                Ok(m) if m.ino() != *inode => {
                    // Rotated: one last read of the old file, then the new.
                    let n = file.read(&mut buf).await?;
                    if n > 0 {
                        out.write_all(&buf[..n]).await?;
                        continue;
                    }
                    current = None;
                    continue;
                }
                _ if ended => return Ok(()),
                _ => {}
            }
        } else {
            match tokio::fs::File::open(path).await {
                Ok(f) => {
                    let inode = f.metadata().await?.ino();
                    current = Some((f, inode));
                    continue;
                }
                Err(_) if ended => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_line_is_discarded_without_losing_the_next_line() {
        let mut data = vec![b'x'; MAX_EVENT_BYTES * 4];
        data.extend_from_slice(b"\nnext\n");
        let mut reader = BufReader::with_capacity(1024, data.as_slice());
        let mut line = Vec::new();
        assert!(next_record(&mut reader, &mut line).await.unwrap());
        assert!(line.is_empty());
        assert!(line.capacity() <= MAX_EVENT_BYTES);
        assert!(next_record(&mut reader, &mut line).await.unwrap());
        assert_eq!(line, b"next");
    }

    #[tokio::test]
    async fn a_console_is_read_across_rotation_until_the_vm_is_gone() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let (path, live) = (dir.path().join("console-g1.log"), dir.path().join("live"));
        let (w, mut r) = tokio::io::duplex(1024);
        let (p, l) = (path.clone(), live.clone());
        let task = tokio::spawn(async move { tail(&p, &l, w).await });

        // Neither the VM nor its console exists yet when the follower starts.
        tokio::time::sleep(POLL * 2).await;
        assert!(!task.is_finished(), "waits for the VM");
        std::fs::write(&live, "").unwrap();
        let mut f = std::fs::File::create(&path).unwrap();
        write!(f, "one\npart").unwrap();
        tokio::time::sleep(POLL * 2).await;
        writeln!(f, "ial").unwrap();
        std::fs::rename(&path, dir.path().join("console-g1.log.1")).unwrap();
        writeln!(f, "late").unwrap();
        std::fs::write(&path, "two\n").unwrap();
        tokio::time::sleep(POLL * 2).await;
        assert!(!task.is_finished(), "keeps following a live VM");
        std::fs::remove_file(&live).unwrap();

        let mut text = String::new();
        r.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "one\npartial\nlate\ntwo\n");
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_follower_ends_with_a_decoy_that_never_started() {
        let dir = tempfile::tempdir().unwrap();
        let decoy = dir.path().join("decoy");
        std::fs::create_dir(&decoy).unwrap();
        let (path, live) = (decoy.join("console-g1.log"), dir.path().join("live"));
        let task = tokio::spawn(async move { tail(&path, &live, tokio::io::sink()).await });
        tokio::time::sleep(POLL * 2).await;
        assert!(!task.is_finished());
        std::fs::remove_dir(&decoy).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn a_flood_is_cut_to_a_steady_rate() {
        let t0 = Instant::now();
        let mut a = Allowance::new(t0);
        let sent = (0..10_000).filter(|_| a.take(t0)).count();
        assert_eq!((sent, a.suppressed), (2000, 8000));
        let later = t0 + Duration::from_secs(10);
        assert_eq!((0..10_000).filter(|_| a.take(later)).count(), 400);
        let rested = later + Duration::from_secs(3600);
        assert_eq!((0..10_000).filter(|_| a.take(rested)).count(), 2000);
    }

    #[test]
    fn only_decoy_addresses_count_as_a_probe() {
        assert!(is_probe("10.85.1.1"));
        // The last one is the optional TLS frontend.
        for real in [
            "203.0.113.7",
            "10.86.0.1",
            "",
            "::1",
            "10.85.1",
            "10.85.0.10",
        ] {
            assert!(!is_probe(real), "{real}");
        }
    }
}
