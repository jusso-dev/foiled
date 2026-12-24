//! Follow a guest's log and turn its lines into capture envelopes.
//!
//! Everything read here was written by software an attacker may control:
//! lines are capped, and [`line_to_event`] copies only known fields.

use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// The honeypot range (ADR 0003). The host firewall drops these sources on
/// the way in, so on a micro-VM only the agent's own health probes have one.
fn is_probe(ip: &str) -> bool {
    ip.parse::<Ipv4Addr>()
        .is_ok_and(|a| a.octets()[..2] == [10, 85])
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
    while let Ok(true) = next_record(&mut reader, &mut line).await {
        if let Ok(line) = std::str::from_utf8(&line)
            && let Some(e) = line_to_event(decoy_id, params, line)
            && !(skip_probes && is_probe(&e.src.ip))
            && tx.send(e).await.is_err()
        {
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
    loop {
        // Looked at before reading, so nothing written in between is lost.
        let ended = !tokio::fs::try_exists(live).await.unwrap_or(true);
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
        std::fs::write(&live, "").unwrap();
        let (w, mut r) = tokio::io::duplex(1024);
        let (p, l) = (path.clone(), live.clone());
        let task = tokio::spawn(async move { tail(&p, &l, w).await });

        // The file may not exist yet when the follower starts.
        tokio::time::sleep(POLL / 2).await;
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

    #[test]
    fn only_the_honeypot_range_counts_as_a_probe() {
        assert!(is_probe("10.85.1.1"));
        for real in ["203.0.113.7", "10.86.0.1", "", "::1", "10.85.1"] {
            assert!(!is_probe(real), "{real}");
        }
    }
}
