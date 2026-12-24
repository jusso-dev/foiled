#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Build the read-only root image a Firecracker decoy boots (#3, #6), and the
# allow-list entry that approves it.
#
#   sudo build/rootfs/build-rootfs.sh --init <guest-init> --out <dir> --port 8080/tcp \
#        --image registry/repo@sha256:<hex>
#   sudo build/rootfs/build-rootfs.sh --init <guest-init> --out <dir> --port 6379/tcp \
#        --emulator <foiled-emulator> --artefact emulator:redis/redis-7.0
#
# The image is exported from the same OCI image the catalogue pins, so both
# runtimes run the same bytes (ADR 0004). Nothing from it is executed here.
# <guest-init> is crates/guest-init, built static:
#
#   cargo build --release --locked -p foiled-guest-init --target x86_64-unknown-linux-musl
#
# Run it on a builder, never on a sandbox host. Then, on the sandbox host:
#
#   sudo /usr/local/lib/foiled/foiled-vmctl import <dir>/rootfs.ext4 <dir>/entry.json
#
# Root is needed to keep file ownership. Needs docker (for --image), python3
# and e2fsprogs.
set -euo pipefail

die() { echo "build-rootfs: $*" >&2; exit 1; }

IMAGE="" EMULATOR="" ARTEFACT="" INIT="" OUT="" PORTS=() MEM="" DISK=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "$1 needs a value"
  case "$1" in
    --image) IMAGE="$2" ;;
    --emulator) EMULATOR="$2" ;;
    --artefact) ARTEFACT="$2" ;;
    --init) INIT="$2" ;;
    --out) OUT="$2" ;;
    --port) PORTS+=("$2") ;;
    --mem-mib) MEM="$2" ;;
    --disk-mib) DISK="$2" ;;
    *) die "unknown argument: $1" ;;
  esac
  shift 2
done
[ "$(id -u)" -eq 0 ] || die "must run as root to keep file ownership"
[ -f "$INIT" ] || die "--init must name the guest-init binary"
[ -n "$OUT" ] || die "--out is required"
[ "${#PORTS[@]}" -gt 0 ] || die "at least one --port is required"
if [ -n "$IMAGE" ] && [ -n "$EMULATOR" ]; then die "use --image or --emulator, not both"; fi

WORK="$(mktemp -d)"
CID=""
cleanup() {
  if [ -n "$CID" ]; then docker rm -f "$CID" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
ROOT="$WORK/root"
mkdir -p "$ROOT" "$OUT"

if [ -n "$IMAGE" ]; then
  case "$IMAGE" in *@sha256:*) ;; *) die "--image must be pinned by digest" ;; esac
  ARTEFACT="${ARTEFACT:-${IMAGE#*@}}"
  # Created, never started.
  CID="$(docker create "$IMAGE")"
  docker export "$CID" | tar -x --numeric-owner -C "$ROOT"
  docker inspect --format '{{json .Config}}' "$CID" >"$WORK/config.json"
elif [ -n "$EMULATOR" ]; then
  case "$ARTEFACT" in emulator:*/*) ;; *) die "--artefact emulator:<id>/<profile> is required" ;; esac
  mkdir -p "$ROOT/usr/sbin" "$ROOT/etc"
  install -m 0755 "$EMULATOR" "$ROOT/usr/sbin/server"
  echo 'server:x:10001:10001::/:/usr/sbin/nologin' >"$ROOT/etc/passwd"
  printf '{"Entrypoint": ["/usr/sbin/server", "%s"], "User": "10001:10001"}\n' \
    "${ARTEFACT##*/}" >"$WORK/config.json"
else
  die "--image or --emulator is required"
fi

# Everything below writes into a tree somebody else made, as root. Python's
# openat-style checks keep a link in the image from pointing a write outside.
python3 -I - "$ROOT" "$WORK/config.json" "$INIT" <<'PY'
import json, os, shutil, sys

root, config, init = os.path.realpath(sys.argv[1]), sys.argv[2], sys.argv[3]
cfg = json.load(open(config))


def inside(path):
    """The real directory for `path` in the image, which must stay in it."""
    d = os.path.join(root, path)
    real = os.path.realpath(d)
    if real != root and not real.startswith(root + os.sep):
        sys.exit(f"build-rootfs: /{path} in the image points outside it")
    os.makedirs(real, exist_ok=True)
    return real


def put(directory, name, data, mode=0o644):
    path = os.path.join(inside(directory), name)
    if os.path.lexists(path):
        os.remove(path)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def entry_for(value, table):
    """The line of /etc/passwd or /etc/group for a name or a number."""
    path = os.path.join(inside("etc"), table)
    if os.path.isfile(path) and not os.path.islink(path):
        for line in open(path, errors="replace"):
            f = line.rstrip("\n").split(":")
            if len(f) > 2 and value in (f[0], f[2]):
                return f
    if not value.isdigit():
        sys.exit(f"build-rootfs: {table} in the image has no {value}")
    return None


# As the OCI image specification has it: a user on its own, by name or number,
# brings its primary group; an explicit group wins.
user, _, group = (cfg.get("User") or "0").partition(":")
account = entry_for(user, "passwd")
uid = int(account[2]) if account else int(user)
gid = int(account[3]) if account else 0
if group:
    found = entry_for(group, "group")
    gid = int(found[2]) if found else int(group)

argv = (cfg.get("Entrypoint") or []) + (cfg.get("Cmd") or [])
if not argv:
    sys.exit("build-rootfs: the image has no entry point")
entry = {
    "argv": argv,
    "env": cfg.get("Env") or [],
    "cwd": cfg.get("WorkingDir") or "/",
    "uid": uid,
    "gid": gid,
}

for d in ("proc", "sys", "dev", "mnt"):
    inside(d)
os.chmod(inside("tmp"), 0o1777)
put("sbin", "init", open(init, "rb").read(), 0o755)
put("etc", "init.json", json.dumps(entry).encode(), 0o600)
put("etc", "hosts", b"127.0.0.1 localhost\n")
# Left by `docker export`; it would tell an attacker where the image came from.
marker = os.path.join(root, ".dockerenv")
if os.path.lexists(marker):
    os.remove(marker)
PY

# Content plus room for ext4's own metadata. The image is never written to.
KIB="$(du -sk --apparent-size "$ROOT" | cut -f1)"
INODES="$(find "$ROOT" | wc -l)"
IMG="$OUT/rootfs.ext4"
rm -f "$IMG"
truncate -s "$((KIB * 12 / 10 + INODES + 16384))K" "$IMG"
mkfs.ext4 -q -F -m 0 -O '^has_journal' -N "$((INODES + 64))" -d "$ROOT" "$IMG"
e2fsck -fn "$IMG" >/dev/null

SHA="$(sha256sum "$IMG" | cut -d' ' -f1)"
python3 -I - "$ARTEFACT" "$SHA" "$MEM" "$DISK" "${PORTS[@]}" >"$OUT/entry.json" <<'PY'
import json, sys

artefact, sha, mem, disk, *ports = sys.argv[1:]
entry = {"artefact": artefact, "rootfs_sha256": sha, "ports": []}
for p in ports:
    number, _, proto = p.partition("/")
    if proto not in ("tcp", "udp") or not number.isdigit() or not 0 < int(number) < 65536:
        sys.exit(f"build-rootfs: bad port {p}, expected for example 8080/tcp")
    entry["ports"].append({"port": int(number), "protocol": proto})
if mem:
    entry["mem_mib"] = int(mem)
if disk:
    entry["disk_mib"] = int(disk)
print(json.dumps(entry, indent=2))
PY
chmod 0644 "$IMG" "$OUT/entry.json"
echo "artefact: $ARTEFACT"
echo "rootfs:   $IMG ($SHA)"
echo "entry:    $OUT/entry.json"
