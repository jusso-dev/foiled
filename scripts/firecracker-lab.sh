#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Firecracker runtime, end to end, on one Linux machine with KVM (#3, #41).
# CI runs this script. It uses the shipped systemd units, polkit rule, tmpfiles
# and nftables ruleset, the real jailer and Firecracker, and foiled-hostd as
# its own unprivileged user, driven through the control plane API.
#
# THROWAWAY MACHINES ONLY. It creates users, installs units, replaces the
# `inet foiled` table and turns on IP forwarding. Set FOILED_LAB_HOST=1 to
# confirm. Needs systemd, sudo without a password, docker with buildx, cargo
# with the musl target, curl, python3, nftables, conntrack, e2fsprogs, tcpdump.
set -euo pipefail

if [ "${FOILED_LAB_HOST:-}" != 1 ]; then
  echo "This changes users, units and firewall rules on this machine." >&2
  echo "Set FOILED_LAB_HOST=1 to run it on a throwaway host." >&2
  exit 2
fi

ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cd "$ROOT"
WORK="$(mktemp -d)"
ARCH="$(uname -m)"
API=127.0.0.1:8787
LIB=/usr/local/lib/foiled
EVIDENCE=/srv/jailer/evidence

# Pinned: the release archive as published on GitHub, and Firecracker's own
# CI guest kernel.
FC_VERSION=v1.19.0
KERNEL_PATH=firecracker-ci/v1.15
KERNEL=vmlinux-6.1.155
case "$ARCH" in
  x86_64)
    FC_SHA256=400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a
    KERNEL_SHA256=e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2 ;;
  aarch64)
    FC_SHA256=73ff6d342a3a318c8c233325dbcbc422ee40713ea174d53c190bf76cd2f6d19d
    KERNEL_SHA256=e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591 ;;
  *) echo "unsupported architecture $ARCH" >&2; exit 2 ;;
esac

# The "internet": a network namespace with one attacker, on RFC 5737 addresses.
WAN_IF=labwan0
WAN_GW=198.51.100.1
ATTACKER=198.51.100.7
FRONTEND=203.0.113.20

ENTRY=catalogue/entries/foiled/demo-app/1.0.0.yaml
PROBE_DIR=catalogue/entries/foiled/egress-probe
PIDS=()

log() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

diagnose() {
  echo "---- diagnostics" >&2
  sudo systemctl --no-pager --full status 'foiled-*' 2>&1 | tail -60 >&2
  sudo journalctl --no-pager -n 80 -u 'foiled-*' >&2
  sudo sh -c 'tail -n +1 /run/foiled-vm/*.error' >&2 2>/dev/null
  sudo sh -c 'tail -n 15 /var/lib/foiled/guests/decoys/*/console-*.log' >&2 2>/dev/null
  sudo nft list table inet foiled 2>/dev/null | grep -A6 -E 'map published|counter packets [1-9]' >&2
  tail -5 "$WORK/mock.log" >&2 2>/dev/null
}

cleanup() {
  local status=$?
  set +e
  [ "$status" -ne 0 ] && diagnose
  sudo systemctl stop foiled-watchdog.timer foiled-hostd 'foiled-publish@*' 'foiled-capture@*' 'foiled-jailer@*' 2>/dev/null
  for p in ${PIDS[@]+"${PIDS[@]}"}; do sudo kill "$p" 2>/dev/null; done
  sudo ip netns del attacker 2>/dev/null
  sudo nft delete table inet foiled 2>/dev/null
  docker rm -f foiled-registry >/dev/null 2>&1
  [ -f "$WORK/entry.orig" ] && cp "$WORK/entry.orig" "$ENTRY"
  rm -rf "$PROBE_DIR"
  sudo rm -rf "$WORK"
}
trap cleanup EXIT

api() { # method path [json]
  local args=(-sS -f -X "$1" "http://$API$2" -H "authorization: Bearer $TOKEN")
  if [ $# -ge 3 ]; then args+=(-H "content-type: application/json" -d "$3"); fi
  curl "${args[@]}"
}
wait_for() { # description seconds command...
  local what="$1" secs="$2"; shift 2
  for _ in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "timed out waiting for: $what"
}
launch() { # catalogue id
  api POST /v0/decoys "{\"catalogue_id\":\"$1\",\"label\":\"lab\",\"allow_draft\":true}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["decoy"]["id"])'
}
act() { # decoy action reason-code
  api POST "/v0/decoys/$1:$2" "{\"reason\":{\"code\":\"$3\",\"text\":\"firecracker lab\"}}" >/dev/null
}
is() { api GET "/v0/decoys/$1" | grep -q "\"state\":\"$2\""; }
at_generation() { api GET "/v0/decoys/$1" | grep -q "\"generation\":$2" && is "$1" healthy; }
attacker() { sudo ip netns exec attacker "$@"; }
published() { sudo nft list map inet foiled published_tcp | grep -q "$FRONTEND . $1 : "; }
closed() { ! published "$1"; }
unit() { sudo systemctl is-active --quiet "$1"; }

fetch() { # url sha256 file
  local cache="${FOILED_LAB_CACHE:-$WORK}"
  mkdir -p "$cache"
  if ! echo "$2  $cache/$3" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL --retry 5 --retry-all-errors -o "$cache/$3" "$1"
  fi
  echo "$2  $cache/$3" | sha256sum -c --quiet -
  [ "$cache" = "$WORK" ] || cp "$cache/$3" "$WORK/$3"
}

log "1. Build the binaries, Firecracker $FC_VERSION and the guest kernel"
MUSL="$ARCH-unknown-linux-musl"
cargo build -q --locked -p foiled-hostd -p foiled-vmctl
cargo build -q --locked --release --target "$MUSL" -p foiled-guest-init -p foiled-emulators
fetch "https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VERSION/firecracker-$FC_VERSION-$ARCH.tgz" \
  "$FC_SHA256" firecracker.tgz
fetch "https://s3.amazonaws.com/spec.ccfc.min/$KERNEL_PATH/$ARCH/$KERNEL" "$KERNEL_SHA256" vmlinux
mkdir "$WORK/fc" && tar -xzf "$WORK/firecracker.tgz" -C "$WORK/fc" --strip-components=1
sudo install -d "$LIB" /etc/foiled
sudo install -m 0755 "$WORK/fc/firecracker-$FC_VERSION-$ARCH" "$LIB/firecracker"
sudo install -m 0755 "$WORK/fc/jailer-$FC_VERSION-$ARCH" "$LIB/jailer"
sudo install -m 0644 "$WORK/vmlinux" "$LIB/vmlinux"
sudo install -m 0755 target/debug/foiled-vmctl "$LIB/foiled-vmctl"
sudo install -m 0755 target/debug/foiled-hostd /usr/local/bin/foiled-hostd

log "2. Users, directories, units and the polkit rule, as in docs/deploy/vps.md"
for u in foiled-agent foiled-decoy; do
  getent group "$u" >/dev/null || sudo groupadd --system "$u"
  getent passwd "$u" >/dev/null \
    || sudo useradd --system --gid "$u" --home-dir /var/lib/foiled --no-create-home --shell /usr/sbin/nologin "$u"
done
sudo install -m 0644 deploy/tmpfiles.d/foiled.conf /etc/tmpfiles.d/foiled.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/foiled.conf
sudo install -m 0644 deploy/systemd/foiled-* /etc/systemd/system/
sudo install -m 0644 deploy/polkit/50-foiled-hostd.rules /etc/polkit-1/rules.d/
sudo systemctl daemon-reload
sudo systemctl restart polkit
sudo tee /etc/foiled/vmctl.toml >/dev/null <<TOML
frontend_v4 = "$FRONTEND"
kernel_sha256 = "$KERNEL_SHA256"
TOML

log "3. Build the demo image, the breakout probe and the emulator guest"
docker run -d --rm --name foiled-registry -p 127.0.0.1:5000:5000 registry:2 >/dev/null
BASE="$(sed -n 's/^FROM //p' build/recipes/foiled-demo-app/Containerfile)"
# The recipe pins the amd64 base. Elsewhere, test with the same tag's own build.
[ "$ARCH" = x86_64 ] || BASE=python:3.13-slim
sed "s|^FROM .*|FROM $BASE|" build/recipes/foiled-demo-app/Containerfile >"$WORK/Containerfile"
docker buildx build --builder default --load --network=none -f "$WORK/Containerfile" \
  -t localhost:5000/foiled-demo-app:lab build/recipes/foiled-demo-app
cp scripts/firecracker-lab/probe.py "$WORK/probe.py"
printf 'FROM localhost:5000/foiled-demo-app:lab\nCOPY probe.py /probe.py\nENTRYPOINT ["python3", "-I", "/probe.py"]\n' \
  >"$WORK/Probefile"
docker build -q -f "$WORK/Probefile" -t localhost:5000/egress-probe:lab "$WORK" >/dev/null
for i in foiled-demo-app egress-probe; do docker push -q "localhost:5000/$i:lab" >/dev/null; done
digest() { docker inspect --format '{{index .RepoDigests 0}}' "localhost:5000/$1:lab"; }
DEMO="$(digest foiled-demo-app)"
PROBE="$(digest egress-probe)"
INIT="target/$MUSL/release/guest-init"
rootfs() { sudo build/rootfs/build-rootfs.sh --init "$INIT" "$@"; }
rootfs --image "$DEMO" --port 8080/tcp --out "$WORK/demo"
rootfs --image "$PROBE" --port 8081/tcp --out "$WORK/probe"
rootfs --emulator "target/$MUSL/release/foiled-emulator" --artefact emulator:redis/redis-7.0 \
  --port 6379/tcp --mem-mib 128 --disk-mib 64 --out "$WORK/redis"
sudo "$LIB/foiled-vmctl" import "$WORK/demo/rootfs.ext4" "$WORK/demo/entry.json"
sudo "$LIB/foiled-vmctl" import "$WORK/redis/rootfs.ext4" "$WORK/redis/entry.json"
# The probe is left out for now: step 6 launches it without approval.

log "4. Mock control plane, with the lab images in its catalogue (working tree only)"
cp "$ENTRY" "$WORK/entry.orig"
mkdir -p "$PROBE_DIR"
python3 - "$ENTRY" "$DEMO" "$PROBE_DIR/1.0.0.yaml" "$PROBE" <<'PY'
import sys
entry, demo, probe_entry, probe = sys.argv[1:]
s = open(entry).read()
recipe = "  recipe_id: foiled-demo-app\n"
assert recipe in s
open(probe_entry, "w").write(
    s.replace("id: foiled/demo-app/1.0.0", "id: foiled/egress-probe/1.0.0", 1)
    .replace(recipe, recipe + f"  image: {probe}\n", 1)
    .replace("port: 8080", "port: 8081", 1)
)
open(entry, "w").write(s.replace(recipe, recipe + f"  image: {demo}\n", 1))
PY
cargo build -q --locked -p foiled-mock-api
target/debug/foiled-mock-api "$API" --lab-host lab-host-1 >"$WORK/mock.log" 2>&1 &
PIDS+=($!)
wait_for "mock API" 60 grep -q '^token:' "$WORK/mock.log"
TOKEN="$(sed -n 's/^token: //p' "$WORK/mock.log")"
PUBLIC_KEY="$(sed -n 's/^public_key = "\(.*\)"/\1/p' "$WORK/mock.log")"

log "5. The attacker's network, then the host agent as its own user"
sudo ip netns add attacker
sudo ip link add "$WAN_IF" type veth peer name eth0 netns attacker
sudo ip addr add "$WAN_GW/24" dev "$WAN_IF"
sudo ip addr add "$FRONTEND/32" dev "$WAN_IF"
sudo ip link set "$WAN_IF" up
attacker ip addr add "$ATTACKER/24" dev eth0
attacker ip link set eth0 up
attacker ip link set lo up
attacker ip route add default via "$WAN_GW"
# Something to reach on each side, so a blocked connection means blocked.
sudo ip netns exec attacker python3 -m http.server 80 --bind "$ATTACKER" --directory "$WORK/fc" >/dev/null 2>&1 &
PIDS+=($!)
python3 -m http.server 9999 --bind 0.0.0.0 --directory "$WORK/fc" >/dev/null 2>&1 &
PIDS+=($!)
sudo ip netns exec attacker python3 -I scripts/firecracker-lab/udp-echo.py "$ATTACKER" 53 &
PIDS+=($!)
# A cloud host has a real metadata service. Elsewhere, the attacker plays it.
if ! curl -s -m 3 -o /dev/null http://169.254.169.254/; then
  attacker ip addr add 169.254.169.254/32 dev lo
  sudo ip route add 169.254.169.254/32 via "$ATTACKER"
  sudo ip netns exec attacker python3 -m http.server 80 --bind 169.254.169.254 --directory "$WORK/fc" >/dev/null 2>&1 &
  PIDS+=($!)
fi
wait_for "a metadata service" 10 curl -s -m 3 -o /dev/null http://169.254.169.254/
wait_for "the attacker's DNS port" 10 python3 -I scripts/firecracker-lab/udp-echo.py --ask "$ATTACKER" 53
wait_for "the attacker's server" 10 curl -sf -o /dev/null "http://$ATTACKER/"
wait_for "the host's server" 10 attacker curl -sf -o /dev/null "http://$FRONTEND:9999/"
# Docker sets the iptables FORWARD policy to drop. The nftables table under
# test still decides: a packet has to pass both.
if sudo iptables -S FORWARD 2>/dev/null | grep -q -- '-P FORWARD DROP'; then
  for d in -i -o; do sudo iptables -I FORWARD "$d" foil+ -j ACCEPT; done
fi

sudo tee /etc/foiled/hostd.toml >/dev/null <<TOML
host_id = "lab-host-1"
api_base = "http://$API"
publicly_exposed = false
sandbox_runtime = "firecracker"
allowlist = ["${DEMO#*@}", "${PROBE#*@}", "emulator:redis/redis-7.0"]
state_dir = "/var/lib/foiled"
poll_secs = 1
heartbeat_secs = 5

[evidence]
interval_secs = 2

[[trusted_keys]]
id = "lab"
public_key = "$PUBLIC_KEY"
TOML
sudo systemctl start foiled-hostd
unit foiled-hostd || fail "foiled-hostd did not start"

log "6. Root refuses what the agent may not have"
REFUSED1="$(launch foiled/demo-app/1.0.0)"
wait_for "refusal without the isolation ruleset" 60 is "$REFUSED1" failed
wait_for "egress_unverified in the audit log" 10 \
  sh -c "curl -sf -H 'authorization: Bearer $TOKEN' 'http://$API/v0/audit?action=job.ack' | grep -q egress_unverified"
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || echo "note: IP forwarding was already on"
sed -e "s/^define WAN_IF .*/define WAN_IF = \"$WAN_IF\"/" \
  -e "s/^define FRONTEND_V4 .*/define FRONTEND_V4 = $FRONTEND/" \
  configs/nftables/honeypot.nft >"$WORK/honeypot.nft"
sudo nft -f "$WORK/honeypot.nft"
REFUSED2="$(launch foiled/egress-probe/1.0.0)"
wait_for "refusal of an image root has not approved" 60 is "$REFUSED2" failed
pgrep -x firecracker >/dev/null && fail "a VM started without approval"
sudo -u foiled-agent systemctl --no-ask-password stop cron.service 2>/dev/null \
  && fail "the agent can stop other units"
sudo -u foiled-agent systemctl --no-ask-password restart foiled-hostd.service 2>/dev/null \
  && fail "the agent can restart itself"
sudo "$LIB/foiled-vmctl" import "$WORK/probe/rootfs.ext4" "$WORK/probe/entry.json"
sudo "$LIB/foiled-vmctl" check

log "7. Launch the demo decoy in a micro-VM"
DEMO_ID="$(launch foiled/demo-app/1.0.0)"
SHORT="${DEMO_ID:0:8}"
closed 8080 || fail "the port was open before launch"
START=$(date +%s)
wait_for "decoy healthy" 90 is "$DEMO_ID" healthy
echo "healthy after about $(($(date +%s) - START))s"
published 8080 || fail "the decoy is healthy but not published"
VMM="$(pgrep -x firecracker)"
OWNER="$(ps -o uid= -p "$VMM" | tr -d ' ')"
[ "$OWNER" -ge 200000 ] || fail "Firecracker runs as UID $OWNER"
grep -q '^CapEff:[[:space:]]*0*$' "/proc/$VMM/status" || fail "Firecracker holds capabilities"
grep -q '^Seccomp:[[:space:]]*2$' "/proc/$VMM/status" || fail "Firecracker has no seccomp filter"
[ -z "$(sudo ip -n "foiled-$SHORT" addr 2>/dev/null)" ] || fail "the VMM's namespace leaked to the host"
sudo ss -H -ltnup | grep -E 'foiled-hostd|firecracker' && fail "a management port is listening"

log "8. Attack it from outside; evidence reaches the control plane"
attacker curl -sS -m 10 -f -o /dev/null "http://$FRONTEND:8080/"
attacker curl -sS -m 10 -X POST "http://$FRONTEND:8080/api/upload?path=../../../tmp/foiled-lab-marker.txt" \
  -H 'user-agent: foiled-firecracker-lab' --data 'firecracker lab marker, not a payload'
echo
iocs() { api GET /v0/exports/iocs.csv; }
has() { iocs | grep -q -- "$1"; }
wait_for "the hook event" 60 has FOILED-DEMO-0001
wait_for "the attacker's real address" 10 has "$ATTACKER"
has 10.85. && fail "a health probe was recorded as an attack"
sudo sh -c "ls /var/lib/foiled/capture/$SHORT/*.pcap*" >/dev/null || fail "no packet capture"

log "9. A guest cannot reach anything but its own services"
PROBE_ID="$(launch foiled/egress-probe/1.0.0)"
wait_for "probe healthy" 90 is "$PROBE_ID" healthy
CONSOLE="/var/lib/foiled/guests/decoys/${PROBE_ID:0:8}/console-g1.log"
wait_for "probe results" 60 sudo grep -q '"probe": "done"' "$CONSOLE"
sudo grep -a '"probe"' "$CONSOLE"
sudo grep -aq '"reached": true' "$CONSOLE" && fail "the guest reached something it must not"
[ "$(sudo grep -ac '"reached": false' "$CONSOLE")" -ge 7 ] || fail "the probe did not test every target"
sudo nft list chain inet foiled drop_egress | grep -q 'counter packets [1-9]' || fail "no egress drop was counted"
act "$PROBE_ID" destroy operator_manual
wait_for "probe destroyed" 60 is "$PROBE_ID" destroyed

log "10. An emulator decoy runs the same way"
REDIS_ID="$(launch emulator/redis/7.0)"
wait_for "emulator healthy" 90 is "$REDIS_ID" healthy
REPLY="$(attacker python3 -c "
import socket
s = socket.create_connection(('$FRONTEND', 6379), 5)
s.sendall(b'*2\r\n\$4\r\nECHO\r\n\$3\r\nlab\r\n')
print(s.recv(64))")"
echo "redis: $REPLY"
seen() { api GET "/v0/attempts?decoy_id=$REDIS_ID" | grep -q "$ATTACKER"; }
wait_for "the emulator's events" 60 seen

log "11. Rotation rebuilds from the image"
act "$DEMO_ID" rotate operator_manual
wait_for "generation 2" 90 at_generation "$DEMO_ID" 2
attacker curl -sS -m 10 -f -o /dev/null "http://$FRONTEND:8080/"
sudo test ! -e "$EVIDENCE/$SHORT-g1/rw.ext4" || fail "the old writable drive was not wiped"

log "12. A compromised decoy is cut off and its drive kept"
attacker curl -sS -m 10 -o /dev/null -X POST "http://$FRONTEND:8080/api/upload?path=../../../tmp/evidence.txt" \
  --data 'evidence-marker-7f3a'
act "$DEMO_ID" mark-compromised reverse_shell
wait_for "quarantine" 60 is "$DEMO_ID" quarantined
closed 8080 || fail "a quarantined decoy is still published"
attacker curl -s -m 3 -o /dev/null "http://$FRONTEND:8080/" && fail "a quarantined decoy still answers"
KEPT="/var/lib/foiled/capture/forensics/$DEMO_ID/g2"
sudo grep -aq evidence-marker-7f3a "$KEPT/rw.ext4" || fail "the drive does not hold the attacker's file"
sudo python3 - "$KEPT" <<'PY'
import hashlib, json, sys
m = json.load(open(f"{sys.argv[1]}/manifest.json"))
h = hashlib.file_digest(open(f"{sys.argv[1]}/{m['file']}", "rb"), "sha256").hexdigest()
assert h == m["sha256"] and m["kind"] == "forensic", m
print("snapshot", m["sha256"][:16], m["size"], "bytes")
PY

# The mock has no bucket. Finished packets must be offered, refused, and kept.
wait_for "an upload attempt" 20 sh -c "sudo journalctl -u foiled-hostd | grep -q 'evidence stays on this host'"
sudo sh -c "grep -l '\"generation\":1' /var/lib/foiled/capture/$SHORT/ring-*.json" >/dev/null \
  || fail "generation 1's packets are not attributed"

log "13. Root never runs a generation twice"
# What a compromised agent could try: ask for the same guest again.
sudo -u foiled-agent systemctl --no-ask-password start "foiled-jailer@$SHORT.service" 2>/dev/null \
  && fail "a retired generation started again"
sudo grep -q 'may not run' "/run/foiled-vm/$SHORT.error" || fail "refused for another reason"
act "$DEMO_ID" rotate reverse_shell
wait_for "generation 3" 90 at_generation "$DEMO_ID" 3

log "14. A VMM that dies takes its published port with it"
sudo pkill -9 -u "$(sudo python3 -c "import json; print(json.load(open('/run/foiled-vm/$SHORT.json'))['uid'])")" firecracker
wait_for "the port to close" 20 closed 8080
wait_for "the interface to go" 10 sh -c "! ip link show foil-$SHORT"
unit "foiled-jailer@$SHORT" && fail "the VM was restarted in place"

log "15. A restarted agent keeps its decoys, and destroy leaves nothing"
RUN="$(systemctl show -P InvocationID "foiled-jailer@${REDIS_ID:0:8}.service")"
sudo systemctl restart foiled-hostd
sleep 5
[ "$(systemctl show -P InvocationID "foiled-jailer@${REDIS_ID:0:8}.service")" = "$RUN" ] \
  || fail "an agent restart disturbed a running decoy"
for d in "$DEMO_ID" "$REDIS_ID" "$REFUSED1" "$REFUSED2"; do
  act "$d" destroy operator_manual
  wait_for "destroyed" 60 is "$d" destroyed
done
pgrep -x firecracker >/dev/null && fail "a VM is still running"
ip -o link | grep -q 'foil-' && fail "an interface is left behind"
[ -z "$(sudo ls -A /srv/jailer/firecracker)" ] || fail "a jail is left behind"
[ -z "$(sudo ls -A /var/lib/foiled/guests/decoys)" ] || fail "a decoy directory is left behind"
[ -z "$(sudo find "$EVIDENCE" -type f)" ] || fail "a writable drive is left behind"
sudo nft list map inet foiled published_tcp | grep -q "$FRONTEND" && fail "a port is still published"

log "16. Closed ports stay closed, and losing the ruleset stops every decoy"
LAST_ID="$(launch emulator/redis/7.0)"
wait_for "a decoy to lose" 90 is "$LAST_ID" healthy
sudo systemctl start foiled-watchdog.timer
sleep 12
unit "foiled-jailer@${LAST_ID:0:8}" || fail "the watchdog stopped a contained decoy"
# Ports that have closed once stay closed, whatever the agent asks for.
AGENT=(sudo -u foiled-agent systemctl --no-ask-password)
"${AGENT[@]}" stop "foiled-publish@${LAST_ID:0:8}.service" || fail "the agent cannot unpublish"
"${AGENT[@]}" start "foiled-publish@${LAST_ID:0:8}.service" 2>/dev/null && fail "a generation was published twice"
closed 6379 || fail "the port is open again"
sudo nft delete table inet foiled
wait_for "the decoy to be stopped" 25 sh -c "! pgrep -x firecracker"
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || fail "forwarding is still on"

echo
echo "Firecracker lab passed on $ARCH."
