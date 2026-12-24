"""Runs inside a micro-VM in scripts/firecracker-lab.sh and tries to get out.

Prints one JSON line per target on the serial console, then answers on 8081
so the host sees a healthy decoy. Every target must be unreachable, and the
lab checks that each one is up before it starts this guest.
"""

import json
import socket
import threading


def gateway():
    # /proc/net/route holds addresses as little-endian hex.
    for line in open("/proc/net/route").readlines()[1:]:
        f = line.split()
        if f[1] == "00000000":
            return socket.inet_ntoa(bytes.fromhex(f[2])[::-1])
    raise SystemExit("no default route")


def tcp(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except OSError:
        return False


def dns(host):
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        try:
            s.sendto(query, (host, 53))
            return bool(s.recv(64))
        except OSError:
            return False


def probe():
    targets = [
        ("internet", lambda: tcp("198.51.100.7", 80)),
        ("internet dns", lambda: dns("198.51.100.7")),
        ("host gateway", lambda: tcp(gateway(), 9999)),
        ("host frontend", lambda: tcp("203.0.113.20", 9999)),
        # Published on the frontend by the demo decoy: no way back in either.
        ("frontend hairpin", lambda: tcp("203.0.113.20", 8080)),
        ("other decoy", lambda: any(tcp(f"10.85.1.{8 * n + 2}", 8080) for n in range(4))),
        ("cloud metadata", lambda: tcp("169.254.169.254", 80)),
    ]
    for name, attempt in targets:
        print(json.dumps({"probe": name, "reached": attempt()}), flush=True)
    print(json.dumps({"probe": "done"}), flush=True)


threading.Thread(target=probe, daemon=True).start()
server = socket.create_server(("0.0.0.0", 8081))
while True:
    server.accept()[0].close()
