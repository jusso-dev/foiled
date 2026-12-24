"""Stands in for a DNS server on the attacker's side of the lab.

    udp-echo.py <address> <port>         answer every datagram with itself
    udp-echo.py --ask <address> <port>   succeed if something answers
"""

import socket
import sys

ask = sys.argv[1] == "--ask"
address, port = sys.argv[-2], int(sys.argv[-1])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    if ask:
        s.settimeout(2)
        s.sendto(b"ping", (address, port))
        s.recv(64)
        sys.exit(0)
    s.bind((address, port))
    while True:
        data, peer = s.recvfrom(512)
        s.sendto(data, peer)
