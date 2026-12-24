"""A web server that answers every request with "ok", for the lab.

    http-ok.py <address> <port>

Not `python3 -m http.server`: that looks its own address up in DNS before it
listens, which can hang for longer than the lab waits when the resolver
cannot be reached from the attacker's network namespace.
"""

import socket
import sys

REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"

server = socket.create_server((sys.argv[1], int(sys.argv[2])))
while True:
    client, _ = server.accept()
    with client:
        client.settimeout(2)
        try:
            client.recv(4096)
            client.sendall(REPLY)
        except OSError:
            pass
