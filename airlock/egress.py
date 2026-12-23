"""The sandbox's only way out: a small filtering HTTP proxy on a Unix socket.

The sandbox has no network interface of its own. Every request comes through
here, where private and internal addresses are refused, so a hostile page cannot
use the sandbox to reach the company network. The name is resolved once and that
same address is used, so a site cannot pass the check and then switch address.
"""
import ipaddress
import select
import socket
import threading
from urllib.parse import urlsplit

ALLOWED_PORTS = {80, 443}
MAX_BYTES = 30_000_000


class Egress:
    def __init__(self, socket_path, lab=None):
        self.lab = lab  # (domain suffix, port): send those names to the local lab
        self.log = []
        self._bytes = 0
        self._server = socket.socket(socket.AF_UNIX)
        self._server.bind(str(socket_path))
        self._server.listen(64)
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self._server.close()

    def _accept(self):
        while True:
            try:
                client, _ = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def route(self, host, port):
        """Return the address to connect to, or raise PermissionError."""
        if self.lab and host.endswith(self.lab[0]):
            return "127.0.0.1", self.lab[1]
        if self.lab:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                raise PermissionError("outside the lab") from None
        if port not in ALLOWED_PORTS:
            raise PermissionError("port not allowed")
        addresses = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        if not all(ipaddress.ip_address(a).is_global for a in addresses):
            raise PermissionError("private address")
        return sorted(addresses)[0], port

    def _serve(self, client):
        upstream = None
        try:
            client.settimeout(15)
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 65536:
                chunk = client.recv(4096)
                if not chunk:
                    return
                head += chunk
            line, _, rest = head.partition(b"\r\n")
            method, target, version = line.decode("latin-1").split(" ", 2)
            url = urlsplit("//" + target if method == "CONNECT" else target)
            host, port = (url.hostname or "").lower(), url.port or (443 if method == "CONNECT" else 80)
            try:
                address = self.route(host, port)
            except (PermissionError, OSError) as error:
                reason = str(error) if isinstance(error, PermissionError) else "could not be resolved"
                self.log.append({"host": host, "refused": reason})
                client.sendall(b"HTTP/1.1 403 Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            self.log.append({"host": host, "refused": None})
            upstream = socket.create_connection(address, timeout=10)
            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            else:
                path = (url.path or "/") + (f"?{url.query}" if url.query else "")
                headers, _, body = rest.partition(b"\r\n\r\n")
                kept = [h for h in headers.split(b"\r\n")
                        if not h.lower().startswith((b"connection:", b"proxy-"))]
                upstream.sendall(f"{method} {path} {version}\r\n".encode("latin-1")
                                 + b"\r\n".join([*kept, b"Connection: close"]) + b"\r\n\r\n" + body)
            self._pump(client, upstream)
        except (OSError, ValueError):
            pass
        finally:
            client.close()
            if upstream:
                upstream.close()

    def _pump(self, a, b):
        while self._bytes < MAX_BYTES:
            ready, _, _ = select.select([a, b], [], [], 15)
            if not ready:
                return
            for source in ready:
                data = source.recv(65536)
                if not data:
                    return
                self._bytes += len(data)
                (b if source is a else a).sendall(data)
