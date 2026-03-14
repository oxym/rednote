"""
Minimal HTTP CONNECT proxy that adds Basic auth to an upstream proxy.

Listens on 127.0.0.1:LOCAL_PORT and forwards CONNECT tunnels to the upstream
proxy with a Proxy-Authorization header.  Chrome's --proxy-server flag is
pointed at the local port so it never has to deal with auth itself.

Usage (internal helper – started automatically by chrome_launcher):
    python auth_proxy.py  # reads config from env vars
"""

import base64
import os
import select
import socket
import threading
from urllib.parse import urlparse

LOCAL_HOST = "127.0.0.1"
LOCAL_PORT = 8899
BUFFER_SIZE = 65536


def _upstream_from_env() -> "tuple[str, int, str] | None":
    """Return (host, port, b64_credentials) from proxy env vars, or None."""
    proxy_url = (
        os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or
        os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY")
    )
    if not proxy_url:
        return None
    parsed = urlparse(proxy_url)
    if not parsed.hostname or not parsed.port:
        return None
    if parsed.username and parsed.password:
        raw = f"{parsed.username}:{parsed.password}".encode()
        b64 = base64.b64encode(raw).decode()
        return (parsed.hostname, parsed.port, b64)
    return (parsed.hostname, parsed.port, "")


def _relay(src: socket.socket, dst: socket.socket):
    """Relay data between two sockets until either closes."""
    try:
        while True:
            r, _, _ = select.select([src, dst], [], [], 60)
            if not r:
                break
            for s in r:
                data = s.recv(BUFFER_SIZE)
                if not data:
                    return
                (dst if s is src else src).sendall(data)
    except OSError:
        pass


def _handle(client: socket.socket, upstream_info: tuple):
    host, port, b64_creds = upstream_info
    try:
        # Read the request from Chrome (up to end of headers)
        request = b""
        while b"\r\n\r\n" not in request:
            chunk = client.recv(BUFFER_SIZE)
            if not chunk:
                return
            request += chunk

        first_line = request.split(b"\r\n")[0].decode(errors="replace")

        # Connect to upstream proxy
        upstream = socket.create_connection((host, port), timeout=30)

        if first_line.upper().startswith("CONNECT "):
            # HTTPS CONNECT tunnel: forward with auth header
            connect_line = first_line.encode() + b"\r\n"
            if b64_creds:
                connect_line += f"Proxy-Authorization: Basic {b64_creds}\r\n".encode()
            connect_line += b"\r\n"
            upstream.sendall(connect_line)

            # Read upstream's response to CONNECT
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = upstream.recv(BUFFER_SIZE)
                if not chunk:
                    break
                response += chunk

            client.sendall(response)
            if b" 200 " not in response.split(b"\r\n")[0]:
                return  # CONNECT failed

            # Relay the encrypted tunnel bidirectionally
            _relay(client, upstream)
        else:
            # Plain HTTP request: inject auth header and forward to upstream
            headers, _, body = request.partition(b"\r\n\r\n")
            lines = headers.split(b"\r\n")
            new_lines = [lines[0]]
            for line in lines[1:]:
                if line.lower().startswith(b"proxy-authorization:"):
                    continue  # remove existing auth; we'll add ours
                new_lines.append(line)
            if b64_creds:
                new_lines.append(f"Proxy-Authorization: Basic {b64_creds}".encode())
            modified = b"\r\n".join(new_lines) + b"\r\n\r\n" + body
            upstream.sendall(modified)
            _relay(client, upstream)
    except OSError:
        pass
    finally:
        for sock in (client,):
            try:
                sock.close()
            except OSError:
                pass


def start(local_port: int = LOCAL_PORT) -> "socket.socket":
    """Start the proxy on local_port in daemon threads. Returns server socket."""
    upstream_info = _upstream_from_env()
    if not upstream_info:
        raise RuntimeError("No upstream proxy configured in environment.")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((LOCAL_HOST, local_port))
    server.listen(64)

    def _accept_loop():
        while True:
            try:
                client, _ = server.accept()
                t = threading.Thread(target=_handle, args=(client, upstream_info), daemon=True)
                t.start()
            except OSError:
                break

    threading.Thread(target=_accept_loop, daemon=True).start()
    return server


if __name__ == "__main__":
    import time
    srv = start()
    print(f"[auth_proxy] Listening on {LOCAL_HOST}:{LOCAL_PORT}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.close()
