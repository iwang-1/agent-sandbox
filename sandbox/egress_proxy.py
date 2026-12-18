"""Allowlisting CONNECT proxy: the only way out for a sandbox that is allowed some hosts.
Runs in its own container (see runner.py), or in-process in tests. Stdlib only.
  env ALLOW        comma list of host or host:port (port defaults to 443)
  env BLOCK_PRIVATE  "1" (default): refuse any name that resolves to a non-global address (loopback, LAN, link-local, metadata)
IPv6 literals are not supported in ALLOW. Plain http:// proxying is not supported (405): only CONNECT, so HTTPS and tunnelled traffic.
The destination is resolved once, checked, and that exact address is connected to, so DNS rebinding cannot swap it afterwards."""
import ipaddress, os, select, socket, sys, threading, time

MAX_CONN, MAX_SECONDS, MAX_HEADER = 32, 300, 8192


def parse_allow(text):
    out = set()
    for item in filter(None, (t.strip().lower() for t in text.split(","))):
        host, _, port = item.rpartition(":") if item.count(":") == 1 else (item, "", "443")
        out.add((host, int(port or 443)))
    return out


def check(host, port, allow, block_private=True):
    """Return the address to connect to, or raise PermissionError with the reason."""
    if (host.lower(), port) not in allow: raise PermissionError("not on the allowlist")
    try: infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError: raise PermissionError("does not resolve")
    addrs = [i[4][0] for i in infos]
    if block_private and not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs): raise PermissionError("resolves to a non-public address")
    return addrs[0]


def _relay(a, b):
    end = time.monotonic() + MAX_SECONDS
    while time.monotonic() < end:
        r, _, _ = select.select([a, b], [], [], 5)
        for s in r:
            data = s.recv(65536)
            if not data: return
            (b if s is a else a).sendall(data)


def _handle(conn, allow, block_private, log):
    try:
        conn.settimeout(10)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < MAX_HEADER:
            chunk = conn.recv(4096)
            if not chunk: return
            buf += chunk
        parts = buf.split(b"\r\n", 1)[0].decode("latin-1").split()
        if len(parts) != 3 or parts[0] != "CONNECT":
            conn.sendall(b"HTTP/1.1 405 CONNECT only\r\nContent-Length: 0\r\n\r\n"); log("DENY non-CONNECT request"); return
        host, _, port = parts[1].rpartition(":")
        try: port = int(port)
        except ValueError: conn.sendall(b"HTTP/1.1 400 bad target\r\nContent-Length: 0\r\n\r\n"); log("DENY malformed target"); return
        try: addr = check(host.strip("[]"), port, allow, block_private)
        except PermissionError as e:
            conn.sendall(b"HTTP/1.1 403 denied\r\nContent-Length: 0\r\n\r\n"); log(f"DENY {host}:{port} ({e})"); return
        try: up = socket.create_connection((addr, port), 10)
        except OSError: conn.sendall(b"HTTP/1.1 502 upstream failed\r\nContent-Length: 0\r\n\r\n"); log(f"FAIL {host}:{port}"); return
        with up:
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n"); log(f"ALLOW {host}:{port}")
            conn.settimeout(None); _relay(conn, up)
    except OSError:
        pass
    finally:
        conn.close()


def serve(port, allow, block_private=True, log=None, bind="0.0.0.0", ready=None):
    log = log or (lambda m: print(m, flush=True))
    srv = socket.create_server((bind, port), backlog=64)
    slots = threading.BoundedSemaphore(MAX_CONN)
    if ready: ready(srv.getsockname()[1])
    def accept():
        while True:
            try: conn, _ = srv.accept()
            except OSError: return                                          # listener closed
            if not slots.acquire(blocking=False): conn.close(); continue      # over the connection cap: drop
            def run(c=conn):
                try: _handle(c, allow, block_private, log)
                finally: slots.release()
            threading.Thread(target=run, daemon=True).start()
    return srv, accept


if __name__ == "__main__":
    srv, accept = serve(3128, parse_allow(os.environ["ALLOW"]), os.environ.get("BLOCK_PRIVATE", "1") == "1")
    print("ready", flush=True); accept()
