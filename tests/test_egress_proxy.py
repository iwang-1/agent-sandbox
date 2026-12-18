"""The egress proxy's decisions, with no Docker: a local origin on loopback stands in for the internet."""
import socket, threading
import pytest
from sandbox import egress_proxy as ep


@pytest.fixture
def origin():
    s = socket.create_server(("127.0.0.1", 0)); got = []
    def serve():
        while True:
            try: c, _ = s.accept()
            except OSError: return
            c.sendall(b"hello from origin"); c.close(); got.append(1)
    threading.Thread(target=serve, daemon=True).start()
    yield s.getsockname()[1], got
    s.close()


def start(allow, block_private):
    logs = []; ports = []
    srv, accept = ep.serve(0, ep.parse_allow(allow), block_private, log=logs.append, bind="127.0.0.1", ready=ports.append)
    threading.Thread(target=accept, daemon=True).start()
    return ports[0], logs, srv


def connect(proxy_port, target):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        d = s.recv(1024)
        if not d: break
        head += d
    return s, head


def test_parse_allow_defaults_to_443_and_lowercases():
    assert ep.parse_allow("PyPI.org, files.example.com:8080") == {("pypi.org", 443), ("files.example.com", 8080)}


def test_allowed_host_is_tunnelled_and_logged(origin):
    port, got = origin; pp, logs, srv = start(f"127.0.0.1:{port}", block_private=False)
    s, head = connect(pp, f"127.0.0.1:{port}")
    body = head + s.recv(100)      # the origin bytes may arrive with the tunnel reply
    assert head.startswith(b"HTTP/1.1 200") and body.endswith(b"hello from origin") and logs == [f"ALLOW 127.0.0.1:{port}"]
    srv.close()


def test_attack_host_not_on_the_allowlist_is_refused_and_the_origin_never_hit(origin):
    port, got = origin; pp, logs, srv = start("example.com", block_private=False)
    _, head = connect(pp, f"127.0.0.1:{port}")
    assert head.startswith(b"HTTP/1.1 403") and not got and "not on the allowlist" in logs[0]
    srv.close()


def test_attack_right_host_wrong_port_is_refused(origin):
    port, got = origin; pp, logs, srv = start("127.0.0.1:1", block_private=False)
    assert connect(pp, f"127.0.0.1:{port}")[1].startswith(b"HTTP/1.1 403") and not got
    srv.close()


@pytest.mark.parametrize("name", ["127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1", "192.168.1.1"])
def test_attack_allowlisted_name_that_resolves_to_a_private_address_is_refused(origin, name):
    # an allowlisted name pointing at loopback, LAN or the metadata address (DNS rebinding, SSRF) is not reachable
    port, got = origin; pp, logs, srv = start(f"{name}:{port}", block_private=True)
    _, head = connect(pp, f"{name}:{port}")
    assert head.startswith(b"HTTP/1.1 403") and not got and "non-public" in logs[0]
    srv.close()


def test_attack_plain_http_request_through_the_proxy_is_refused(origin):
    port, got = origin; pp, logs, srv = start(f"127.0.0.1:{port}", block_private=False)
    s = socket.create_connection(("127.0.0.1", pp), timeout=5)
    s.sendall(f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n".encode())
    assert s.recv(100).startswith(b"HTTP/1.1 405") and not got
    srv.close()


@pytest.mark.parametrize("line", [b"CONNECT\r\n\r\n", b"CONNECT a:b HTTP/1.1\r\n\r\n", b"\x00\xff\r\n\r\n", b"CONNECT " + b"a" * 9000])
def test_attack_malformed_requests_get_an_error_not_a_crash(origin, line):
    pp, logs, srv = start("a:1", block_private=True)
    s = socket.create_connection(("127.0.0.1", pp), timeout=15); s.sendall(line)
    assert s.recv(100)[:9] in (b"HTTP/1.1 ", b"")
    s2, head = connect(pp, "a:1")                       # still serving afterwards
    assert head.startswith(b"HTTP/1.1")
    srv.close()
