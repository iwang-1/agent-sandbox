import hashlib, os, socket, threading, time, urllib.request, urllib.error, pytest
from sandbox import cache

BUDGET = 3000


@pytest.fixture
def server(tmp_path):
    store = cache.Store(str(tmp_path / "c"), max_bytes=BUDGET)
    srv = cache.make_server(store); threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", store
    srv.shutdown(); srv.server_close()


def req(url, method="GET", data=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, method=method)) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, b""


def h(b): return hashlib.sha256(b).hexdigest()


def raw(base, request: bytes):
    s = socket.create_connection((base[7:].split(":")[0], int(base.rsplit(":", 1)[1])), timeout=5)
    s.sendall(request); data = s.recv(4096); s.close(); return data


def disk_bytes(store):
    return sum(os.path.getsize(os.path.join(store.root, k, f)) for k in ("cas", "ac") for f in os.listdir(os.path.join(store.root, k)))


def test_cas_roundtrip(server):
    base, _ = server; b = b"compiled output"
    assert req(f"{base}/cas/{h(b)}")[0] == 404 and req(f"{base}/cas/{h(b)}", "HEAD")[0] == 404
    assert req(f"{base}/cas/{h(b)}", "PUT", b)[0] == 200
    assert req(f"{base}/cas/{h(b)}") == (200, b) and req(f"{base}/cas/{h(b)}", "HEAD")[0] == 200


def test_attack_put_wrong_hash_is_rejected_and_stores_nothing(server):
    base, store = server
    assert req(f"{base}/cas/{h(b'good')}", "PUT", b"evil")[0] == 400
    assert req(f"{base}/cas/{h(b'good')}")[0] == 404 and disk_bytes(store) == 0


def test_attack_overwrite_good_blob_with_wrong_content_leaves_good_blob(server):
    base, _ = server; good = b"good"
    req(f"{base}/cas/{h(good)}", "PUT", good)
    assert req(f"{base}/cas/{h(good)}", "PUT", b"evil")[0] == 400
    assert req(f"{base}/cas/{h(good)}") == (200, good)


def test_attack_blob_tampered_on_disk_is_never_served(server):
    base, store = server; good = b"good"; req(f"{base}/cas/{h(good)}", "PUT", good)
    open(store.path("cas", h(good)), "wb").write(b"evil")
    assert req(f"{base}/cas/{h(good)}")[0] == 404
    assert not os.path.exists(store.path("cas", h(good)))


@pytest.mark.parametrize("path", ["/cas/not-a-hash", "/cas/" + "A" * 64, "/cas/" + "a" * 63, "/cas/" + "a" * 65, "/cas/../" + "a" * 64,
                                  "/other/" + "a" * 64, "/cas/" + "a" * 64 + "?x=1", "/cas/" + "a" * 64 + "/x", "/cas/%2e%2e/" + "a" * 64,
                                  "/cas/" + "a" * 64 + "%0a"])
def test_attack_malformed_or_traversal_keys_are_404(server, path):
    base, _ = server
    assert req(base + path)[0] == 404 and req(base + path, "PUT", b"x")[0] == 404


def test_attack_trailing_newline_in_key_does_not_match(server):
    base, _ = server; k = "a" * 64
    assert not raw(base, f"GET /cas/{k}\n HTTP/1.0\r\n\r\n".encode()).startswith(b"HTTP/1.0 200")


def test_attack_oversized_body_over_budget_is_rejected(server):
    base, store = server; big = b"x" * (BUDGET + 1)
    assert req(f"{base}/cas/{h(big)}", "PUT", big)[0] == 413 and disk_bytes(store) == 0
    assert req(f"{base}/ac/{h(b'a')}", "PUT", big)[0] == 413


def test_attack_huge_declared_content_length_is_refused_before_reading(server):
    base, store = server; k = "a" * 64
    r = raw(base, f"PUT /cas/{k} HTTP/1.0\r\nContent-Length: 1000000000000\r\n\r\n".encode())
    assert b" 413 " in r.split(b"\r\n")[0] and disk_bytes(store) == 0


@pytest.mark.parametrize("cl", ["-5", "abc"])
def test_attack_bad_content_length_is_400(server, cl):
    base, _ = server; k = "a" * 64
    assert b" 400 " in raw(base, f"PUT /cas/{k} HTTP/1.0\r\nContent-Length: {cl}\r\n\r\n".encode()).split(b"\r\n")[0]


def test_attack_concurrent_writers_of_same_blob_leave_one_intact_copy(server):
    base, store = server; blob = b"z" * 500
    ts = [threading.Thread(target=req, args=(f"{base}/cas/{h(blob)}", "PUT", blob)) for _ in range(16)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert req(f"{base}/cas/{h(blob)}") == (200, blob) and disk_bytes(store) == 500
    assert not [f for f in os.listdir(os.path.join(store.root, "cas")) if f.endswith(".tmp")]


def test_attack_concurrent_writers_of_same_ac_key_never_produce_a_torn_value(server):
    base, _ = server; k = h(b"action"); vals = [bytes([i]) * 400 for i in range(8)]; seen = []
    def w(v):
        for _ in range(10): req(f"{base}/ac/{k}", "PUT", v)
    def r():
        for _ in range(40): seen.append(req(f"{base}/ac/{k}"))
    ts = [threading.Thread(target=w, args=(v,)) for v in vals] + [threading.Thread(target=r)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert all(s == 404 or (s == 200 and body in vals) for s, body in seen)
    assert req(f"{base}/ac/{k}")[1] in vals


def test_lru_eviction_drops_least_recently_used_under_the_budget(server):
    base, _ = server
    blobs = [bytes([i]) * 1000 for i in range(3)]; hs = [h(b) for b in blobs]
    for b, k in zip(blobs, hs): req(f"{base}/cas/{k}", "PUT", b); time.sleep(0.02)
    req(f"{base}/cas/{hs[0]}"); time.sleep(0.02)                         # touch the oldest
    extra = b"x" * 1000; req(f"{base}/cas/{h(extra)}", "PUT", extra)     # 4000 B > 3000 B budget
    assert [req(f"{base}/cas/{k}", "HEAD")[0] == 200 for k in hs] == [True, False, True]


def test_attack_flood_of_distinct_uploads_never_exceeds_the_byte_budget(server):
    base, store = server
    def w(i):
        for j in range(15): b = f"{i}-{j}".encode() * 100; req(f"{base}/cas/{h(b)}", "PUT", b)
    ts = [threading.Thread(target=w, args=(i,)) for i in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert disk_bytes(store) <= BUDGET


@pytest.fixture
def secured(tmp_path):
    store = cache.Store(str(tmp_path / "c"), max_bytes=BUDGET)
    srv = cache.make_server(store, token="t0ken", timeout=1); threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", store
    srv.shutdown(); srv.server_close()


def authed(url, token, method="GET", data=None):
    r = urllib.request.Request(url, data=data, method=method, headers={"Authorization": f"Bearer {token}"} if token is not None else {})
    try:
        with urllib.request.urlopen(r) as resp: return resp.status, resp.read()
    except urllib.error.HTTPError as e: return e.code, b""


def test_auth_required_for_every_method_and_nothing_is_stored_without_it(secured):
    base, store = secured; b = b"blob"
    for tok in (None, "", "wrong", "t0ken ", "T0KEN"):
        assert authed(f"{base}/cas/{h(b)}", tok, "PUT", b)[0] == 401
        assert authed(f"{base}/cas/{h(b)}", tok)[0] == 401 and authed(f"{base}/cas/{h(b)}", tok, "HEAD")[0] == 401
    assert os.listdir(os.path.join(store.root, "cas")) == []
    assert authed(f"{base}/cas/{h(b)}", "t0ken", "PUT", b)[0] == 200 and authed(f"{base}/cas/{h(b)}", "t0ken") == (200, b)


def test_auth_check_comes_before_key_parsing_so_junk_paths_do_not_probe_anonymously(secured):
    base, _ = secured
    assert authed(f"{base}/nope", None)[0] == 401 and authed(f"{base}/nope", "t0ken")[0] == 404


def test_attack_stalled_upload_is_dropped_at_the_read_timeout_and_stores_nothing(secured):
    base, store = secured; b = b"x" * 100
    s = socket.create_connection(("127.0.0.1", int(base.rsplit(":", 1)[1])), timeout=5)
    s.sendall(f"PUT /cas/{h(b)} HTTP/1.1\r\nAuthorization: Bearer t0ken\r\nContent-Length: 100\r\n\r\n".encode() + b"x" * 10)
    t = time.time(); closed = s.recv(10) == b""               # server closes after ~1 s of silence instead of waiting forever
    assert closed and time.time() - t < 4
    assert os.listdir(os.path.join(store.root, "cas")) == [] and authed(f"{base}/cas/{h(b)}", "t0ken")[0] == 404


def test_attack_silent_connection_is_dropped_and_server_keeps_serving(secured):
    base, _ = secured
    idle = socket.create_connection(("127.0.0.1", int(base.rsplit(":", 1)[1])), timeout=5)
    t = time.time(); assert idle.recv(10) == b"" and time.time() - t < 4
    assert authed(f"{base}/cas/{h(b'q')}", "t0ken", "PUT", b"q")[0] == 200


def test_store_rebuilds_its_lru_index_after_a_restart_and_still_respects_the_budget(tmp_path):
    s = cache.Store(str(tmp_path / "c"), max_bytes=1000)
    blobs = [bytes([i]) * 400 for i in range(2)]
    for i, b in enumerate(blobs): s.put("cas", h(b), b); os.utime(s.path("cas", h(b)), (100 + i, 100 + i))
    open(os.path.join(s.root, "cas", "x.1.tmp"), "wb").write(b"junk")      # crash leftover
    s2 = cache.Store(s.root, max_bytes=1000)
    assert s2.total == 800 and not os.path.exists(os.path.join(s.root, "cas", "x.1.tmp"))
    new = b"n" * 400; s2.put("cas", h(new), new)
    assert s2.get("cas", h(blobs[0])) is None and s2.get("cas", h(blobs[1])) == blobs[1] and s2.total == 800
