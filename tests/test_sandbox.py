import hashlib, json, subprocess, threading, time, urllib.request, urllib.error, pytest
from sandbox import identity, audit, runner, cache

SECRET = b"s3cret"


# ---- identity ----
def test_scopes_expiry_and_tampering():
    t = identity.issue(SECRET, "agent-7", "task-1", ["sandbox:run", "repo:read:*"], ttl=60, now=lambda: 1000)
    assert identity.verify(SECRET, t, "repo:read:docs", now=lambda: 1010)["agent"] == "agent-7"
    with pytest.raises(identity.Denied, match="not in scope"): identity.verify(SECRET, t, "repo:write:docs", now=lambda: 1010)
    with pytest.raises(identity.Denied, match="expired"): identity.verify(SECRET, t, "sandbox:run", now=lambda: 1061)
    body, sig = t.split(".")
    forged = identity._b64(json.dumps({"agent": "agent-7", "task": "task-1", "scopes": ["*"], "exp": 9e9}).encode()) + "." + sig
    with pytest.raises(identity.Denied, match="bad signature"): identity.verify(SECRET, forged, "anything")
    with pytest.raises(identity.Denied): identity.verify(b"other", t, "sandbox:run", now=lambda: 1010)


# ---- audit ----
def test_audit_chain_detects_edits(tmp_path):
    p = str(tmp_path / "a.jsonl"); log = audit.AuditLog(p)
    for i in range(3): log.record("a", "t", "act", {"i": i})
    assert audit.AuditLog.verify(p)
    lines = open(p).read().splitlines(); rec = json.loads(lines[1]); rec["detail"]["i"] = 99; lines[1] = json.dumps(rec)
    open(p, "w").write("\n".join(lines) + "\n")
    assert not audit.AuditLog.verify(p)


# ---- sandbox (needs docker + python:3.12-alpine) ----
def run(tmp_path, code, **kw):
    log = audit.AuditLog(str(tmp_path / "audit.jsonl"))
    tok = identity.issue(SECRET, "agent-1", "task-1", ["sandbox:run"])
    return runner.run_in_sandbox(SECRET, tok, log, ["python", "-c", code], **kw), log


def test_no_network_readonly_root_and_writable_workdir(tmp_path):
    out, _ = run(tmp_path, "import urllib.request as u\ntry:\n u.urlopen('http://1.1.1.1', timeout=3); print('NET')\nexcept Exception: print('blocked')")
    assert out["stdout"].strip() == "blocked"
    out, _ = run(tmp_path, "open('/etc/pwn','w')")
    assert out["code"] != 0 and "Read-only" in out["stderr"]
    out, _ = run(tmp_path, "open('/work/out.txt','w').write('ok'); print(open('/work/in.txt').read())", files={"in.txt": "hello"})
    assert out["stdout"].strip() == "hello"
    out, _ = run(tmp_path, "import os; print(os.getuid(), 'SECRET_ENV' in os.environ)")
    assert out["stdout"].split() == ["65534", "False"]


def test_timeout_kills_and_container_is_removed(tmp_path):
    out, log = run(tmp_path, "import time; time.sleep(60)", timeout=3)
    assert out["timed_out"]
    assert subprocess.run("docker ps -a --filter name=sbx- -q", shell=True, capture_output=True, text=True).stdout.strip() == ""
    assert audit.AuditLog.verify(log.path)


def test_token_without_scope_cannot_run(tmp_path):
    log = audit.AuditLog(str(tmp_path / "a.jsonl"))
    tok = identity.issue(SECRET, "agent-1", "t", ["repo:read:*"])
    with pytest.raises(identity.Denied): runner.run_in_sandbox(SECRET, tok, log, ["true"])


# ---- remote cache ----
@pytest.fixture
def server(tmp_path):
    store = cache.Store(str(tmp_path / "c"), max_bytes=3000)
    srv = cache.make_server(store); threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", store
    srv.shutdown()


def req(url, method="GET", data=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, method=method)) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, b""


def test_cas_roundtrip_and_hash_verification(server):
    base, _ = server
    blob = b"compiled output"; h = hashlib.sha256(blob).hexdigest()
    assert req(f"{base}/cas/{h}")[0] == 404 and req(f"{base}/cas/{h}", "HEAD")[0] == 404
    assert req(f"{base}/cas/{h}", "PUT", blob)[0] == 200
    assert req(f"{base}/cas/{h}") == (200, blob) and req(f"{base}/cas/{h}", "HEAD")[0] == 200
    assert req(f"{base}/cas/{h}", "PUT", b"tampered")[0] == 400           # poisoned upload rejected
    assert req(f"{base}/cas/{h}") == (200, blob)                          # and the good blob is untouched
    assert req(f"{base}/cas/not-a-hash")[0] == 404
    ac = hashlib.sha256(b"action").hexdigest()
    assert req(f"{base}/ac/{ac}", "PUT", b"any bytes")[0] == 200 and req(f"{base}/ac/{ac}")[1] == b"any bytes"


def test_lru_eviction_keeps_recently_used(server):
    base, store = server
    blobs = [bytes([i]) * 1000 for i in range(3)]; hs = [hashlib.sha256(b).hexdigest() for b in blobs]
    for b, h in zip(blobs, hs): req(f"{base}/cas/{h}", "PUT", b); time.sleep(0.02)
    req(f"{base}/cas/{hs[0]}")                                            # touch the oldest -> now most recent
    time.sleep(0.02)
    extra = b"x" * 1000; req(f"{base}/cas/{hashlib.sha256(extra).hexdigest()}", "PUT", extra)   # 4000 B > 3000 budget
    present = [req(f"{base}/cas/{h}", "HEAD")[0] == 200 for h in hs]
    assert present == [True, False, True]                                 # blob 1 was least recently used


def test_concurrent_puts_of_same_blob(server):
    base, _ = server
    blob = b"z" * 500; h = hashlib.sha256(blob).hexdigest()
    ts = [threading.Thread(target=req, args=(f"{base}/cas/{h}", "PUT", blob)) for _ in range(16)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert req(f"{base}/cas/{h}") == (200, blob)
