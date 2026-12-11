"""Measurements. Each subcommand writes raw numbers to results/<name>.json (never edit these by hand).
   python bench/run.py startup|audit|cache|tokens|all"""
import hashlib, http.client, json, os, platform, statistics as st, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sandbox import audit, identity, keys, runner, cache

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")
IMAGE = "python:3.12-alpine"


def env():
    d = subprocess.run(["docker", "version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}"], capture_output=True, text=True).stdout.strip()
    return {"python": platform.python_version(), "machine": platform.platform(), "cpu_count": os.cpu_count(), "docker_server": d,
            "date": time.strftime("%Y-%m-%d"), "note": "Docker runs inside a Linux VM on this Mac, so container start costs include VM file sharing"}


def pct(xs, p): xs = sorted(xs); return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def summary(xs): return {"n": len(xs), "median": st.median(xs), "p95": pct(xs, 95), "p99": pct(xs, 99), "min": min(xs), "max": max(xs)}


def save(name, data):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name + ".json"), "w") as f: json.dump({"env": env(), **data}, f, indent=1)
    print("wrote", name, flush=True)


def startup(n=30):
    secret = b"k"; tok = identity.issue(secret, "a", "t", ["sandbox:run"], ttl=3600)
    log = audit.AuditLog(os.path.join(tempfile.mkdtemp(), "a.jsonl"))
    def timed(f):
        xs = []
        for _ in range(n):
            t = time.perf_counter(); f(); xs.append((time.perf_counter() - t) * 1000)
        return xs
    plain = lambda: subprocess.run(["docker", "run", "--rm", "--pull=never", IMAGE, "true"], capture_output=True, check=True)
    hard = lambda: subprocess.run(["docker", "run", "--rm", "--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--network", "none",
                                   "--pids-limit", "64", "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.5", IMAGE, "true"], capture_output=True, check=True)
    box = lambda: runner.run_in_sandbox(secret, tok, log, ["true"], image=IMAGE)
    for f in (plain, hard, box): f()                           # warm-up, not counted
    r = {"plain_docker_run": timed(plain), "hardened_docker_run_flags_only": timed(hard), "run_in_sandbox": timed(box)}
    save("startup", {"unit": "ms", "command": "true", "image": IMAGE,
                     "summary": {k: summary(v) for k, v in r.items()}, "raw": r})


def build_log(path, n):
    real = os.fsync; os.fsync = lambda fd: None                 # building the fixture only; measured appends below use the real fsync
    try:
        log = audit.AuditLog(path)
        for i in range(n): log.record("a", f"t{i % 50}", "act", {"i": i})
    finally: os.fsync = real


def audit_bench():
    verify, append = [], []
    for n in (1_000, 10_000, 100_000):
        p = os.path.join(tempfile.mkdtemp(), "a.jsonl"); build_log(p, n)
        ts = []
        for _ in range(3):
            t = time.perf_counter(); assert audit.AuditLog.verify(p); ts.append(time.perf_counter() - t)
        verify.append({"records": n, "seconds_median": st.median(ts), "records_per_s": n / st.median(ts), "raw_seconds": ts})
        log = audit.AuditLog(p); lat = []
        for i in range(300):
            t = time.perf_counter(); log.record("a", "t", "act", {"i": i}); lat.append((time.perf_counter() - t) * 1000)
        append.append({"existing_records": n, "latency_ms": summary(lat), "appends_per_s": 1000 / st.median(lat), "raw_ms": lat})
    save("audit", {"verify": verify, "append_with_fsync": append,
                   "note": "append does one write plus fsync per record and does not re-read the log, so cost should not depend on length"})


class Srv:
    def __init__(self, token=None):
        self.root = tempfile.mkdtemp()
        code = ("import sys,threading;sys.path.insert(0,%r);from sandbox import cache\n"
                "s=cache.make_server(cache.Store(%r,2**31),token=%r);print(s.server_address[1],flush=True);s.serve_forever()") % (
            os.path.dirname(OUT), self.root, token)
        self.p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        self.port = int(self.p.stdout.readline())
    def close(self): self.p.terminate(); self.p.wait()


def cache_bench():
    out = []
    srv = Srv()
    try:
        for size, total in ((4096, 3000), (1 << 20, 300)):
            for conc in (1, 4, 16, 64):
                blobs = [os.urandom(size - 8) + i.to_bytes(8, "big") for i in range(total)]
                keysx = [hashlib.sha256(b).hexdigest() for b in blobs]
                for op in ("PUT", "GET"):
                    lat, errs, lock = [], [0], threading.Lock()
                    def work(idx):
                        mine = []
                        for i in idx:
                            c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=30)
                            t = time.perf_counter()
                            try:
                                c.request(op, f"/cas/{keysx[i]}", body=blobs[i] if op == "PUT" else None); r = c.getresponse(); r.read()
                                ok = r.status == 200
                            except OSError: ok = False
                            mine.append((time.perf_counter() - t) * 1000); c.close()
                            if not ok:
                                with lock: errs[0] += 1
                        with lock: lat.extend(mine)
                    ths = [threading.Thread(target=work, args=(range(k, total, conc),)) for k in range(conc)]
                    t0 = time.perf_counter()
                    for t in ths: t.start()
                    for t in ths: t.join()
                    wall = time.perf_counter() - t0
                    out.append({"op": op, "blob_bytes": size, "concurrency": conc, "requests": total, "errors": errs[0], "wall_s": wall,
                                "req_per_s": total / wall, "mb_per_s": total * size / wall / 1e6, "latency_ms": summary(lat)})
                    print(out[-1]["op"], size, conc, round(out[-1]["req_per_s"]), "req/s", out[-1]["errors"], "errors", flush=True)
    finally: srv.close()
    save("cache", {"note": "server in its own process; client is a threaded Python http.client, one connection per request (server speaks HTTP/1.0); same machine, loopback; cache budget large enough that nothing is evicted",
                   "runs": out})


def tokens(n=100_000):
    secret = b"k" * 32; tok = identity.issue(secret, "a", "t", ["repo:read:src/*", "sandbox:run"], ttl=3600)
    ring = keys.Keyring({"k1": secret}, "k1", None); rt = ring.issue("a", "t", ["repo:read:src/*", "sandbox:run"], ttl=3600)
    for i in range(1000): ring.revoke(jti=f"x{i}")
    res = {}
    for name, f in (("identity.verify", lambda: identity.verify(secret, tok, "repo:read:src/a/b.py")),
                    ("Keyring.verify_1000_revoked", lambda: ring.verify(rt, "repo:read:src/a/b.py")),
                    ("identity.issue", lambda: identity.issue(secret, "a", "t", ["sandbox:run"]))):
        runs = []
        for _ in range(5):
            t = time.perf_counter()
            for _ in range(n): f()
            runs.append(n / (time.perf_counter() - t))
        res[name] = {"ops_per_s_median": st.median(runs), "raw_ops_per_s": runs, "calls_per_run": n}
    save("tokens", {"single_thread": res})


if __name__ == "__main__":
    for w in (sys.argv[1:] or ["all"]):
        for k, f in (("startup", startup), ("audit", audit_bench), ("cache", cache_bench), ("tokens", tokens)):
            if w in (k, "all"): f()
