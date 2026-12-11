"""Bazel-style HTTP remote cache (the protocol Bazel's --remote_cache=http://... speaks):
   GET/HEAD/PUT /cas/<sha256> (content-addressed: body must hash to the path) and GET/PUT /ac/<sha256> (action results).
   Disk-backed with least-recently-used eviction to a byte budget. Optional bearer-token auth (`token`) and a per-connection
   socket timeout (`timeout`, seconds) so a client that stalls mid-request frees its thread."""
import hashlib, hmac, os, re, threading, time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = re.compile(r"/(cas|ac)/([0-9a-f]{64})")   # used with fullmatch: "$" would let a trailing newline through


class Store:
    """LRU order and total size are kept in memory (`index`, oldest first) and rebuilt from file mtimes at start, so a PUT
    costs O(evicted files), not a stat of every file in the cache."""
    def __init__(self, root, max_bytes):
        self.root, self.max, self.lock = root, max_bytes, threading.Lock()
        for k in ("cas", "ac"): os.makedirs(os.path.join(root, k), exist_ok=True)
        found = []
        for k in ("cas", "ac"):
            for f in os.listdir(os.path.join(root, k)):
                p = os.path.join(root, k, f)
                if f.endswith(".tmp"): os.remove(p); continue          # leftover from a crash mid-write
                found.append((os.stat(p).st_mtime, os.path.getsize(p), p))
        self.index = OrderedDict((p, size) for _, size, p in sorted(found)); self.total = sum(self.index.values())

    def path(self, kind, key): return os.path.join(self.root, kind, key)

    def _drop(self, p):
        with self.lock:
            self.total -= self.index.pop(p, 0)

    def get(self, kind, key):
        p = self.path(kind, key)
        try:
            with open(p, "rb") as f: data = f.read()
        except FileNotFoundError:
            return None
        if kind == "cas" and hashlib.sha256(data).hexdigest() != key:   # blob changed on disk: drop it, never serve it
            try: os.remove(p)
            except FileNotFoundError: pass
            self._drop(p); return None
        with self.lock:
            if p in self.index: self.index.move_to_end(p)               # most recently used
        return data

    def put(self, kind, key, data):
        p = self.path(kind, key); tmp = p + f".{threading.get_ident()}.tmp"
        with open(tmp, "wb") as f: f.write(data)
        with self.lock:
            os.replace(tmp, p)                                          # atomic: concurrent readers never see partial files
            self.total += len(data) - self.index.pop(p, 0); self.index[p] = len(data)
            while self.total > self.max and self.index:
                old, size = self.index.popitem(last=False); self.total -= size
                try: os.remove(old)
                except FileNotFoundError: pass


def make_server(store: Store, port=0, token=None, timeout=10):
    want = f"Bearer {token}".encode() if token else None

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _m(self):
            if want is not None and not hmac.compare_digest(self.headers.get("Authorization", "").encode(), want):
                self.send_response(401); self.send_header("WWW-Authenticate", "Bearer"); self.send_header("Content-Length", "0"); self.end_headers()
                self.close_connection = True; return None      # unread request body is dropped with the connection
            m = KEY.fullmatch(self.path)
            if not m: self.send_error(404); return None
            return m.groups()
        def do_GET(self):
            k = self._m()
            if not k: return
            data = store.get(*k)
            if data is None: self.send_error(404); return
            self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        def do_HEAD(self):
            k = self._m()
            if not k: return
            self.send_response(200 if os.path.exists(store.path(*k)) else 404); self.send_header("Content-Length", "0"); self.end_headers()
        def do_PUT(self):
            k = self._m()
            if not k: return
            try: n = int(self.headers.get("Content-Length", 0))
            except ValueError: n = -1
            if n < 0: self.send_error(400, "bad Content-Length"); return
            if n > store.max: self.send_error(413, "larger than the whole cache budget"); return   # checked before reading the body
            try: data = self.rfile.read(n)
            except TimeoutError: self.close_connection = True; return      # client stalled mid-body: drop it, store nothing
            if k[0] == "cas" and hashlib.sha256(data).hexdigest() != k[1]:
                self.send_error(400, "content hash mismatch"); return      # a cache must never serve poisoned blobs
            store.put(*k, data)
            self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    H.timeout = timeout                            # StreamRequestHandler applies this to the connection socket
    ThreadingHTTPServer.request_queue_size = 128   # default backlog of 5 resets bursts of parallel uploads
    return ThreadingHTTPServer(("127.0.0.1", port), H)
