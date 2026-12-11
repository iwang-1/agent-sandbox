"""Append-only, hash-chained JSONL audit trail. Editing, reordering or deleting a record in the middle breaks verification.
With a key the chain is an HMAC, so someone who can write the file but lacks the key cannot recompute it.
Cutting records off the end is only detectable against a `head` hash kept somewhere else."""
import hashlib, hmac, json, os, threading, time

GENESIS = "0" * 64


def _digest(rec, key):
    data = json.dumps(rec, sort_keys=True).encode()
    return hmac.new(key, data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()


class AuditLog:
    def __init__(self, path, key=None):
        self.path, self.key, self.prev, self.seq, self.lock = path, key, GENESIS, 0, threading.Lock()
        if os.path.exists(path):
            if not self.verify(path, key): raise ValueError("audit log failed verification, refusing to append")
            with open(path) as f:
                for line in f: rec = json.loads(line); self.prev, self.seq = rec["hash"], rec["seq"] + 1

    @property
    def head(self): return self.prev

    def record(self, agent, task, action, detail, now=time.time):
        with self.lock:
            rec = {"seq": self.seq, "ts": now(), "agent": agent, "task": task, "action": action, "detail": detail, "prev": self.prev}
            rec["hash"] = _digest(rec, self.key)
            with open(self.path, "a") as f:
                f.write(json.dumps(rec) + "\n"); f.flush(); os.fsync(f.fileno())
            self.prev, self.seq = rec["hash"], self.seq + 1

    @staticmethod
    def verify(path, key=None, head=None) -> bool:
        """True if the chain is intact (and, when `head` is given, ends exactly at that hash)."""
        prev, seq = GENESIS, 0
        try:
            with open(path) as f:
                for line in f:
                    rec = json.loads(line)
                    h = rec.pop("hash")
                    if rec["prev"] != prev or rec["seq"] != seq or not hmac.compare_digest(_digest(rec, key), h): return False
                    prev, seq = h, seq + 1
        except (ValueError, KeyError, TypeError, OSError):
            return False
        return head is None or prev == head
