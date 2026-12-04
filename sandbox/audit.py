"""Append-only, hash-chained JSONL audit trail: editing or deleting any past record breaks verification."""
import hashlib, json, time


class AuditLog:
    def __init__(self, path):
        self.path, self.prev = path, "0" * 64
        try:
            with open(path) as f:
                for line in f:
                    self.prev = json.loads(line)["hash"]
        except FileNotFoundError:
            pass

    def record(self, agent, task, action, detail, now=time.time):
        rec = {"ts": now(), "agent": agent, "task": task, "action": action, "detail": detail, "prev": self.prev}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()
        with open(self.path, "a") as f:
            f.write(json.dumps(rec) + "\n")
        self.prev = rec["hash"]

    @staticmethod
    def verify(path) -> bool:
        prev = "0" * 64
        with open(path) as f:
            for line in f:
                rec = json.loads(line)
                h = rec.pop("hash")
                if rec["prev"] != prev or hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
                    return False
                prev = h
        return True
