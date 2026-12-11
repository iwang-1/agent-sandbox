"""Demo: one agent task is allowed, one out-of-scope task is denied, then the audit log is verified.
   python demo.py                 needs Docker and a local python:3.12-alpine image
   python demo.py --no-container  skips the container (for machines without Docker); the scope checks and audit log still run"""
import os, sys, tempfile
from sandbox.audit import AuditLog
from sandbox.identity import Denied
from sandbox.keys import Keyring
from sandbox.runner import run_in_sandbox

no_container = "--no-container" in sys.argv
ring = Keyring({"k1": os.urandom(32)}, "k1")
audit_key = os.urandom(32)
path = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
log = AuditLog(path, audit_key)


def attempt(label, scopes, resource):
    token = ring.issue("agent-7", label, scopes, ttl=60)
    try:
        claims = ring.verify(token, resource)
    except Denied as e:
        log.record("agent-7", label, "denied", {"resource": resource, "reason": str(e)})
        print(f"[{label}] DENIED  {resource}: {e}")
        return
    log.record("agent-7", label, "allowed", {"resource": resource})
    print(f"[{label}] ALLOWED {resource} (kid={claims['kid']})")
    if resource == "sandbox:run" and not no_container:
        out = run_in_sandbox(ring.keys[ring.current], token, log, ["python", "-c", "import os; print('uid', os.getuid())"])
        print(f"[{label}] container exit={out['code']} stdout={out['stdout'].strip()!r}")


attempt("task-allowed", ["sandbox:run"], "sandbox:run")
attempt("task-denied", ["repo:read:docs/*"], "sandbox:run")
attempt("task-traversal", ["repo:read:docs/*"], "repo:read:docs/../secrets")

print("audit log verifies:", AuditLog.verify(path, audit_key), f"({len(open(path).read().splitlines())} records)")
lines = open(path).read().splitlines()
open(path, "w").write("\n".join([lines[0].replace("allowed", "denied")] + lines[1:]) + "\n")
print("after editing one record:", AuditLog.verify(path, audit_key))
