"""One short-lived, locked-down container per task."""
import subprocess, uuid, os, shutil, tempfile
from .identity import verify
from .audit import AuditLog


def run_in_sandbox(secret, token, log: AuditLog, command: list, files: dict | None = None, image="python:3.12-alpine",
                   timeout=20, mem="128m", cpus="0.5", network=False):
    """Check the token for `sandbox:run`, then run `command` in a throwaway container: no network, read-only root,
    all caps dropped, non-root, pid/mem/cpu limited, writable only in /work (tmpfs-sized copy of `files`). Always removed."""
    claims = verify(secret, token, "sandbox:run")
    name = "sbx-" + uuid.uuid4().hex[:10]
    work = tempfile.mkdtemp(prefix=name)
    for p, content in (files or {}).items():
        with open(os.path.join(work, p), "w") as f:
            f.write(content)
    os.chmod(work, 0o777)
    args = ["docker", "run", "--name", name, "--pull=never", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--user", "65534:65534", "--pids-limit", "64", "--memory", mem, "--cpus", cpus,
            "--tmpfs", "/tmp:size=16m", "-v", f"{work}:/work:rw", "-w", "/work"]
    if not network:
        args += ["--network", "none"]
    log.record(claims["agent"], claims["task"], "sandbox.start", {"container": name, "cmd": command, "network": network})
    try:
        r = subprocess.run(args + [image] + command, capture_output=True, text=True, timeout=timeout)
        out = {"code": r.returncode, "stdout": r.stdout, "stderr": r.stderr, "timed_out": False}
    except subprocess.TimeoutExpired:
        out = {"code": -1, "stdout": "", "stderr": "timeout", "timed_out": True}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)     # container never outlives the task
        shutil.rmtree(work, ignore_errors=True)
    log.record(claims["agent"], claims["task"], "sandbox.end", {"container": name, "code": out["code"], "timed_out": out["timed_out"]})
    return out
