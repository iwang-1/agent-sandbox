"""One short-lived, locked-down container per task."""
import subprocess, uuid, os, shutil, tempfile
from .identity import verify
from .audit import AuditLog


def stage(work, files):
    """Write `files` under `work`. Absolute names, `..` and anything that resolves outside `work` are refused."""
    root = os.path.realpath(work)
    for name, content in files.items():
        dest = os.path.realpath(os.path.join(root, name))
        if os.path.isabs(name) or os.path.commonpath([root, dest]) != root or dest == root:
            raise ValueError(f"file name escapes the work dir: {name!r}")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w") as f: f.write(content)


def sandbox_user():
    """uid:gid the container runs as. The per-task work dir is mode 0700 and owned by this user, so nobody else on the host
    can read or write it. A non-root host user is reused as is; root falls back to 65534 and the dir is chowned to it."""
    uid, gid = os.getuid(), os.getgid()
    return (uid, gid) if uid != 0 else (65534, 65534)


def docker_args(name, work, image, mem, cpus, network):
    args = ["docker", "run", "--name", name, "--pull=never", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--user", "%d:%d" % sandbox_user(), "--pids-limit", "64", "--memory", mem, "--memory-swap", mem,
            "--cpus", cpus, "--tmpfs", "/tmp:size=16m", "-v", f"{work}:/work:rw", "-w", "/work"]
    if not network: args += ["--network", "none"]
    return args + [image]


def run_in_sandbox(secret, token, log: AuditLog, command: list, files: dict | None = None, image="python:3.12-alpine",
                   timeout=20, mem="128m", cpus="0.5", network=False):
    """Check the token for `sandbox:run`, then run `command` in a throwaway container: no network, read-only root,
    all caps dropped, non-root, pid/mem/cpu limited, writable only in /work (tmpfs-sized copy of `files`). Always removed."""
    claims = verify(secret, token, "sandbox:run")
    if network: verify(secret, token, "sandbox:network")      # opening the network needs its own scope
    name = "sbx-" + uuid.uuid4().hex[:10]
    work = tempfile.mkdtemp(prefix=name)           # mode 0700, owned by the host user
    try:
        stage(work, files or {})
        if os.getuid() == 0: shutil.chown(work, 65534, 65534); [shutil.chown(os.path.join(d, n), 65534, 65534) for d, ds, fs in os.walk(work) for n in ds + fs]
    except BaseException: shutil.rmtree(work, ignore_errors=True); raise
    args = docker_args(name, work, image, mem, cpus, network)
    log.record(claims["agent"], claims["task"], "sandbox.start", {"container": name, "cmd": command, "network": network})
    try:
        r = subprocess.run(args + command, capture_output=True, text=True, timeout=timeout)
        out = {"code": r.returncode, "stdout": r.stdout, "stderr": r.stderr, "timed_out": False}
    except subprocess.TimeoutExpired:
        out = {"code": -1, "stdout": "", "stderr": "timeout", "timed_out": True}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)     # container never outlives the task
        shutil.rmtree(work, ignore_errors=True)
    log.record(claims["agent"], claims["task"], "sandbox.end", {"container": name, "code": out["code"], "timed_out": out["timed_out"]})
    return out
