"""One short-lived, locked-down container per task."""
import subprocess, uuid, os, shutil, tempfile, time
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


def _remove_container(name):
    """Return a diagnostic category without logging Docker output."""
    try:
        result = subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return type(exc).__name__
    if result.returncode:
        return f"exit_{result.returncode}"
    return None


def run_in_sandbox(secret, token, log: AuditLog, command: list, files: dict | None = None,
                   image="python:3.12-alpine", timeout=20, mem="128m", cpus="0.5", network=False):
    """Run a command in a fresh task directory and record execution and cleanup separately."""
    claims = verify(secret, token, "sandbox:run")
    if network:
        verify(secret, token, "sandbox:network")
    name = "sbx-" + uuid.uuid4().hex[:10]
    work = tempfile.mkdtemp(prefix=name)
    try:
        stage(work, files or {})
        if os.getuid() == 0:
            shutil.chown(work, 65534, 65534)
            for directory, dirs, files_in_dir in os.walk(work):
                for entry in dirs + files_in_dir:
                    shutil.chown(os.path.join(directory, entry), 65534, 65534)
        args = docker_args(name, work, image, mem, cpus, network)
        log.record(claims["agent"], claims["task"], "sandbox.start",
                   {"container": name, "cmd": command, "network": network})
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise

    end = {"container": name, "code": None, "timed_out": False}
    start = time.monotonic_ns()
    try:
        result = subprocess.run(args + command, capture_output=True, text=True, timeout=timeout)
        end["code"] = result.returncode
        out = {"code": result.returncode, "stdout": result.stdout,
               "stderr": result.stderr, "timed_out": False}
    except subprocess.TimeoutExpired:
        end.update(code=-1, timed_out=True)
        out = {"code": -1, "stdout": "", "stderr": "timeout", "timed_out": True}
    except BaseException as exc:
        end["runner_error"] = type(exc).__name__
        raise
    finally:
        finished = time.monotonic_ns()
        end["duration_ns"] = finished - start
        cleanup = {}
        try:
            removal_error = _remove_container(name)
            if removal_error:
                cleanup["container"] = removal_error
        finally:
            try:
                shutil.rmtree(work)
            except OSError as exc:
                cleanup["work_dir"] = type(exc).__name__
            end["cleanup_ns"] = time.monotonic_ns() - finished
            end["cleanup_errors"] = cleanup
            log.record(claims["agent"], claims["task"], "sandbox.end", end)
    if cleanup:
        raise RuntimeError(f"cleanup failed for {name}: {cleanup}")
    return out
