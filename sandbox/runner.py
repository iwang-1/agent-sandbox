"""One short-lived, locked-down container per task.
Inputs are staged in a host dir (mode 0700) mounted read-only at /in. /work is a size-capped tmpfs, so a task cannot use the
host's disk. The runner keeps at most `max_output` bytes of each of stdout and stderr and kills the container past that."""
import subprocess, threading, uuid, os, shutil, tempfile, time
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


SCRATCH = "64m"     # size of /work; tmpfs pages are charged to the container's memory limit


def sandbox_user():
    """uid:gid the container runs as. The per-task input dir is mode 0700 and owned by this user, so nobody else on the host
    can read or write it. A non-root host user is reused as is; root falls back to 65534 and the dir is chowned to it."""
    uid, gid = os.getuid(), os.getgid()
    return (uid, gid) if uid != 0 else (65534, 65534)


def docker_args(name, work, image, mem, cpus, network):
    args = ["docker", "run", "--name", name, "--pull=never", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--user", "%d:%d" % sandbox_user(), "--pids-limit", "64", "--memory", mem, "--memory-swap", mem,
            "--cpus", cpus, "--tmpfs", "/tmp:size=16m", "--tmpfs", "/work:size=%s,mode=0700,uid=%d,gid=%d" % (SCRATCH, *sandbox_user()),
            "-v", f"{work}:/in:ro", "-w", "/work"]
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


def _execute(args, timeout, cap, name):
    """Run `args`, keeping at most `cap` bytes per stream. Past the cap the container is killed. -> (code, stdout, stderr, truncated)."""
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    bufs, over = [bytearray(), bytearray()], threading.Event()

    def pump(stream, buf):
        while chunk := os.read(stream.fileno(), 65536):
            room = cap - len(buf); buf += chunk[:room]
            if len(chunk) > room and not over.is_set():
                over.set()      # kill from another thread: this one must keep draining the pipe or the flood stalls the kill
                threading.Thread(target=subprocess.run, args=(["docker", "kill", name],), kwargs={"capture_output": True, "timeout": 30}, daemon=True).start()
    ts = [threading.Thread(target=pump, args=(st, b), daemon=True) for st, b in ((p.stdout, bufs[0]), (p.stderr, bufs[1]))]
    for t in ts: t.start()
    try:
        code = p.wait(timeout)
    except subprocess.TimeoutExpired:
        p.kill(); raise
    finally:
        for t in ts: t.join(5)
    return code, bytes(bufs[0]).decode(errors="replace"), bytes(bufs[1]).decode(errors="replace"), over.is_set()


def run_in_sandbox(secret, token, log: AuditLog, command: list, files: dict | None = None,
                   image="python:3.12-alpine", timeout=20, mem="128m", cpus="0.5", network=False, max_output=1 << 20):
    """Run a command in a fresh container and record execution and cleanup separately."""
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
        code, stdout, stderr, truncated = _execute(args + command, timeout, max_output, name)
        end["code"] = code
        if truncated: end["truncated"] = True
        out = {"code": code, "stdout": stdout, "stderr": stderr, "timed_out": False, "truncated": truncated}
    except subprocess.TimeoutExpired:
        end.update(code=-1, timed_out=True)
        out = {"code": -1, "stdout": "", "stderr": "timeout", "timed_out": True, "truncated": False}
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
