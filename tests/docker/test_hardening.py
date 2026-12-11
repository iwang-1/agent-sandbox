"""Container hardening checks. They need a Docker daemon and run only in CI (SANDBOX_DOCKER_TESTS=1).
Each test runs hostile code inside the sandbox and checks that the control held."""
import subprocess, pytest
from sandbox import audit, identity, runner

SECRET = b"s3cret"


def run(tmp_path, code, **kw):
    log = audit.AuditLog(str(tmp_path / "audit.jsonl"))
    tok = identity.issue(SECRET, "agent-1", "task-1", ["sandbox:run"])
    return runner.run_in_sandbox(SECRET, tok, log, ["python", "-c", code], **kw), log


def test_attack_write_to_root_filesystem_fails(tmp_path):
    out, _ = run(tmp_path, "open('/etc/pwn','w')")
    assert out["code"] != 0 and "Read-only" in out["stderr"]


def test_attack_network_call_fails(tmp_path):
    out, _ = run(tmp_path, "import urllib.request as u\ntry:\n u.urlopen('http://1.1.1.1', timeout=3); print('NET')\nexcept Exception: print('blocked')")
    assert out["stdout"].strip() == "blocked"


def test_attack_run_as_root_is_not_possible(tmp_path):
    out, _ = run(tmp_path, "import os; print(os.getuid(), os.getgid(), 'SECRET_ENV' in os.environ)")
    uid, gid = runner.sandbox_user()
    assert out["stdout"].split() == [str(uid), str(gid), "False"] and uid != 0


def test_attack_capabilities_are_all_dropped_and_no_new_privs_set(tmp_path):
    out, _ = run(tmp_path, "print([l.split()[1] for l in open('/proc/self/status') if l.split()[0] in ('CapEff:','CapBnd:','CapPrm:','NoNewPrivs:')])")
    assert eval(out["stdout"]) == ["0000000000000000", "0000000000000000", "0000000000000000", "1"]


def test_attack_memory_hog_is_killed_by_the_memory_limit(tmp_path):
    out, _ = run(tmp_path, "b = bytearray(600*1024*1024)\nfor i in range(0, len(b), 4096): b[i] = 1\nprint('SURVIVED')", mem="64m", timeout=60)
    assert "SURVIVED" not in out["stdout"] and out["code"] == 137


def test_attack_fork_bomb_is_capped_by_the_pid_limit(tmp_path):
    out, _ = run(tmp_path, "import os,time\nn=0\ntry:\n  for _ in range(500):\n    if os.fork()==0: time.sleep(5); os._exit(0)\n    n+=1\nexcept OSError: pass\nprint(n)")
    assert 0 < int(out["stdout"].strip()) < 100


def test_workdir_is_writable_and_inputs_arrive(tmp_path):
    out, _ = run(tmp_path, "open('/work/out.txt','w').write('ok'); print(open('/work/in.txt').read())", files={"in.txt": "hello"})
    assert out["stdout"].strip() == "hello"


def test_timeout_kills_the_task_and_the_container_is_removed_and_audited(tmp_path):
    out, log = run(tmp_path, "import time; time.sleep(60)", timeout=3)
    assert out["timed_out"]
    assert subprocess.run("docker ps -a --filter name=sbx- -q", shell=True, capture_output=True, text=True).stdout.strip() == ""
    assert audit.AuditLog.verify(log.path)


def test_work_dir_is_owner_only_on_the_host_while_the_container_user_can_still_write(tmp_path, monkeypatch):
    made = []; real = runner.tempfile.mkdtemp
    monkeypatch.setattr(runner.tempfile, "mkdtemp", lambda **k: made.append(real(**k)) or made[-1])
    out, _ = run(tmp_path, "import os; open('/work/o','w').write('x'); print(oct(os.stat('/work').st_mode & 0o777))", files={"in.txt": "i"})
    assert out["code"] == 0 and out["stdout"].strip() == "0o700"
    import os; assert not os.path.exists(made[0])            # removed after the task
