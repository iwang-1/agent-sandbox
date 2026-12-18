"""Runner logic that needs no Docker: scope checks, file staging, and the exact docker flags."""
import os, pytest
from sandbox import identity, runner, audit

S = b"s3cret"


def tok(scopes): return identity.issue(S, "agent-1", "task-1", scopes)


def test_attack_token_without_run_scope_cannot_start_and_writes_no_audit_record(tmp_path):
    log = audit.AuditLog(str(tmp_path / "a.jsonl"))
    with pytest.raises(identity.Denied): runner.run_in_sandbox(S, tok(["repo:read:*"]), log, ["true"])
    assert not os.path.exists(log.path)


def test_attack_expired_or_forged_token_cannot_start(tmp_path):
    log = audit.AuditLog(str(tmp_path / "a.jsonl"))
    old = identity.issue(S, "a", "t", ["sandbox:run"], ttl=1, now=lambda: 1)
    with pytest.raises(identity.Denied, match="expired"): runner.run_in_sandbox(S, old, log, ["true"])
    with pytest.raises(identity.Denied): runner.run_in_sandbox(b"other", tok(["sandbox:run"]), log, ["true"])


def test_attack_network_requires_its_own_scope(tmp_path):
    log = audit.AuditLog(str(tmp_path / "a.jsonl"))
    with pytest.raises(identity.Denied, match="sandbox:network"): runner.run_in_sandbox(S, tok(["sandbox:run"]), log, ["true"], network=True)


@pytest.mark.parametrize("name", ["../escape.txt", "a/../../escape.txt", "/tmp/abs-escape.txt", "", "."])
def test_attack_file_name_cannot_escape_the_work_dir(tmp_path, name):
    work = tmp_path / "work"; work.mkdir()
    with pytest.raises(ValueError): runner.stage(str(work), {name: "x"})
    assert not (tmp_path / "escape.txt").exists() and not os.path.exists("/tmp/abs-escape.txt")


def test_attack_file_name_through_a_symlink_cannot_escape(tmp_path):
    work, out = tmp_path / "work", tmp_path / "out"; work.mkdir(); out.mkdir()
    (work / "link").symlink_to(out)
    with pytest.raises(ValueError): runner.stage(str(work), {"link/pwn.txt": "x"})
    assert not (out / "pwn.txt").exists()


def test_rejected_staging_removes_the_work_dir_and_records_nothing(tmp_path, monkeypatch):
    made = []; real = runner.tempfile.mkdtemp
    monkeypatch.setattr(runner.tempfile, "mkdtemp", lambda **k: made.append(real(**k)) or made[-1])
    log = audit.AuditLog(str(tmp_path / "a.jsonl"))
    with pytest.raises(ValueError): runner.run_in_sandbox(S, tok(["sandbox:run"]), log, ["true"], files={"../x": "y"})
    assert made and not os.path.exists(made[0]) and not os.path.exists(log.path)


def test_stage_writes_plain_and_nested_files(tmp_path):
    runner.stage(str(tmp_path), {"in.txt": "hello", "sub/dir/b.txt": "b"})
    assert (tmp_path / "in.txt").read_text() == "hello" and (tmp_path / "sub/dir/b.txt").read_text() == "b"


def test_docker_flags_for_a_default_task():
    a = runner.docker_args("sbx-1", "/w", "img", "128m", "0.5", network=False)
    for flag in ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pull=never"]: assert flag in a
    for pair in [("--network", "none"), ("--user", "%d:%d" % runner.sandbox_user()), ("--pids-limit", "64"), ("--memory", "128m"), ("--memory-swap", "128m")]:
        assert a[a.index(pair[0]) + 1] == pair[1]
    assert a[-1] == "img" and "--privileged" not in a and not any(x.startswith("--cap-add") for x in a)


def test_docker_flags_omit_network_none_only_when_network_allowed():
    assert "--network" not in runner.docker_args("n", "/w", "img", "1m", "1", network=True)


def test_input_dir_is_owner_only_read_only_mount_and_work_is_a_capped_tmpfs(tmp_path, monkeypatch):
    seen = []
    def fake(args, timeout, cap, name):
        host = next(a for a in args if a.endswith(":/in:ro")).split(":")[0]
        seen.append((os.stat(host).st_mode & 0o777, args)); return 0, "", "", False
    monkeypatch.setattr(runner, "_execute", fake)
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: type("R", (), {"returncode": 0})())
    runner.run_in_sandbox(S, tok(["sandbox:run"]), audit.AuditLog(str(tmp_path / "a.jsonl")), ["true"], files={"in.txt": "x"})
    mode, args = seen[0]
    assert mode == 0o700 and not any(a.endswith(":/work:rw") for a in args)
    assert any(a.startswith("/work:size=64m,mode=0700") for a in args)


def test_sandbox_user_is_never_root():
    assert runner.sandbox_user()[0] != 0 and runner.sandbox_user()[1] != 0
