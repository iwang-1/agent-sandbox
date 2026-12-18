"""Task lifecycle and offline reporting tests. No container runtime required."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sandbox import runner
from sandbox.audit import AuditLog
from sandbox.report import summarize, _demo
from sandbox.report_html import render


def test_demo_matches_committed_json(tmp_path):
    log = tmp_path / "demo"
    _demo(log)
    r = summarize(log)
    assert {**r, "synthetic_demo": True} == json.loads(
        (Path(__file__).parents[1] / "results/lifecycle-demo.json").read_text())
    assert r["peak_in_flight"] == 3
    assert r["outcomes"] == dict(success=3, nonzero=1, timeout=1, unfinished=1, runner_error=0)
    assert r["execution"]["p50_ns"] == 312_000_000
    assert r["cleanup"]["p95_ns"] == 31_000_000


def test_historical_task_without_times(tmp_path):
    path = tmp_path / "old"
    log = AuditLog(path)
    log.record("build", "<compile>", "sandbox.start", dict(container="job", cmd=["unreported"]))
    log.record("build", "<compile>", "sandbox.end", dict(container="job", timed_out=False, code=0))
    report = summarize(path, head=log.head)
    assert report["execution"]["samples"] == 0 and report["execution"]["p50_ns"] is None
    page = render(report)
    assert "&lt;compile&gt;" in page and "unreported" not in page
    assert report["outcomes"]["success"] == 1


@pytest.mark.parametrize("bad", ["missing_start", "twice", "changed", "negative"])
def test_inconsistent_lifetimes_raise(tmp_path, bad):
    path = tmp_path / "log"
    log = AuditLog(path)
    if bad != "missing_start":
        log.record("a", "test", "sandbox.start", {"container": "one"})
    if bad == "twice":
        log.record("a", "test", "sandbox.start", {"container": "one"})
    log.record("a", "other" if bad == "changed" else "test", "sandbox.end",
               dict(container="one", timed_out=False, code=0, duration_ns=-1 if bad == "negative" else 10))
    with pytest.raises(ValueError):
        summarize(path)


@pytest.mark.parametrize("outcome", ["success", "nonzero", "timeout", "runner_error", "cleanup_failure"])
def test_runner_measures_completion_even_on_error(tmp_path, monkeypatch, outcome):
    path = tmp_path / "log"
    log = AuditLog(path)
    monkeypatch.setattr(runner, "verify", lambda *_: {"agent": "demo", "task": "build"})
    ticks = iter([100, 120, 127])
    monkeypatch.setattr(runner.time, "monotonic_ns", lambda: next(ticks))

    def execute(args, **kwargs):
        if args[1] == "rm":
            return subprocess.CompletedProcess(args, int(outcome == "cleanup_failure"))
        raise AssertionError(args)

    def run_task(args, timeout, cap, name):
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(args, 1)
        if outcome == "runner_error":
            raise OSError("cannot start")
        return int(outcome == "nonzero"), "ok", "", False

    monkeypatch.setattr(runner.subprocess, "run", execute)
    monkeypatch.setattr(runner, "_execute", run_task)
    if outcome in {"runner_error", "cleanup_failure"}:
        with pytest.raises(OSError if outcome == "runner_error" else RuntimeError):
            runner.run_in_sandbox(None, None, log, ["true"])
    else:
        runner.run_in_sandbox(None, None, log, ["true"])
    report = summarize(path)
    row, = report["attempts"]
    assert row["outcome"] == ("success" if outcome == "cleanup_failure" else outcome)
    assert row["duration_ns"] == 20 and row["cleanup_ns"] == 7
    assert row["cleanup_failed"] == (outcome == "cleanup_failure")


def test_strict_mode_returns_report_before_failing():
    result = subprocess.run([sys.executable, "-m", "sandbox.report", "--demo", "--strict",
                             "--format", "json"], text=True, capture_output=True)
    assert result.returncode == 1 and json.loads(result.stdout)["completed"] == 5
