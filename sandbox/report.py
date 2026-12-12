"""Summarize task lifetimes in one pass over a completed audit log, without Docker."""
import argparse
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from .audit import AuditLog

OUTCOMES = ("success", "nonzero", "timeout", "runner_error", "unfinished")


def _latency(attempts, field):
    samples = sorted(a[field] for a in attempts if a[field] is not None)
    stats = {"samples": len(samples)}
    for p in (50, 95, 99, 100):
        rank = (len(samples) * p + 99) // 100
        stats[f"p{p}_ns"] = samples[rank - 1] if samples else None
    return stats


def _finish(attempt, record):
    detail = record["detail"]
    if (record["agent"], record["task"]) != (attempt["agent"], attempt["task"]):
        raise ValueError(f"task identity changed at record {record['seq']}")
    if detail.get("runner_error"):
        outcome = "runner_error"
    elif detail["timed_out"]:
        outcome = "timeout"
    elif type(detail["code"]) is int:
        outcome = "nonzero" if detail["code"] else "success"
    else:
        raise ValueError(f"missing exit code at record {record['seq']}")
    for key in ("duration_ns", "cleanup_ns"):
        value = detail.get(key)
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError(f"invalid {key} at record {record['seq']}")
        attempt[key] = value
    attempt.update(outcome=outcome, end_record=record["seq"], code=detail.get("code"),
                   cleanup_failed=bool(detail.get("cleanup_errors")))


def summarize(path, *, key=None, head=None):
    """Pair overlapping attempts by container ID, keeping commands and output out of the report."""
    attempts = {}
    peak = active = records = 0
    for record in AuditLog.records(path, key, head):
        records += 1
        action = record["action"]
        if action not in ("sandbox.start", "sandbox.end"):
            continue
        name = record["detail"]["container"]
        if action == "sandbox.start":
            if name in attempts:
                raise ValueError(f"repeated container at record {record['seq']}")
            attempts[name] = {
                "container": name, "agent": record["agent"], "task": record["task"],
                "start_record": record["seq"], "end_record": None,
                "outcome": "unfinished", "code": None, "duration_ns": None,
                "cleanup_ns": None, "cleanup_failed": None,
            }
            active += 1
            peak = max(peak, active)
        else:
            if name not in attempts or attempts[name]["end_record"] is not None:
                raise ValueError(f"no matching open attempt at record {record['seq']}")
            _finish(attempts[name], record)
            active -= 1

    rows = list(attempts.values())
    counts = Counter(a["outcome"] for a in rows)
    return {
        "records": records, "started": len(rows), "completed": len(rows) - active,
        "peak_in_flight": peak,
        "outcomes": {k: counts[k] for k in OUTCOMES},
        "cleanup_failures": sum(bool(a["cleanup_failed"]) for a in rows),
        "execution": _latency(rows, "duration_ns"), "cleanup": _latency(rows, "cleanup_ns"),
        "attempts": rows,
    }


def _demo(path):
    """Synthetic events with deterministic record order and timings, never a Docker benchmark."""
    log = AuditLog(path)

    def record(agent, task, action, container, **detail):
        log.record(agent, task, "sandbox." + action, {"container": container, **detail},
                   now=lambda: 1_800_000_000 + log.seq)

    def finish(agent, task, container, ms, cleanup, code=0, timeout=False):
        record(agent, task, "end", container, code=code, timed_out=timeout,
               duration_ns=ms * 1_000_000, cleanup_ns=cleanup * 1_000_000, cleanup_errors={})

    record("build", "compile", "start", "demo-1")
    record("checks", "lint", "start", "demo-2")
    finish("checks", "lint", "demo-2", 86, 17)
    record("checks", "unit", "start", "demo-3")
    record("docs", "render", "start", "demo-4")
    finish("build", "compile", "demo-1", 420, 28)
    finish("checks", "unit", "demo-3", 240, 22, code=1)
    record("checks", "unit", "start", "demo-5")
    finish("docs", "render", "demo-4", 750, 31, code=-1, timeout=True)
    record("build", "package", "start", "demo-6")
    finish("checks", "unit", "demo-5", 312, 21)


def _ms(ns):
    return "—" if ns is None else f"{ns / 1_000_000:,.2f} ms"


def _text(report):
    lines = [f"{report['started']} starts   {report['completed']} ends   "
             f"{report['peak_in_flight']} peak in flight   "
             f"{report['cleanup_failures']} cleanup failures",
             "   ".join(f"{n} {k}" for k, n in report["outcomes"].items())]
    for name in ("execution", "cleanup"):
        s = report[name]
        lines.append(f"{name:<10} n={s['samples']}   p50 {_ms(s['p50_ns'])}   "
                     f"p95 {_ms(s['p95_ns'])}   p99 {_ms(s['p99_ns'])}")
    for row in report["attempts"]:
        status = row["outcome"] + (" + cleanup failed" if row["cleanup_failed"] else "")
        lines.append(f"{row['container']}   {row['agent']} / {row['task']}   {status}   "
                     f"{_ms(row['duration_ns'])}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--demo", action="store_true", help="use a temporary synthetic log")
    sources.add_argument("path", type=Path, nargs="?", help="existing unkeyed audit JSONL")
    parser.add_argument("--format", choices=("text", "json", "html"), default="text")
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 on any unsuccessful attempt, cleanup failure or empty run")
    args = parser.parse_args()
    try:
        if args.demo:
            with TemporaryDirectory() as root:
                path = Path(root) / "demo.jsonl"
                _demo(path)
                report = summarize(path)
        else:
            report = summarize(args.path)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.error(f"cannot summarize audit log: {exc}")
    report["synthetic_demo"] = args.demo
    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "html":
        from .report_html import render
        print(render(report))
    else:
        if args.demo:
            print("Synthetic lifecycle example")
        print(_text(report))
    if args.strict and (not report["started"] or report["cleanup_failures"]
                        or report["outcomes"]["success"] != report["started"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
