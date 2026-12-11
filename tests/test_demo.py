import subprocess, sys


def test_demo_runs_denies_out_of_scope_and_detects_the_edit():
    out = subprocess.run([sys.executable, "demo.py", "--no-container"], capture_output=True, text=True, check=True).stdout
    assert "[task-allowed] ALLOWED" in out and "[task-denied] DENIED" in out and "[task-traversal] DENIED" in out
    assert "audit log verifies: True" in out and "after editing one record: False" in out
