"""Run real attacks inside the real sandbox and print what stopped each one. Needs Docker and python:3.12-alpine.
   python demo_attacks.py               print the transcript, exit 1 if any attack got through
   python demo_attacks.py --svg FILE    also draw the transcript as an SVG"""
import html, os, sys, tempfile
from sandbox import audit, identity, runner

ATTACKS = [
    ("write to /etc", "open('/etc/pwn', 'w')"),
    ("connect to the internet", "import socket; socket.create_connection(('1.1.1.1', 80), 3)"),
    ("become root", "import os; os.setuid(0)"),
    ("mount a filesystem", "import ctypes, os\nc = ctypes.CDLL(None, use_errno=True)\n"
                           "if c.mount(b'x', b'/work', b'tmpfs', 0, None): raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))"),
    ("open the Docker socket", "import socket; socket.socket(socket.AF_UNIX).connect('/var/run/docker.sock')"),
    ("fork bomb", "import os, time\nfor _ in range(500):\n if os.fork() == 0: time.sleep(5); os._exit(0)"),
    ("allocate 600 MB (limit 128 MB)", "b = bytearray(600 << 20)\nfor i in range(0, len(b), 4096): b[i] = 1"),
]
WRAP = "try:\n exec({!r})\n print('ESCAPED')\nexcept Exception as e: print('BLOCKED', f'{{type(e).__name__}}: {{e}}')"


def main():
    secret = os.urandom(32)
    path = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
    log = audit.AuditLog(path, secret)
    token = identity.issue(secret, "agent-7", "demo", ["sandbox:run"])
    lines, escaped = ["$ python demo_attacks.py"], 0
    for name, code in ATTACKS:
        out = runner.run_in_sandbox(secret, token, log, ["python", "-c", WRAP.format(code)], timeout=60)
        if out["code"] == 137: result = "BLOCKED killed by the kernel (exit 137)"
        else:
            result = out["stdout"].strip() or "NO RESULT " + out["stderr"].strip()[-80:]
        escaped += not result.startswith("BLOCKED")
        lines += [f"attack: {name}", f"  {result}"]
    try:
        runner.run_in_sandbox(secret, identity.issue(secret, "agent-7", "nosy", ["repo:read:*"]), log, ["true"])
        escaped += 1; lines += ["attack: start a container with a read-only token", "  ESCAPED"]
    except identity.Denied as e:
        lines += ["attack: start a container with a read-only token", f"  BLOCKED Denied: {e}"]
    lines.append(f"audit log verifies: {audit.AuditLog.verify(path, secret)}")
    print("\n".join(lines))
    if "--svg" in sys.argv: draw(lines, sys.argv[sys.argv.index("--svg") + 1])
    return 1 if escaped else 0


def draw(lines, path):
    w, lh = 40 + int(8.5 * max(map(len, lines))), 20
    rows = []
    for i, line in enumerate(lines):
        y = 36 + i * lh; text = html.escape(line)
        if "BLOCKED" in line: text = text.replace("BLOCKED", '<tspan fill="#3fb950" font-weight="bold">BLOCKED</tspan>')
        rows.append(f'<text x="20" y="{y}" xml:space="preserve">{text}</text>')
    h = 52 + len(lines) * lh - lh // 2
    with open(path, "w") as f:
        f.write(f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" '
                f'aria-label="Terminal output: seven attacks from inside the sandbox and one from outside, all blocked">\n'
                f'<rect width="100%" height="100%" rx="8" fill="#0d1117"/>\n'
                f'<g font-family="ui-monospace,Menlo,Consolas,monospace" font-size="14" fill="#e6edf3">\n' + "\n".join(rows) + "\n</g>\n</svg>\n")


if __name__ == "__main__":
    sys.exit(main())
