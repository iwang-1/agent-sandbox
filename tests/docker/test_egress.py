"""Per-task egress allowlist, end to end: a real sandbox on an internal network, a real proxy container, a real origin container."""
import json, subprocess, time
import pytest
from sandbox import audit, identity, runner

SECRET = b"s3cret"
TUNNEL = ("import http.client, os, urllib.parse\n"
          "p = urllib.parse.urlparse(os.environ['HTTPS_PROXY'])\n"
          "c = http.client.HTTPConnection(p.hostname, p.port, timeout=10)\n"
          "c.set_tunnel({host!r}, 8000)\n"
          "try:\n c.request('GET', '/'); print('STATUS', c.getresponse().status)\nexcept Exception as e: print('ERR', type(e).__name__, e)\n")


def docker(*a): return subprocess.run(["docker", *a], capture_output=True, text=True)


@pytest.fixture(scope="module")
def origin():
    docker("rm", "-f", "egress-origin-test")
    assert docker("run", "-d", "--name", "egress-origin-test", "--pull=never", "python:3.12-alpine", "python", "-m", "http.server", "8000").returncode == 0
    ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "egress-origin-test").stdout.strip()
    for _ in range(40):
        if "200" in docker("exec", "egress-origin-test", "python", "-c", "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000').status)").stdout: break
        time.sleep(0.25)
    yield ip
    docker("rm", "-f", "egress-origin-test")


def go(tmp_path, scopes, code, hosts, **kw):
    log = audit.AuditLog(str(tmp_path / "a.jsonl"))
    tok = identity.issue(SECRET, "agent-1", "task-1", ["sandbox:run"] + scopes)
    out = runner.run_in_sandbox(SECRET, tok, log, ["python", "-c", code], allow_hosts=hosts, **kw)
    end = [json.loads(l) for l in open(log.path)][-1]["detail"]
    return out, end


def leftovers():
    return docker("ps", "-a", "--filter", "name=sbx-", "-q").stdout.split() + docker("network", "ls", "--filter", "name=sbx-", "-q").stdout.split()


def test_allowed_host_is_reachable_through_the_proxy_and_the_audit_log_records_it(tmp_path, origin):
    out, end = go(tmp_path, [f"sandbox:network:{origin}"], TUNNEL.format(host=origin), [f"{origin}:8000"], egress_allow_private=True)
    assert out["stdout"].strip() == "STATUS 200", out
    assert end["egress"] == [f"ALLOW {origin}:8000"] and leftovers() == []


def test_attack_host_outside_the_allowlist_is_denied_and_logged(tmp_path, origin):
    out, end = go(tmp_path, ["sandbox:network:example.com"], TUNNEL.format(host=origin), ["example.com:8000"], egress_allow_private=True)
    assert "STATUS" not in out["stdout"] and end["egress"] == [f"DENY {origin}:8000 (not on the allowlist)"]


def test_attack_allowlisted_name_on_a_private_address_is_denied_by_default(tmp_path, origin):
    # the default blocks loopback, LAN and metadata addresses even for an allowlisted name
    out, end = go(tmp_path, [f"sandbox:network:{origin}"], TUNNEL.format(host=origin), [f"{origin}:8000"])
    assert "STATUS" not in out["stdout"] and "non-public" in end["egress"][0]


def test_attack_bypass_the_proxy_with_a_direct_connection_fails(tmp_path, origin):
    code = ("import socket\nfor ip, port in ((%r, 8000), ('1.1.1.1', 80), ('169.254.169.254', 80)):\n s = socket.socket(); s.settimeout(3)\n"
            " try: s.connect((ip, port)); print('ESCAPED', ip)\n except OSError: pass\nprint('BLOCKED')") % origin
    out, end = go(tmp_path, [f"sandbox:network:{origin}"], code, [f"{origin}:8000"], egress_allow_private=True)
    assert out["stdout"].strip() == "BLOCKED" and end["egress"] == [], out


def test_attack_token_without_the_per_host_scope_cannot_open_that_host(tmp_path, origin):
    with pytest.raises(identity.Denied, match="sandbox:network:evil.example"):
        go(tmp_path, ["sandbox:network:good.example"], "pass", ["good.example", "evil.example"])
    assert leftovers() == []


def test_attack_the_general_network_scope_does_not_grant_any_host(tmp_path):
    with pytest.raises(identity.Denied): go(tmp_path, ["sandbox:network"], "pass", ["example.com"])


def test_allow_hosts_and_open_network_cannot_be_combined(tmp_path):
    with pytest.raises(ValueError): go(tmp_path, ["sandbox:network", "sandbox:network:x"], "pass", ["x"], network=True)


def test_attack_sandbox_cannot_resolve_outside_names_so_dns_is_not_a_side_channel(tmp_path):
    code = "import socket\ntry: socket.gethostbyname('example.com'); print('ESCAPED')\nexcept OSError: print('BLOCKED')"
    out, _ = go(tmp_path, ["sandbox:network:example.com"], code, ["example.com"])
    assert out["stdout"].strip() == "BLOCKED", out
