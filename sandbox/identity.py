"""Per-task agent identity: an HMAC-signed token naming the agent, the task, the resources it may touch, and an expiry."""
import base64, fnmatch, hashlib, hmac, json, time


class Denied(Exception):
    pass


def _b64(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")
def _unb64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue(secret: bytes, agent_id: str, task_id: str, scopes: list, ttl=600, now=time.time) -> str:
    body = _b64(json.dumps({"agent": agent_id, "task": task_id, "scopes": scopes, "exp": now() + ttl}, sort_keys=True).encode())
    return body + "." + _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())


def verify(secret: bytes, token: str, resource: str, now=time.time) -> dict:
    """Returns the claims if the token is genuine, unexpired and a scope glob matches `resource`; else raises Denied."""
    try:
        body, sig = token.split(".")
    except ValueError:
        raise Denied("malformed token")
    if not hmac.compare_digest(_unb64(sig), hmac.new(secret, body.encode(), hashlib.sha256).digest()):
        raise Denied("bad signature")
    claims = json.loads(_unb64(body))
    if now() > claims["exp"]:
        raise Denied("expired")
    if not any(fnmatch.fnmatchcase(resource, s) for s in claims["scopes"]):
        raise Denied(f"{resource} not in scope")
    return claims
