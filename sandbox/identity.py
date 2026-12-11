"""Per-task agent identity: an HMAC-signed token naming the agent, the task, the resources it may touch, and an expiry."""
import base64, fnmatch, hashlib, hmac, json, re, time


class Denied(Exception):
    pass


_B64 = re.compile(r"^[A-Za-z0-9_-]*$")
def _b64(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")
def _unb64(s):
    if not _B64.match(s): raise ValueError("bad base64 alphabet")      # urlsafe_b64decode silently drops junk, which makes tokens malleable
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue(secret: bytes, agent_id: str, task_id: str, scopes: list, ttl=600, now=time.time, **extra) -> str:
    body = _b64(json.dumps({**extra, "agent": agent_id, "task": task_id, "scopes": scopes, "exp": now() + ttl}, sort_keys=True).encode())
    return body + "." + _b64(hmac.new(secret, body.encode(), hashlib.sha256).digest())


def _check_resource(resource):
    # Globs are matched as strings, so "docs/../secrets" would match "docs/*". Refuse non-canonical paths outright.
    if not isinstance(resource, str) or "\x00" in resource or "\\" in resource or "//" in resource \
            or any(seg in (".", "..") for seg in resource.replace(":", "/").split("/")):
        raise Denied("non-canonical resource")


def verify(secret: bytes, token: str, resource: str, now=time.time) -> dict:
    """Returns the claims if the token is genuine, unexpired and a scope glob matches `resource`; else raises Denied."""
    try:
        body, sig = token.split(".")
        given = _unb64(sig)
    except (ValueError, AttributeError, TypeError):
        raise Denied("malformed token")
    if not hmac.compare_digest(given, hmac.new(secret, body.encode(), hashlib.sha256).digest()):
        raise Denied("bad signature")
    try:
        claims = json.loads(_unb64(body))
        scopes, exp = claims["scopes"], claims["exp"]
        ok = isinstance(scopes, list) and all(isinstance(s, str) for s in scopes) and type(exp) in (int, float)
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise Denied("malformed claims")
    if now() > exp:
        raise Denied("expired")
    _check_resource(resource)
    if not any(fnmatch.fnmatchcase(resource, s) for s in scopes):
        raise Denied(f"{resource} not in scope")
    return claims
