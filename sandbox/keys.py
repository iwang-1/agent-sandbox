"""Key rotation and token revocation on top of identity.py.
Tokens carry a key id (`kid`) and a random token id (`jti`). Old keys keep verifying until retired; revoked tokens
(by jti) or whole tasks are refused even though their signature is still valid."""
import json, os, secrets, time
from . import identity
from .identity import Denied


class Keyring:
    def __init__(self, keys: dict, current: str, revoked_path=None):
        if current not in keys: raise ValueError("current key id not in keys")
        self.keys, self.current, self.revoked_path = dict(keys), current, revoked_path
        self.revoked = set()
        if revoked_path and os.path.exists(revoked_path):
            with open(revoked_path) as f:
                self.revoked = {tuple(json.loads(line)) for line in f if line.strip()}

    def issue(self, agent_id, task_id, scopes, ttl=600, now=time.time) -> str:
        return identity.issue(self.keys[self.current], agent_id, task_id, scopes, ttl, now, kid=self.current, jti=secrets.token_hex(8))

    def verify(self, token, resource, now=time.time) -> dict:
        try:
            kid = json.loads(identity._unb64(token.split(".")[0]))["kid"]    # unverified peek, only to pick the key; the signature is checked next
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Denied("malformed token")
        if kid not in self.keys: raise Denied("unknown or retired key")
        claims = identity.verify(self.keys[kid], token, resource, now)
        if ("jti", claims.get("jti")) in self.revoked or ("task", claims["task"]) in self.revoked: raise Denied("revoked")
        return claims

    def rotate(self, kid, secret: bytes):
        if kid in self.keys: raise ValueError("key id already used")
        self.keys[kid] = secret; self.current = kid

    def retire(self, kid):
        if kid == self.current: raise ValueError("cannot retire the current key")
        self.keys.pop(kid, None)

    def revoke(self, jti=None, task=None):
        entry = ("jti", jti) if jti else ("task", task)
        self.revoked.add(entry)
        if self.revoked_path:
            with open(self.revoked_path, "a") as f: f.write(json.dumps(entry) + "\n")
