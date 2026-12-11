import pytest
from sandbox import identity
from sandbox.keys import Keyring
from sandbox.identity import Denied

NOW = lambda: 1000


def ring(**kw): return Keyring({"k1": b"one"}, "k1", **kw)
def check(r, t, res="repo:read:a", at=1010): return r.verify(t, res, now=lambda: at)


def test_issue_and_verify_carry_kid_and_unique_jti():
    r = ring(); a, b = r.issue("ag", "t", ["repo:read:*"], now=NOW), r.issue("ag", "t", ["repo:read:*"], now=NOW)
    ca, cb = check(r, a), check(r, b)
    assert ca["kid"] == "k1" and ca["jti"] != cb["jti"]


def test_old_tokens_survive_rotation_until_the_old_key_is_retired():
    r = ring(); old = r.issue("ag", "t", ["*"], now=NOW)
    r.rotate("k2", b"two"); new = r.issue("ag", "t", ["*"], now=NOW)
    assert check(r, new)["kid"] == "k2" and check(r, old)["kid"] == "k1"
    r.retire("k1")
    with pytest.raises(Denied, match="unknown or retired"): check(r, old)
    assert check(r, new)


def test_attack_retired_key_cannot_be_used_to_mint_tokens_the_ring_accepts():
    r = ring(); r.rotate("k2", b"two"); r.retire("k1")
    forged = identity.issue(b"one", "evil", "t", ["*"], now=NOW, kid="k1", jti="x")
    with pytest.raises(Denied, match="unknown or retired"): check(r, forged)


def test_attack_swap_kid_to_point_at_another_key():
    r = ring(); r.rotate("k2", b"two"); t = r.issue("ag", "t", ["*"], now=NOW)       # signed with k2
    import json
    body, sig = t.split("."); claims = json.loads(identity._unb64(body)); claims["kid"] = "k1"
    forged = identity._b64(json.dumps(claims, sort_keys=True).encode()) + "." + sig
    with pytest.raises(Denied, match="bad signature"): check(r, forged)


def test_attack_token_without_kid_is_refused():
    with pytest.raises(Denied, match="malformed"): check(ring(), identity.issue(b"one", "a", "t", ["*"], now=NOW))


@pytest.mark.parametrize("junk", ["", "a.b", None, "!!.!!"])
def test_attack_garbage_tokens(junk):
    with pytest.raises(Denied): check(ring(), junk)


def test_cannot_retire_current_or_reuse_a_key_id():
    r = ring()
    with pytest.raises(ValueError): r.retire("k1")
    with pytest.raises(ValueError): r.rotate("k1", b"other")


def test_attack_replay_of_a_revoked_token_by_jti():
    r = ring(); t, other = r.issue("ag", "t", ["*"], now=NOW), r.issue("ag", "t", ["*"], now=NOW)
    r.revoke(jti=check(r, t)["jti"])
    with pytest.raises(Denied, match="revoked"): check(r, t)
    assert check(r, other)                                   # only that token


def test_attack_revoking_a_task_kills_every_token_of_that_task():
    r = ring(); a, b = r.issue("ag", "task-A", ["*"], now=NOW), r.issue("ag", "task-B", ["*"], now=NOW)
    r.revoke(task="task-A")
    with pytest.raises(Denied, match="revoked"): check(r, a)
    assert check(r, b)


def test_revocation_survives_a_restart(tmp_path):
    p = str(tmp_path / "revoked.jsonl"); r = ring(revoked_path=p); t = r.issue("ag", "t", ["*"], now=NOW)
    r.revoke(jti=check(r, t)["jti"])
    with pytest.raises(Denied, match="revoked"): check(ring(revoked_path=p), t)


def test_expiry_and_scope_still_apply_through_the_keyring():
    r = ring(); t = r.issue("ag", "t", ["repo:read:*"], ttl=60, now=NOW)
    with pytest.raises(Denied, match="expired"): check(r, t, at=2000)
    with pytest.raises(Denied, match="not in scope"): check(r, t, "repo:write:a")
    with pytest.raises(Denied, match="non-canonical"): check(r, t, "repo:read:../x")
