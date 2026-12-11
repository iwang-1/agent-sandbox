import json, pytest
from sandbox import identity
from sandbox.identity import Denied

S = b"s3cret"
T0 = 1000


def tok(scopes, ttl=60):
    return identity.issue(S, "agent-7", "task-1", scopes, ttl=ttl, now=lambda: T0)


def ok(t, r, at=T0 + 10): return identity.verify(S, t, r, now=lambda: at)


def test_valid_token_in_scope_is_accepted():
    assert ok(tok(["sandbox:run", "repo:read:*"]), "repo:read:docs")["agent"] == "agent-7"


def test_attack_forged_claims_with_stolen_signature():
    t = tok(["repo:read:docs"]); sig = t.split(".")[1]
    forged = identity._b64(json.dumps({"agent": "agent-7", "task": "task-1", "scopes": ["*"], "exp": 9e9}).encode()) + "." + sig
    with pytest.raises(Denied, match="bad signature"): ok(forged, "anything")


def test_attack_wrong_secret():
    with pytest.raises(Denied, match="bad signature"): identity.verify(b"other", tok(["*"]), "x", now=lambda: T0)


def test_attack_flip_one_bit_in_signature():
    body, sig = tok(["*"]).split(".")
    bad = sig[:-2] + ("A" if sig[-2] != "A" else "B") + sig[-1]
    with pytest.raises(Denied): ok(body + "." + bad, "x")


def test_attack_signature_with_injected_junk_characters_is_not_a_second_valid_token():
    body, sig = tok(["*"]).split(".")
    with pytest.raises(Denied, match="malformed"): ok(body + "." + sig[:5] + "!!" + sig[5:], "x")


@pytest.mark.parametrize("junk", ["", "nodots", "a.b.c", ".", "....", "é.é", "!!.!!"])
def test_attack_garbage_tokens_raise_denied_not_a_crash(junk):
    with pytest.raises(Denied): ok(junk, "x")


@pytest.mark.parametrize("junk", [None, 5, b"a.b"])
def test_attack_non_string_token(junk):
    with pytest.raises(Denied): ok(junk, "x")


def test_attack_replay_after_expiry_and_exact_boundary():
    t = tok(["x"], ttl=60)
    assert ok(t, "x", at=T0 + 60)                       # still valid at the expiry instant
    with pytest.raises(Denied, match="expired"): ok(t, "x", at=T0 + 61)
    with pytest.raises(Denied, match="expired"): ok(t, "x", at=T0 + 10**6)


def test_attack_validly_signed_but_malformed_claims():
    for claims in ({"scopes": "x", "exp": 9e9}, {"scopes": [1], "exp": 9e9}, {"scopes": ["x"], "exp": "never"},
                   {"scopes": ["x"], "exp": True}, {"scopes": ["x"]}, ["x"]):
        import hmac, hashlib
        body = identity._b64(json.dumps(claims).encode())
        t = body + "." + identity._b64(hmac.new(S, body.encode(), hashlib.sha256).digest())
        with pytest.raises(Denied, match="malformed claims"): ok(t, "x")


@pytest.mark.parametrize("resource", ["repo:read:docs/../secrets", "repo:read:../secrets", "repo:read:docs/./a", "repo:read:docs//a",
                                      "repo:read:docs\\..\\secrets", "repo:read:docs/a\x00.txt", "repo:read:.."])
def test_attack_path_traversal_against_a_wildcard_scope(resource):
    with pytest.raises(Denied, match="non-canonical"): ok(tok(["repo:read:*"]), resource)


def test_attack_non_string_resource():
    with pytest.raises(Denied): ok(tok(["*"]), None)


def test_attack_prefix_and_sibling_escapes_from_a_narrow_glob():
    t = tok(["repo:read:docs/*"])
    assert ok(t, "repo:read:docs/a/b")
    for r in ["repo:read:docs", "repo:read:docsx/a", "repo:read:other/a", "repo:write:docs/a", "REPO:READ:docs/a"]:
        with pytest.raises(Denied, match="not in scope"): ok(t, r)


def test_attack_glob_metacharacters_in_the_resource_are_literal():
    t = tok(["repo:read:docs/a.txt"])
    for r in ["repo:read:docs/*", "repo:read:docs/?.txt", "repo:read:docs/[a].txt"]:
        with pytest.raises(Denied): ok(t, r)


def test_attack_percent_encoded_dots_are_not_decoded_into_traversal():
    # verify() never decodes, so "%2e%2e" is just text; consumers must not decode before checking either
    assert ok(tok(["repo:read:docs/*"]), "repo:read:docs/%2e%2e/x")


def test_overlapping_globs_grant_the_union_and_never_more():
    t = tok(["repo:read:docs/*", "repo:read:src/*"])
    assert ok(t, "repo:read:docs/a") and ok(t, "repo:read:src/a")
    with pytest.raises(Denied): ok(t, "repo:read:tests/a")


def test_empty_scope_list_grants_nothing():
    with pytest.raises(Denied): ok(tok([]), "sandbox:run")


def test_symlink_names_are_just_strings_so_a_symlink_path_gets_no_special_treatment(tmp_path):
    # Scopes are matched on strings, never on the filesystem. A symlink in a path cannot widen a scope;
    # file staging for the sandbox is covered in test_runner_unit.py.
    (tmp_path / "link").symlink_to("/etc")
    with pytest.raises(Denied): ok(tok(["repo:read:docs/*"]), f"repo:read:docs/{tmp_path}/link/passwd")
