import hashlib, json, threading, pytest
from sandbox.audit import AuditLog, _digest, GENESIS

KEY = b"audit-key"


def make(tmp_path, n=5, key=None):
    p = str(tmp_path / "a.jsonl"); log = AuditLog(p, key)
    for i in range(n): log.record("agent", "task", "act", {"i": i}, now=lambda: 1.0)
    return p, log


def lines(p): return open(p).read().splitlines()
def write(p, ls): open(p, "w").write("\n".join(ls) + ("\n" if ls else ""))


def test_clean_log_verifies(tmp_path):
    p, _ = make(tmp_path); assert AuditLog.verify(p)


@pytest.mark.parametrize("idx", [0, 2, 4])
def test_attack_edit_a_field_at_start_middle_end(tmp_path, idx):
    p, _ = make(tmp_path); ls = lines(p); rec = json.loads(ls[idx]); rec["detail"]["i"] = 99; ls[idx] = json.dumps(rec)
    write(p, ls); assert not AuditLog.verify(p)


@pytest.mark.parametrize("idx", [0, 2, 4])
def test_attack_delete_a_record_at_start_middle_end_with_external_head(tmp_path, idx):
    p, log = make(tmp_path); ls = lines(p); del ls[idx]; write(p, ls)
    assert not AuditLog.verify(p, head=log.head)


@pytest.mark.parametrize("idx", [0, 2])
def test_attack_delete_a_record_at_start_or_middle_is_caught_by_the_chain_alone(tmp_path, idx):
    p, _ = make(tmp_path); ls = lines(p); del ls[idx]; write(p, ls); assert not AuditLog.verify(p)


def test_attack_swap_two_records(tmp_path):
    p, _ = make(tmp_path); ls = lines(p); ls[1], ls[2] = ls[2], ls[1]; write(p, ls); assert not AuditLog.verify(p)


def test_attack_duplicate_a_record(tmp_path):
    p, _ = make(tmp_path); ls = lines(p); ls.insert(2, ls[1]); write(p, ls); assert not AuditLog.verify(p)


def test_attack_insert_a_forged_record_in_the_middle(tmp_path):
    p, _ = make(tmp_path); ls = lines(p); rec = json.loads(ls[1]); rec["detail"] = {"forged": 1}; ls.insert(2, json.dumps(rec))
    write(p, ls); assert not AuditLog.verify(p)


def test_attack_truncate_the_tail_is_invisible_without_an_external_head(tmp_path):
    # Documented limit, not a claim of protection: the file alone cannot tell it ever had more records.
    p, log = make(tmp_path); write(p, lines(p)[:3])
    assert AuditLog.verify(p)
    assert not AuditLog.verify(p, head=log.head)        # but a head hash kept elsewhere catches it


def test_attack_truncate_everything_with_external_head(tmp_path):
    p, log = make(tmp_path); write(p, [])
    assert not AuditLog.verify(p, head=log.head)


def test_attack_wrong_head_anchor_fails_even_on_an_intact_log(tmp_path):
    p, _ = make(tmp_path); assert not AuditLog.verify(p, head="f" * 64)


def test_attack_edit_and_recompute_every_hash_beats_an_unkeyed_chain(tmp_path):
    # Documented limit: without a key anyone who can write the file can rewrite history consistently.
    p, _ = make(tmp_path); ls = [json.loads(l) for l in lines(p)]; prev = GENESIS
    ls[1]["detail"]["i"] = 99
    for r in ls: r.pop("hash"); r["prev"] = prev; r["hash"] = prev = _digest(r, None)
    write(p, [json.dumps(r) for r in ls]); assert AuditLog.verify(p)


def test_attack_edit_and_recompute_fails_against_a_keyed_chain(tmp_path):
    p, _ = make(tmp_path, key=KEY); ls = [json.loads(l) for l in lines(p)]; prev = GENESIS
    ls[1]["detail"]["i"] = 99
    for r in ls: r.pop("hash"); r["prev"] = prev; r["hash"] = prev = _digest(r, None)     # attacker has no key
    write(p, [json.dumps(r) for r in ls])
    assert not AuditLog.verify(p, KEY)


def test_keyed_log_does_not_verify_without_or_with_the_wrong_key(tmp_path):
    p, _ = make(tmp_path, key=KEY)
    assert AuditLog.verify(p, KEY) and not AuditLog.verify(p) and not AuditLog.verify(p, b"wrong")


@pytest.mark.parametrize("junk", ["not json", "[]", "{}", '{"hash": 1}', "\x00\x00"])
def test_attack_garbage_lines_fail_verification_instead_of_crashing(tmp_path, junk):
    p, _ = make(tmp_path, 2); write(p, lines(p) + [junk]); assert not AuditLog.verify(p)


def test_attack_blank_line_injected(tmp_path):
    p, _ = make(tmp_path, 2); ls = lines(p); ls.insert(1, ""); write(p, ls); assert not AuditLog.verify(p)


def test_attack_append_to_a_tampered_log_is_refused(tmp_path):
    p, _ = make(tmp_path); ls = lines(p); rec = json.loads(ls[1]); rec["agent"] = "evil"; ls[1] = json.dumps(rec); write(p, ls)
    with pytest.raises(ValueError, match="refusing to append"): AuditLog(p)


def test_reopen_continues_the_chain(tmp_path):
    p, log = make(tmp_path, 2); AuditLog(p).record("a", "t", "more", {}); assert AuditLog.verify(p) and len(lines(p)) == 3


def test_attack_concurrent_writers_do_not_fork_or_interleave_the_chain(tmp_path):
    p = str(tmp_path / "c.jsonl"); log = AuditLog(p)
    ts = [threading.Thread(target=lambda i=i: [log.record("a", "t", "x", {"i": i, "j": j}) for j in range(20)]) for i in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert AuditLog.verify(p) and len(lines(p)) == 160
