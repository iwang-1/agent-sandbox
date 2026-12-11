# agent-sandbox

[![CI](https://github.com/iwang-1/agent-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/iwang-1/agent-sandbox/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Infrastructure for running coding agents as first-class, least-privilege, auditable users: a signed identity per task, a throwaway locked-down container per task, a tamper-evident log of what happened, and a shared build cache that refuses poisoned blobs.

## What's inside

- **Identity (`sandbox/identity.py`)**: per-task HMAC-signed tokens naming the agent, task, resource globs and expiry. `verify()` raises `Denied` for bad signatures, expired tokens, malformed input, non-canonical resources (`..`, `//`, backslash, NUL) and out-of-scope resources.
- **Key rotation and revocation (`sandbox/keys.py`)**: a `Keyring` stamps each token with a key id and a random token id. Rotate to a new key while old tokens keep working, retire the old key to kill them, revoke one token or a whole task. Revocations persist to a file.
- **Ephemeral sandboxes (`sandbox/runner.py`)**: one throwaway Docker container per task: no network, read-only root, all capabilities dropped, `no-new-privileges`, non-root (65534), pid, memory (no swap) and CPU limits, writable only in `/work`, hard timeout, always force-removed. Needs a `sandbox:run` scope; `network=True` needs `sandbox:network`. Input file names that escape the work dir are refused.
- **Audit trail (`sandbox/audit.py`)**: append-only hash-chained JSONL with sequence numbers. Optional HMAC key so the chain cannot be recomputed without it. `verify(path, key, head)` can also check the log ends at a head hash you stored elsewhere.
- **Remote build cache (`sandbox/cache.py`)**: HTTP cache in the shape Bazel's `--remote_cache` uses (`/cas/<sha256>`, `/ac/<sha256>`), disk-backed, LRU eviction to a byte budget, atomic writes, content-hash checks on upload and on read.
- **Demo (`demo.py`)**: one task allowed, two out-of-scope tasks denied, audit log verified, then one record edited and the check fails.

## Threat model

Every row names a test. Container tests live in `tests/docker/` and run only in CI.

| Attack | Control | Test that proves it |
|---|---|---|
| Forge claims, reuse a stolen signature | HMAC over the token body | `test_attack_forged_claims_with_stolen_signature`, `test_attack_wrong_secret` |
| Replay a token after it expires | `exp` checked on every verify | `test_attack_replay_after_expiry_and_exact_boundary` |
| Malformed or junk tokens crash the verifier | Everything parse-related raises `Denied` | `test_attack_garbage_tokens_raise_denied_not_a_crash` |
| Inject junk into the signature to get a second valid token string | Strict base64 alphabet | `test_attack_signature_with_injected_junk_characters_is_not_a_second_valid_token` |
| Path traversal against a wildcard scope (`docs/../secrets`) | Non-canonical resources are refused before glob matching | `test_attack_path_traversal_against_a_wildcard_scope` |
| Escape a narrow glob by prefix or sibling | Full-string `fnmatchcase` | `test_attack_prefix_and_sibling_escapes_from_a_narrow_glob` |
| Edit an audit record (start, middle, end) | Hash chain | `test_attack_edit_a_field_at_start_middle_end` |
| Delete, swap, duplicate or insert records | Hash chain plus sequence numbers | `test_attack_delete_a_record_at_start_or_middle_is_caught_by_the_chain_alone`, `test_attack_swap_two_records`, `test_attack_duplicate_a_record`, `test_attack_insert_a_forged_record_in_the_middle` |
| Truncate the log tail | External `head` hash | `test_attack_truncate_the_tail_is_invisible_without_an_external_head` (shows the limit and the fix) |
| Rewrite history and recompute every hash | Keyed (HMAC) chain | `test_attack_edit_and_recompute_fails_against_a_keyed_chain` |
| Append to a log that was already tampered with | Constructor verifies first | `test_attack_append_to_a_tampered_log_is_refused` |
| Concurrent writers fork the chain | Lock around each record | `test_attack_concurrent_writers_do_not_fork_or_interleave_the_chain` |
| Poison the cache with a wrong-hash blob | Hash check on PUT | `test_attack_put_wrong_hash_is_rejected_and_stores_nothing`, `test_attack_overwrite_good_blob_with_wrong_content_leaves_good_blob` |
| Corrupt a blob on disk | Hash check on GET, bad blob dropped | `test_attack_blob_tampered_on_disk_is_never_served` |
| Oversized or lying `Content-Length` | Rejected with 413 or 400 before the body is read | `test_attack_oversized_body_over_budget_is_rejected`, `test_attack_huge_declared_content_length_is_refused_before_reading` |
| Concurrent writers corrupt entries | Atomic rename | `test_attack_concurrent_writers_of_same_blob_leave_one_intact_copy`, `test_attack_concurrent_writers_of_same_ac_key_never_produce_a_torn_value` |
| Fill the disk | LRU eviction to a byte budget | `test_attack_flood_of_distinct_uploads_never_exceeds_the_byte_budget`, `test_lru_eviction_drops_least_recently_used_under_the_budget` |
| Traversal through cache keys | Strict `fullmatch` on `/cas|ac/<64 hex>` | `test_attack_malformed_or_traversal_keys_are_404` |
| Use a retired or rotated-out key | Keyring only accepts live key ids | `test_old_tokens_survive_rotation_until_the_old_key_is_retired`, `test_attack_retired_key_cannot_be_used_to_mint_tokens_the_ring_accepts` |
| Point a token at a different key id | `kid` is inside the signed body | `test_attack_swap_kid_to_point_at_another_key` |
| Replay a revoked token or task | Revocation list checked after signature | `test_attack_replay_of_a_revoked_token_by_jti`, `test_attack_revoking_a_task_kills_every_token_of_that_task`, `test_revocation_survives_a_restart` |
| Start a sandbox without the scope, or open the network without its scope | Scope checked before anything runs | `test_attack_token_without_run_scope_cannot_start_and_writes_no_audit_record`, `test_attack_network_requires_its_own_scope` |
| Input file names that write outside the work dir (`../x`, absolute, symlink) | `stage()` resolves and checks the path | `test_attack_file_name_cannot_escape_the_work_dir`, `test_attack_file_name_through_a_symlink_cannot_escape` |
| Code in the sandbox writes to the root filesystem | `--read-only` | `test_attack_write_to_root_filesystem_fails` (Docker) |
| Code in the sandbox reaches the network | `--network none` | `test_attack_network_call_fails` (Docker) |
| Code runs as root | `--user 65534:65534` | `test_attack_run_as_root_is_not_possible` (Docker) |
| Code keeps capabilities or gains privileges | `--cap-drop=ALL`, `no-new-privileges` | `test_attack_capabilities_are_all_dropped_and_no_new_privs_set` (Docker) |
| Memory hog | `--memory` with swap off | `test_attack_memory_hog_is_killed_by_the_memory_limit` (Docker) |
| Fork bomb | `--pids-limit 64` | `test_attack_fork_bomb_is_capped_by_the_pid_limit` (Docker) |
| Runaway task or leftover container | Hard timeout, forced removal | `test_timeout_kills_the_task_and_the_container_is_removed_and_audited` (Docker) |

### Bugs found by these tests and fixed

- Scope globs matched `docs/../secrets` against `docs/*`; non-canonical resources are now refused. `..` after a colon is also caught.
- Junk characters in a token signature were ignored by the base64 decoder, so one token had many valid spellings.
- Malformed tokens and claims raised arbitrary exceptions instead of `Denied`.
- Audit: truncating the tail passed `verify()`, and anyone who could write the file could recompute an unkeyed chain. Added head anchoring and the keyed chain. Both are optional and the plain mode keeps these limits (see below).
- Cache: no request-size cap, a corrupt blob on disk would be served, and an eviction race could return a 500.
- Runner: a file name like `../x` in `files` wrote outside the work dir on the host. `network=True` needed no scope.

## Run the tests

```sh
pip install pytest
python -m pytest --ignore=tests/docker     # 109 tests, about 12 s, no Docker
python demo.py --no-container              # scope checks and audit log without a container
```

With Docker and `docker pull python:3.12-alpine`:

```sh
SANDBOX_DOCKER_TESTS=1 python -m pytest tests/docker -v    # 8 container tests
python demo.py
```

CI (`.github/workflows/ci.yml`, ubuntu-24.04) runs both: a `unit` job and a `docker` job.

## Scope and limits

- **Container-level, not a VM boundary.** The hardening is Docker flags on a shared kernel. I did not attempt container escapes; a kernel bug defeats all of it. Use gVisor or Firecracker if you need a hard boundary.
- The work directory is `chmod 0777` on the host so the unprivileged container user can write to it.
- Tokens are symmetric HMAC: whoever can verify can also mint. Tokens are bearer tokens; revocation and short expiry are the only brakes.
- Resources are matched as strings and never decoded: `%2e%2e` stays literal, so callers must not decode before checking.
- The audit chain without a key can be rewritten consistently by anyone who can write the file. Without an externally stored `head`, truncating the end is invisible. A keyed chain stops the first; neither stops someone who also has the key.
- The cache has no authentication, no TLS, no read timeout and binds to localhost. `/ac` entries are not content-verified, so anyone who can write to `/ac` can poison it. It was tested with plain HTTP clients, not a real Bazel client or the remote-execution API (no gRPC, no sharding).
- Key and revocation state is local files, not a distributed service.
- No production use.
