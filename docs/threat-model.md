# Threat model

## What is protected, from whom

The assets are the host, the other tasks, the audit trail and the shared build cache. The adversary is **code an agent wrote or fetched**: it runs inside the sandbox with whatever the task token allows, and it may be buggy or hostile. A second adversary is anyone who can reach the cache port or write files next to the audit log.

## What this is not

This is **container-level hardening on a shared kernel, not a VM boundary.** Every sandbox control above is a Docker or Linux kernel feature; a kernel or runtime bug that breaks namespaces or seccomp defeats all of it. I did not try to find or exploit one. If the code is truly untrusted, run the same runner on gVisor or Firecracker. Docker-in-a-VM (Docker Desktop on a Mac) adds a VM layer in practice, but that is a property of the machine, not something this repository provides or tests.

Out of scope: a malicious host operator, side channels, timing channels, anything that needs the signing key, and denial of service on the host from outside the sandbox.

## Attack map

Every row names a control and the test that exercises it. Rows marked `(Docker)` run the attack inside a real container (`tests/docker/`, `SANDBOX_DOCKER_TESTS=1`); the others are pure Python tests.

### Tokens, audit log, cache, runner (host-side)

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

### Escape attempts and new controls

| Attack | Control | Test |
|---|---|---|
| Write outside the scratch dir on the root filesystem | `--read-only` | `test_attack_write_outside_work_dir_on_root_fs` (Docker) |
| Write to `/proc/sys`, `sysrq-trigger`, `/sys` | non-root user, Docker's read-only `/proc/sys` and `/sys` | `test_attack_write_to_sys_and_proc_sys` (Docker) |
| Symlink from the scratch dir to a host file | The container sees its own image, not the host filesystem | `test_attack_symlink_from_work_to_host_file_does_not_expose_host` (Docker) |
| TCP connect to an external address | `--network none` | `test_attack_tcp_connect_to_external_ip` (Docker) |
| DNS lookup | `--network none` | `test_attack_dns_lookup` (Docker) |
| Reach the cloud metadata address | `--network none` | `test_attack_cloud_metadata_endpoint` (Docker) |
| Find a network route out | `--network none` | `test_attack_no_network_route_exists` (Docker) |
| Raw socket | All capabilities dropped (no `CAP_NET_RAW`) | `test_attack_raw_socket` (Docker) |
| Use the Docker socket | Never mounted into the container | `test_attack_docker_socket_is_not_present`, `test_attack_connect_to_docker_socket_path_directly` (Docker) |
| Look at other processes through `/proc` | Own pid namespace | `test_attack_read_other_processes_through_proc` (Docker) |
| Read kernel memory or log through `/proc` | Docker masks `/proc/kcore` and friends, non-root | `test_attack_read_kernel_memory_and_host_secrets_in_proc` (Docker) |
| Change uid or gid to root | No capabilities, `no-new-privileges` | `test_attack_change_uid_to_root`, `test_attack_setuid_binary_does_not_raise_privileges` (Docker) |
| `mount`, or `unshare` a user namespace to get mount rights | No `CAP_SYS_ADMIN`, default seccomp profile | `test_attack_mount_syscall`, `test_attack_mount_via_unshare_user_namespace` (Docker) |
| Create a host disk device node | No `CAP_MKNOD` | `test_attack_mknod_host_disk_device` (Docker) |
| `chroot`, `ptrace` | Capabilities dropped, default seccomp | `test_attack_chroot_and_ptrace_need_capabilities` (Docker) |
| Set the clock, load a kernel module | Capabilities dropped | `test_attack_set_system_clock_and_load_module` (Docker) |
| Fork bomb | `--pids-limit 64` | `test_attack_fork_bomb_stops_at_pid_limit` (Docker) |
| Huge allocation | `--memory` with swap off (killed, exit 137) | `test_attack_huge_allocation_is_killed_by_memory_limit` (Docker) |
| Fill the scratch disk | 16 MiB `tmpfs` for `/tmp` | `test_attack_fill_work_dir_does_not_fill_the_host_beyond_the_task` (Docker) |
| Another host user reads or writes a task's input dir | Per-task `mkdtemp` dir, mode 0700, owned by the container's uid, mounted read-only | `test_host_input_dir_is_owner_only_and_removed_after_the_task` (Docker), `test_input_dir_is_owner_only_read_only_mount_and_work_is_a_capped_tmpfs` |
| Reach a host the task was not granted | Per-task internal network, allowlisting proxy, per-host token scope | `test_allowed_host_is_reachable_through_the_proxy_and_the_audit_log_records_it`, `test_attack_host_outside_the_allowlist_is_denied_and_logged`, `test_attack_token_without_the_per_host_scope_cannot_open_that_host`, `test_attack_the_general_network_scope_does_not_grant_any_host` (Docker); proxy logic: `tests/test_egress_proxy.py` |
| Skip the proxy with a direct connection (origin, internet, metadata) | Internal network has no other route | `test_attack_bypass_the_proxy_with_a_direct_connection_fails` (Docker) |
| Allowlisted name that points at loopback, LAN or the metadata address (SSRF, DNS rebinding) | Proxy resolves once, refuses non-public addresses, connects to the address it checked | `test_attack_allowlisted_name_that_resolves_to_a_private_address_is_refused`, `test_attack_allowlisted_name_on_a_private_address_is_denied_by_default` (Docker) |
| Plain HTTP or malformed requests to the proxy | CONNECT only; errors, not crashes | `test_attack_plain_http_request_through_the_proxy_is_refused`, `test_attack_malformed_requests_get_an_error_not_a_crash` |
| Fill the host disk through the scratch dir | `/work` is a 64 MiB tmpfs, not a host mount | `test_attack_fill_the_scratch_dir_stops_at_its_size_cap` (Docker) |
| Modify the staged inputs | `/in` is mounted read-only | `test_attack_input_files_are_read_only_inside_the_sandbox` (Docker) |
| Print gigabytes to exhaust the host process | Per-stream cap (`max_output`, 1 MiB), container killed past it | `test_attack_print_gigabytes_cannot_exhaust_the_host_process`, `test_attack_stderr_flood_is_capped_too` (Docker) |
| Unauthenticated client uses the cache | Optional bearer token, constant-time compare, checked before any other work | `test_auth_required_for_every_method_and_nothing_is_stored_without_it`, `test_auth_check_comes_before_key_parsing_so_junk_paths_do_not_probe_anonymously` |
| Client stalls mid-request to hold server threads | Per-connection socket timeout | `test_attack_stalled_upload_is_dropped_at_the_read_timeout_and_stores_nothing`, `test_attack_silent_connection_is_dropped_and_server_keeps_serving` |

## How the escape tests work

`tests/docker/test_escapes.py` sends hostile Python through `run_in_sandbox`, so the container has exactly the flags production uses. Each payload prints `BLOCKED` when it reached its check and the kernel refused, or `ESCAPED` if the attack worked. A test passes only if `BLOCKED` is present and `ESCAPED` is absent, so a payload that crashes early cannot pass by accident. Two payloads taught me something about the checks themselves: the network-interface check first failed because Docker leaves inert `tunl0`/`gre0` devices in the namespace (the real property is "no route"), and `/proc/kcore` opens fine because Docker masks it with `/dev/null` (the real property is "no bytes come back").

## Known gaps

- Same-kernel isolation, as above.
- Tail truncation of the audit log is detectable only against an externally stored head hash. A keyed chain stops history rewrite but not someone who has the key.
- Tokens are symmetric HMAC bearer tokens; whoever verifies can mint.
- The cache's `/ac` entries are not content-verified. The cache has no TLS: a bearer token over plain HTTP is only as private as the network path, so bind it to loopback or put TLS in front.
- The `root` branch of `sandbox_user()` (chown the input dir to 65534 when the host process runs as uid 0) has no test: the machines used here run as a normal user.
- Not tested against a real Bazel client (see README, Design boundaries).
