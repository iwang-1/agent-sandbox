# agent-sandbox

[![CI](https://github.com/iwang-1/agent-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/iwang-1/agent-sandbox/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Infrastructure for running coding agents as first-class, least-privilege, auditable users.

## What's inside

- **Identity (`identity.py`)** - per-task HMAC-signed tokens naming the agent, task, allowed resource globs and expiry. `verify()` rejects bad signatures, expired tokens and out-of-scope resources.
- **Ephemeral sandboxes (`runner.py`)** - one throwaway Docker container per task: `--network none`, read-only root, all capabilities dropped, `no-new-privileges`, non-root (65534), pid/memory/CPU limits, writable only in `/work`; hard timeout, container always force-removed. Running requires a `sandbox:run` scope.
- **Audit trail (`audit.py`)** - append-only hash-chained JSONL; editing any past record fails `verify()`.
- **Remote build cache (`cache.py`)** - HTTP cache speaking the endpoint shape Bazel's `--remote_cache` uses (`/cas/<sha256>` with content-hash verification, `/ac/<sha256>`), disk-backed with LRU eviction to a byte budget and atomic writes.

## Run the tests

```sh
docker pull python:3.12-alpine
python -m venv .venv && .venv/bin/pip install pytest && .venv/bin/python -m pytest      # 8 tests, ~6 s
```

## Scope and limits
Tests run on one laptop's Docker. The cache is verified with plain HTTP clients, **not** against an actual Bazel client or remote-execution API (no gRPC, no sharding, no auth). Tokens are symmetric HMAC (no revocation, no key rotation). Sandbox hardening is container-level, not a VM/gVisor boundary, and I did not attempt escape testing. No production use.
