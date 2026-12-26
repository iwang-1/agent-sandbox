# agent-sandbox

[![CI](https://github.com/iwang-1/agent-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/iwang-1/agent-sandbox/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

AI coding agents run commands on your machine. agent-sandbox gives each task its own limited permission slip and its own disposable Docker container, and logs what happened. With a secret key, edits to that log are detected.

It is for running code you do not fully trust, with these limits: **the containers share the host's kernel, so this is not a virtual machine boundary.** See [Design boundaries](#design-boundaries).

## Watch attacks get blocked

```sh
docker pull python:3.12-alpine
python demo_attacks.py
```

![Real output of demo_attacks.py: writing to /etc, reaching the internet, becoming root, mounting, the Docker socket, a fork bomb, a 600 MB allocation and a read-only token are all blocked](docs/attacks.svg)

The picture is drawn by [`demo_attacks.py`](demo_attacks.py) from one real run (`--svg docs/attacks.svg`). CI runs the script and fails if any attack gets through.

## Results at a glance

All figures come from committed runs in [`results/`](results/) (one MacBook, Docker in a Linux VM; see [`RESULTS.md`](RESULTS.md) for tables, spread and caveats).

| What | Result |
|---|---|
| Tests | 142 Python tests without Docker; 43 container tests (9 hardening, 26 escape attempts, 8 egress) |
| Sandbox start (`run_in_sandbox`, n=30) | median 213 ms, p95 266 ms; plain `docker run` median 211 ms, p95 223 ms (not distinguishable at this n) |
| Audit log | verify about 200,000 records/s up to 100,000 records; append about 20,000/s (0.05 ms median, flat in log length) |
| Cache, 4 KiB, 64 clients | PUT 3,430 req/s, GET 3,616 req/s, no errors |
| Cache, 1 MiB, 16 clients | PUT 1,358 req/s, GET 1,482 req/s (about 1.4 to 1.6 GB/s on loopback) |
| Token verify | about 158,000/s single thread; 103,523/s through a keyring with 1,000 revocations |
| Escape attempts blocked | write outside the scratch dir, network (TCP, DNS, metadata, raw socket), Docker socket, `/proc` kernel files, uid change, `mount`, `unshare`, `mknod`, `chroot`, `ptrace`, clock, module load, fork bomb, huge allocation, full scratch disk, gigabytes of output |

## Architecture

```mermaid
flowchart LR
    A[Agent task] -->|bearer token| K[Keyring: verify scope, kid, revocation]
    K -->|allowed| R[Runner]
    K -->|denied| L
    R -->|stage inputs| W[(per-task input dir, mode 0700)]
    R -.->|allow_hosts| P[Allowlisting proxy container]
    R -->|docker run| C[Container: no network, read-only root, /work is a<br/>64 MiB tmpfs, caps dropped, non-root, pid/mem/cpu limits]
    W -->|read-only mount /in| C
    R -->|start, end, denied| L[(Hash-chained audit log)]
    C -.->|internal network, only route| P
    P -.->|allowlisted hosts only| N((Internet))
    H[Build client on the host] -->|bearer token| B[Remote cache: /cas, /ac, LRU, atomic writes]
```

- **Identity (`sandbox/identity.py`)**: HMAC-signed tokens naming agent, task, resource globs and expiry. `verify()` raises `Denied` for bad signatures, expiry, malformed input, non-canonical resources (`..`, `//`, backslash, NUL) and out-of-scope resources.
- **Keys (`sandbox/keys.py`)**: key id and token id per token; rotate keys, retire old ones, revoke one token or a whole task; revocations persist to a file.
- **Runner (`sandbox/runner.py`)**: one container per task, always force-removed, hard timeout. `sandbox:run` scope to start. Network is off by default. `allow_hosts=["pypi.org"]` opens only those hosts (see below); `network=True` is the unrestricted option and needs `sandbox:network`. Inputs sit in a fresh 0700 host directory mounted read-only at `/in`; `/work` is a 64 MiB tmpfs, so a task cannot use host disk. At most 1 MiB of stdout and of stderr is kept (`max_output`); past that the container is killed and the result says `truncated`. `run_in_sandbox(secret, token, log, command, ...)` also takes `files` (name to text, staged into `/in`), `image` (default `python:3.12-alpine`, never pulled for you), `timeout` (20 s), `mem` (`"128m"`) and `cpus` (`"0.5"`). It returns `code`, `stdout`, `stderr`, `timed_out` and `truncated`, and raises `RuntimeError` if cleanup fails.
- **Egress allowlist (`sandbox/egress_proxy.py`, `Egress` in the runner)**: with `allow_hosts`, the sandbox sits on a per-task Docker `--internal` network whose only neighbour is a small CONNECT proxy container. The proxy tunnels only to `host[:port]` entries (port defaults to 443), resolves each name once and refuses non-public addresses (loopback, LAN, metadata) unless `egress_allow_private=True`. Each host needs its own token scope, `sandbox:network:<host>`; the general `sandbox:network` scope grants none. The proxy's ALLOW and DENY lines go into the `sandbox.end` audit record. HTTPS and other tunnelled traffic only: plain `http://` through the proxy gets 405. Code in the sandbox must use the `HTTPS_PROXY` variable the runner sets. The proxy takes at most 32 connections, each for up to 300 s, and IPv6 literals are not supported.
- **Audit (`sandbox/audit.py`)**: append-only JSONL, each record hashes the previous one. Optional HMAC key; `verify(path, key, head)` can check the log ends at a head hash you stored elsewhere.
- **Cache (`sandbox/cache.py`)**: a separate service for the host side (a sandbox has no network, so it cannot reach it). It takes the HTTP shape Bazel's `--remote_cache` uses (GET, HEAD and PUT on `/cas/<sha256>` and `/ac/<sha256>`). Disk-backed, in-memory LRU index to a byte budget, atomic writes, hash checks on `/cas` PUT and GET, optional bearer token, per-connection read timeout.

## Quickstart

```sh
pip install pytest
python -m pytest --ignore=tests/docker       # local tests, no Docker
python demo.py --no-container                # scope checks + audit log, no container
```

With Docker (`docker pull python:3.12-alpine` first):

```sh
SANDBOX_DOCKER_TESTS=1 python -m pytest tests/docker -v   # 43 container tests: hardening, escapes, egress
python demo.py                                             # one allowed task in a container, two denied, tamper check
python bench/run.py all && python bench/report.py          # regenerate results/*.json and RESULTS.md
```

`bench/run.py` also takes `startup`, `audit`, `cache` or `tokens` to run one benchmark.

Using the cache with auth:

```python
from sandbox import cache
srv = cache.make_server(cache.Store("/var/cache/sbx", 2**30), port=8080, token="...", timeout=10)
srv.serve_forever()          # clients send  Authorization: Bearer ...
```

## Run report

```sh
python -m sandbox.report --demo
python -m sandbox.report --demo --format html > lifetimes.html
python -m sandbox.report --demo --format json | diff - results/lifecycle-demo.json
```

The audit log can be turned into a timeline of tasks. Open `lifetimes.html` locally. The example uses the Python standard library
and six synthetic attempts. The first unit test exits with an error, its retry
finishes, and the package task has no recorded end. The striped bar makes that
unfinished work visible. The example timings are fixtures, separate from the
Docker measurements below.

![Offline lifecycle report with overlapping attempts, a successful retry and one unfinished task](results/lifecycle.png)

For a completed, unkeyed run, replace `--demo` with the log path.
The command line takes no key; for a keyed log call
`sandbox.report.summarize(path, key=key, head=head)` (`head` is optional).
Use `--strict` in CI to print the report and exit 1 for an empty run,
an unsuccessful attempt or a cleanup failure. A successful retry leaves
the earlier attempt visible. Malformed records produce a diagnostic and exit 2.

The [reporter](sandbox/report.py) pairs starts and ends by container ID in
one pass. Peak concurrency uses event order. The runner measures execution
and cleanup separately with a monotonic clock. Percentiles use nearest rank
and exclude missing measurements from older logs. Reports include task and
agent labels but omit commands, stdout and stderr.

## Correctness evidence

Every control has a test that attacks it; the full map is in [`docs/threat-model.md`](docs/threat-model.md). Highlights:

- `tests/test_identity_attacks.py`, `tests/test_keys.py`: forged claims, replay after expiry, traversal against wildcard scopes, key swap, revoked and retired keys.
- `tests/test_audit_attacks.py`: edit, delete, swap, duplicate, insert, truncate (shows the limit), recompute against a keyed chain, concurrent writers.
- `tests/test_cache_attacks.py`: poisoned and tampered blobs, lying `Content-Length`, concurrent writers, disk flooding, traversal keys, bearer auth, stalled connections, LRU index rebuild.
- `tests/docker/test_hardening.py`, `tests/docker/test_escapes.py`: hostile code run inside the real container; each escape test requires an explicit `BLOCKED` marker so a payload that crashes early cannot pass.

## Bugs found and fixed

- Scope globs matched `docs/../secrets` against `docs/*`; non-canonical resources are now refused. `..` after a colon is also caught.
- Junk characters in a token signature were ignored by the base64 decoder, so one token had many valid spellings.
- Malformed tokens and claims raised arbitrary exceptions instead of `Denied`.
- Audit: truncating the tail passed `verify()`, and anyone who could write the file could recompute an unkeyed chain. Added head anchoring and the keyed chain. Both are optional and the plain mode keeps these limits (see below).
- Cache: no request-size cap, a corrupt blob on disk would be served, and an eviction race could return a 500.
- Runner: a file name like `../x` in `files` wrote outside the work dir on the host. `network=True` needed no scope.
- Cache: every PUT stat-ed every file in the cache to evict, so PUT throughput fell as concurrency rose. The benchmark exposed it; the store now keeps an in-memory LRU index.
- Runner: the work dir was `chmod 0777`, and `/work` was a host bind mount with no size limit: a task could write 200 MiB to the host's disk (reproduced, then fixed with a read-only `/in` and a capped tmpfs `/work`).
- Runner: stdout and stderr were buffered whole in the host process, so a task could print gigabytes. Output is now capped and the container killed past the cap.

## Measurements

Startup overhead, audit append and verify against log length, cache PUT and GET under 1 to 64 clients, token verification rate: raw JSON in [`results/`](results/), tables and caveats in [`RESULTS.md`](RESULTS.md).

## Design boundaries

- **Container-level, not a VM boundary.** The hardening is Docker flags on a shared kernel. I did not attempt container escapes beyond the listed tests; a kernel or runtime bug defeats all of it. Use gVisor or Firecracker for a hard boundary.
- **No real Bazel client run.** `bazel` and `bazelisk` are not installed on the machine where this was built, and installing one means downloading it, which I chose not to do. The cache speaks the documented HTTP protocol shape and is tested with plain HTTP clients only. Whether a real Bazel build gets hits and misses from it is untested. No gRPC, no remote execution API, no sharding.
- Cache: the bearer token travels over plain HTTP (no TLS); `/ac` entries are not content-verified, so anyone with a valid token can poison `/ac`. It binds to localhost.
- Tokens are symmetric HMAC bearer tokens: whoever can verify can also mint. Revocation and short expiry are the only brakes.
- Resources are matched as strings and never decoded: `%2e%2e` stays literal, so callers must not decode before checking.
- The audit chain without a key can be rewritten consistently by anyone who can write the file. Without an externally stored `head`, truncating the end is invisible. A keyed chain stops the first; neither stops someone who has the key.
- Egress allowlist limits where a sandbox can connect, not what it sends there: code allowed to reach a host can send anything to it, including data from its inputs. Hosts are matched by name; a shared host (a CDN, a code-hosting site) is as open as everything on it. The sandbox itself cannot resolve outside names (tested); only the proxy resolves them, and those lookups are not logged.
- The input-dir ownership fallback for a host process running as root (chown to 65534) has no test.
- Measurements are one laptop, single runs, Docker in a VM, client and server on the same machine.
- Key and revocation state is local files, not a distributed service. No production use.

## Repository map

| Path | Responsibility |
|---|---|
| `sandbox/identity.py` | Signed task tokens and scope matching |
| `sandbox/keys.py` | Keyring, rotation, retirement, revocation |
| `sandbox/runner.py` | Per-task container, input dir, docker flags, output cap |
| `sandbox/report.py`, `sandbox/report_html.py` | Offline text, JSON and HTML task reports |
| `sandbox/audit.py` | Hash-chained audit log |
| `sandbox/egress_proxy.py` | Allowlisting CONNECT proxy |
| `sandbox/cache.py` | HTTP remote cache with LRU, auth, timeout |
| `demo.py`, `demo_attacks.py` | Scope and audit demo; live attacks in a container |
| `tests/` | Pure-Python attack tests |
| `tests/docker/` | Container hardening and in-container escape tests |
| `bench/` | Benchmark runner and `RESULTS.md` generator |
| `results/` | Committed raw measurements (JSON) |
| `docs/` | Threat model (attack, control, test) and the attack picture |
| `RESULTS.md` | Evidence report generated from `results/` |
| `.github/workflows/ci.yml` | `unit` and `docker` jobs |
