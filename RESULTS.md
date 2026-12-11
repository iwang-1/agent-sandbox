# Results

Everything here is read from the raw JSON in [`results/`](results/) by `bench/report.py`. To reproduce: `python bench/run.py all && python bench/report.py`.

Machine: macOS-27.2.1-arm64-arm-64bit-Mach-O, 14 cores, Python 3.13.9, Docker server 29.8.0 linux/arm64, run on 2026-12-11.
Docker on a Mac runs containers in a Linux VM, so absolute container numbers will differ on a Linux host. Client and server share this one machine over loopback. These are single runs on one laptop, not a benchmark suite: use them for ratios and shape, not as absolute claims.

## Sandbox startup (ms, `true` in `python:3.12-alpine`, n=30 each, one warm-up run not counted)

| Path | median | p95 | p99 |
|---|---:|---:|---:|
| plain `docker run --rm` | 227 | 428 | 432 |
| `docker run` with the sandbox flags only | 167 | 509 | 526 |
| `run_in_sandbox` (token check, work dir, audit records, flags, removal) | 196 | 233 | 249 |

The full sandbox path's median is -30 ms against plain `docker run`. With n=30 and this much run-to-run spread (plain run: min 191, max 432) the three medians are not distinguishable: the hardening flags and the Python wrapper do not add a cost visible above Docker's own start time here.

## Audit log

Verify reads and re-hashes every record (one pass, single thread). Append does one write plus `fsync` per record (on macOS `fsync` does not force the drive cache to flush, so append latency here understates a durable write on other systems); the 300 appends per row are measured on a log that already holds that many records.

| Records in log | verify (records/s) | verify median time (s) | append median (ms) | append p95 (ms) | appends/s |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 197,218 | 0.01 | 0.051 | 0.102 | 19,778 |
| 10,000 | 224,595 | 0.04 | 0.053 | 0.093 | 18,920 |
| 100,000 | 201,101 | 0.50 | 0.050 | 0.099 | 20,075 |

Verification is linear in log length with a flat per-record rate; appends do not re-read the log, so their cost does not grow with it.

## Remote cache

server in its own process; client is a threaded Python http.client, one connection per request (server speaks HTTP/1.0); same machine, loopback; cache budget large enough that nothing is evicted.

| Op | Blob | Clients | req/s | MB/s | p50 ms | p95 ms | p99 ms | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PUT | 4 KiB | 1 | 939 | 4 | 0.6 | 3.0 | 5.2 | 0 |
| GET | 4 KiB | 1 | 1,756 | 7 | 0.3 | 2.0 | 4.6 | 0 |
| PUT | 4 KiB | 4 | 3,320 | 14 | 0.9 | 2.9 | 6.3 | 0 |
| GET | 4 KiB | 4 | 3,494 | 14 | 0.8 | 3.0 | 7.5 | 0 |
| PUT | 4 KiB | 16 | 2,626 | 11 | 3.2 | 23.6 | 36.2 | 0 |
| GET | 4 KiB | 16 | 3,930 | 16 | 3.1 | 13.4 | 20.6 | 0 |
| PUT | 4 KiB | 64 | 3,430 | 14 | 12.5 | 61.0 | 85.5 | 0 |
| GET | 4 KiB | 64 | 3,616 | 15 | 13.9 | 49.5 | 73.2 | 0 |
| PUT | 1 MiB | 1 | 386 | 405 | 1.8 | 6.0 | 11.1 | 0 |
| GET | 1 MiB | 1 | 376 | 394 | 2.0 | 7.6 | 11.0 | 0 |
| PUT | 1 MiB | 4 | 1,018 | 1,067 | 3.7 | 6.6 | 9.3 | 0 |
| GET | 1 MiB | 4 | 1,810 | 1,898 | 1.5 | 5.4 | 11.3 | 0 |
| PUT | 1 MiB | 16 | 1,358 | 1,424 | 11.9 | 17.7 | 19.4 | 0 |
| GET | 1 MiB | 16 | 1,482 | 1,554 | 7.2 | 21.1 | 23.5 | 0 |
| PUT | 1 MiB | 64 | 879 | 922 | 44.4 | 107.1 | 109.6 | 0 |
| GET | 1 MiB | 64 | 2,766 | 2,900 | 19.1 | 22.1 | 22.7 | 0 |

## Token verification (single thread, 100,000 calls per run, median of 5 runs)

| Operation | ops/s |
|---|---:|
| identity.verify | 158,144 |
| Keyring.verify_1000_revoked | 103,523 |
| identity.issue | 187,622 |

`Keyring.verify_1000_revoked` checks the revocation set after the signature; the set lookup is constant time, so 1,000 revocations cost nothing visible.
