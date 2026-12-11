"""Render RESULTS.md from results/*.json. Every figure in the file comes from those committed runs.  python bench/report.py"""
import json, os
R = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")
L = lambda n: json.load(open(os.path.join(R, n + ".json")))
su, au, ca, tk = L("startup"), L("audit"), L("cache"), L("tokens")
e = su["env"]
o = []
o.append(f"""# Results

Everything here is read from the raw JSON in [`results/`](results/) by `bench/report.py`. To reproduce: `python bench/run.py all && python bench/report.py`.

Machine: {e['machine']}, {e['cpu_count']} cores, Python {e['python']}, Docker server {e['docker_server']}, run on {e['date']}.
Docker on a Mac runs containers in a Linux VM, so absolute container numbers will differ on a Linux host. Client and server share this one machine over loopback. These are single runs on one laptop, not a benchmark suite: use them for ratios and shape, not as absolute claims.

## Sandbox startup (ms, `true` in `python:3.12-alpine`, n={su['summary']['run_in_sandbox']['n']} each, one warm-up run not counted)

| Path | median | p95 | p99 |
|---|---:|---:|---:|""")
names = {"plain_docker_run": "plain `docker run --rm`", "hardened_docker_run_flags_only": "`docker run` with the sandbox flags only",
         "run_in_sandbox": "`run_in_sandbox` (token check, work dir, audit records, flags, removal)"}
for k, v in su["summary"].items(): o.append(f"| {names[k]} | {v['median']:.0f} | {v['p95']:.0f} | {v['p99']:.0f} |")
s = su["summary"]
o.append(f"\nThe full sandbox path's median is {s['run_in_sandbox']['median'] - s['plain_docker_run']['median']:+.0f} ms against plain `docker run`. With n=30 and this much run-to-run spread (plain run: min {s['plain_docker_run']['min']:.0f}, max {s['plain_docker_run']['max']:.0f}) the three medians are not distinguishable: the hardening flags and the Python wrapper do not add a cost visible above Docker's own start time here.")
o.append("\n## Audit log\n\nVerify reads and re-hashes every record (one pass, single thread). Append does one write plus `fsync` per record (on macOS `fsync` does not force the drive cache to flush, so append latency here understates a durable write on other systems); the 300 appends per row are measured on a log that already holds that many records.\n\n| Records in log | verify (records/s) | verify median time (s) | append median (ms) | append p95 (ms) | appends/s |\n|---:|---:|---:|---:|---:|---:|")
for v, a in zip(au["verify"], au["append_with_fsync"]):
    o.append(f"| {v['records']:,} | {v['records_per_s']:,.0f} | {v['seconds_median']:.2f} | {a['latency_ms']['median']:.3f} | {a['latency_ms']['p95']:.3f} | {a['appends_per_s']:,.0f} |")
o.append("\nVerification is linear in log length with a flat per-record rate; appends do not re-read the log, so their cost does not grow with it.")
o.append("\n## Remote cache\n\n" + ca["note"] + ".\n\n| Op | Blob | Clients | req/s | MB/s | p50 ms | p95 ms | p99 ms | errors |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|")
for r in ca["runs"]:
    l = r["latency_ms"]; sz = "4 KiB" if r["blob_bytes"] == 4096 else "1 MiB"
    o.append(f"| {r['op']} | {sz} | {r['concurrency']} | {r['req_per_s']:,.0f} | {r['mb_per_s']:,.0f} | {l['median']:.1f} | {l['p95']:.1f} | {l['p99']:.1f} | {r['errors']} |")
o.append("\n## Token verification (single thread, 100,000 calls per run, median of 5 runs)\n\n| Operation | ops/s |\n|---|---:|")
for k, v in tk["single_thread"].items(): o.append(f"| {k} | {v['ops_per_s_median']:,.0f} |")
o.append("\n`Keyring.verify_1000_revoked` checks the revocation set after the signature; the set lookup is constant time, so 1,000 revocations cost nothing visible.")
open(os.path.join(os.path.dirname(R), "RESULTS.md"), "w").write("\n".join(o) + "\n")
