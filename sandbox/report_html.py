"""Self-contained task report. The horizontal axis is record order, not wall time."""
from html import escape

from .report import _ms


def render(report):
    label = "Synthetic example" if report.get("synthetic_demo") else "Audit log"
    last = max(1, report["records"])
    rows = []
    for attempt in report["attempts"]:
        start, end = attempt["start_record"], attempt["end_record"]
        # Bar endpoints are centered on the record that opened/closed the
        # attempt. An unfinished bar extends to the right edge of the log.
        left = (start + 0.5) / last * 100
        right = 100 if end is None else (end + 0.5) / last * 100
        status = escape(attempt["outcome"])
        name = escape(attempt["task"])
        owner = escape(attempt["agent"])
        note = " · cleanup failed" if attempt["cleanup_failed"] else ""
        span = f"{start} – {end if end is not None else 'open'}"
        rows.append(f"""<tr>
          <th scope="row">{name}<small>{owner} · {escape(attempt['container'])}</small></th>
          <td><b class="{status}">{status}</b>{note}</td>
          <td class="plot"><div class="track"><i class="{status}" style="left:{left:.4f}%;width:{right-left:.4f}%"></i></div>
            <span class="sr">Records {span}</span></td>
          <td>{_ms(attempt['duration_ns'])}</td><td>{_ms(attempt['cleanup_ns'])}</td>
        </tr>""")
    cards = [("Attempts", report["started"]), ("Peak in flight", report["peak_in_flight"]),
             ("Unfinished", report["outcomes"]["unfinished"]), ("Cleanup failures", report["cleanup_failures"])]
    summary = "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in cards)
    latencies = []
    for field in ("execution", "cleanup"):
        stats = report[field]
        cells = "".join(f"<td>{_ms(stats[f'p{p}_ns'])}</td>" for p in (50, 95, 99, 100))
        latencies.append(f"<tr><th>{field.title()}</th><td>{stats['samples']}</td>{cells}</tr>")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Task lifetimes · Agent Sandbox</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;background:#f5f6fa;color:#172344;font:15px/1.45 system-ui,sans-serif;font-variant-numeric:tabular-nums}}
main{{max-width:1100px;margin:auto;padding:32px 22px}}
header{{display:flex;align-items:center;justify-content:space-between;color:#48478d;font-weight:650}}
header span{{background:#e9e9fc;border-radius:5px;padding:5px 10px;font-size:13px}}
h1{{font-size:34px;letter-spacing:-1.2px;margin:14px 0 4px}}
p,small,dt,thead th{{color:#586482}} p{{margin:4px 0 16px}}
dl{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}}
dl div,section{{background:#fff;border:1px solid #dce1ec;border-radius:12px}}
dl div{{padding:14px 18px}}dd{{font-weight:650;font-size:28px;margin:1px 0 0}}
section{{margin:12px 0;overflow:auto}} table{{width:100%;border-collapse:collapse;white-space:nowrap;font-size:14px}}
th,td{{text-align:right;padding:11px 17px}}th:first-child{{text-align:left}}
thead{{background:#f9faff}}thead th{{font-size:12px}}tbody tr{{border-top:1px solid #e6eaf2}}
small{{display:block;font-weight:400;font-size:12px}}b{{font-weight:600;font-size:13px}}
.plot{{width:38%;min-width:185px;text-align:left}}
.track{{position:relative;background:#edf0f8;height:10px;border-radius:4px;overflow:hidden}}
i{{position:absolute;top:0;height:100%;background:currentColor;border-radius:4px;min-width:2px}}
.success{{color:#107765}}.timeout,.runner_error{{color:#a52f51}}.nonzero{{color:#ae5903}}
.unfinished{{color:#6551b5}}i.unfinished{{background:repeating-linear-gradient(120deg,currentColor 0 5px,#d9d5ef 5px 9px)}}
.sr{{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}}
h2{{margin:23px 0 2px;font-size:19px}}footer{{font-size:13px;color:#586482}}
@media(max-width:700px){{main{{padding:16px 12px}}dl{{grid-template-columns:1fr 1fr;gap:8px}}th,td{{padding:10px}}}}
</style></head><body><main>
<header>Agent Sandbox <span>{label}</span></header>
<h1>Task lifetimes</h1>
<p>{report['completed']} of {report['started']} attempts ended across {report['records']} records. Bars show overlap in record order, independent of elapsed time.</p>
<dl>{summary}</dl>
<section tabindex="0" aria-label="Attempts in start order"><table><thead><tr>
<th>Task / agent</th><th>Outcome</th><th class="plot">Record order →</th><th>Execution</th><th>Cleanup</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></section>
<h2>Latency distribution</h2>
<section tabindex="0" aria-label="Latency distribution"><table><thead><tr>
<th>Phase</th><th>Samples</th><th>Median</th><th>p95</th><th>p99</th><th>Max</th></tr></thead>
<tbody>{''.join(latencies)}</tbody></table></section>
<footer>Nearest-rank percentiles exclude missing measurements. Stripes indicate an attempt still open at the end of the log.</footer>
</main></body></html>"""
