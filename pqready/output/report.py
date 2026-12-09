"""HTML report. Single file, no external CSS or JS."""
from __future__ import annotations

import datetime as dt
from html import escape

from .. import __version__
from ..models import Finding
from ..risk import Config

CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1b;--muted:#6b6b66;--line:#e4e4df;
--critical:#b42318;--high:#c4560c;--medium:#a37a00;--low:#2f6f9f;--info:#5f6b63;--ok:#1f7a4d}
@media (prefers-color-scheme:dark){:root{--bg:#141413;--card:#1e1e1c;--ink:#ecece8;--muted:#9b9b94;--line:#33332f;
--critical:#f97066;--high:#fb9a4b;--medium:#f5c542;--low:#7cb8e6;--info:#a3aea6;--ok:#5fd39a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}
main{max-width:1180px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:26px;margin:0 0 4px;letter-spacing:-.01em}.sub{color:var(--muted);margin:0 0 28px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:28px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px}
.big{font-size:34px;font-weight:650;line-height:1.1}.label{color:var(--muted);font-size:13px}
.params{font-size:13px;color:var(--muted)}.params b{color:var(--ink);font-weight:600}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 14px}
.filters button{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;
padding:5px 12px;font:inherit;font-size:13px;cursor:pointer}.filters button[aria-pressed=true]{border-color:var(--ink)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600}
tr:last-child td{border-bottom:0}.num{font-variant-numeric:tabular-nums;font-weight:600}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium)}
.low{background:var(--low)}.info{background:var(--info)}
code{font:12.5px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all;color:var(--muted)}
.loc{font:13px ui-monospace,SFMono-Regular,Menlo,monospace}.ctx{color:var(--muted);font-size:13px}
details summary{cursor:pointer;color:var(--muted);font-size:13px}details ul{margin:6px 0 0;padding-left:18px;font-size:13px}
.repl{font-size:13px}footer{margin-top:28px;color:var(--muted);font-size:12px}
"""

JS = """
document.querySelectorAll('.filters button').forEach(b=>b.addEventListener('click',()=>{
document.querySelectorAll('.filters button').forEach(x=>x.setAttribute('aria-pressed',x===b));
const s=b.dataset.sev;document.querySelectorAll('tbody tr').forEach(r=>{
r.hidden=!(s==='all'||r.dataset.sev===s||(s==='action'&&r.dataset.sev!=='info'))})}));
"""


def build(findings: list[Finding], summary: dict, cfg: Config, target: str) -> str:
    p = cfg.default
    sev = summary["by_severity"]
    cards = [
        (f"{summary['percent_safe']}%", "of crypto usages quantum-safe", "ok"),
        (str(sev["critical"]), "critical", "critical"),
        (str(sev["high"]), "high", "high"),
        (str(sev["medium"] + sev["low"]), "medium / low", "medium"),
        (str(summary["total"]), "usages inventoried", ""),
    ]
    card_html = "".join(
        f'<div class="card"><div class="big" style="color:var(--{c})">{escape(v)}</div>'
        f'<div class="label">{escape(l)}</div></div>' if c else
        f'<div class="card"><div class="big">{escape(v)}</div><div class="label">{escape(l)}</div></div>'
        for v, l, c in cards)

    rows = []
    for f in findings:
        where = escape(f.location) + (f":{f.line}" if f.line else "")
        reasons = "".join(f"<li>{escape(r)}</li>" for r in f.reasons)
        rows.append(
            f'<tr data-sev="{f.severity}"><td><span class="pill {f.severity}">{f.severity}</span></td>'
            f'<td class="num">{f.priority:.1f}</td>'
            f'<td><b>{escape(f.algorithm.name)}</b><div class="ctx">{escape(f.context)}</div></td>'
            f'<td><div class="loc">{where}</div><div class="ctx">{escape(f.scanner)}</div><code>{escape(f.evidence)}</code></td>'
            f'<td class="repl">{escape(f.algorithm.replacement or "-")}'
            f'<details><summary>why this score</summary><ul>{reasons}</ul></details></td></tr>')

    overrides = "".join(f"<br><b>{escape(g)}</b> &rarr; {escape(pr.label)}: x={pr.shelf_life_years:g}y, y={pr.migration_years:g}y"
                        for g, pr in cfg.paths + cfg.endpoints)
    filters = "".join(f'<button data-sev="{s}" aria-pressed="{str(s == "action").lower()}">{label}</button>'
                      for s, label in [("action", "Needs action"), ("all", "All"), ("critical", "Critical"),
                                       ("high", "High"), ("medium", "Medium"), ("low", "Low"), ("info", "Quantum-safe")])
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>pqready report: {escape(target)}</title><style>{CSS}</style></head>
<body><main>
<h1>Post-quantum readiness: {escape(target)}</h1>
<p class="sub">Generated {now} by pqready {__version__}. Findings ranked by migration priority (0-10).</p>
<div class="grid">{card_html}</div>
<div class="card params" style="margin-bottom:24px">Mosca parameters: shelf life <b>x={p.shelf_life_years:g}y</b>,
migration time <b>y={p.migration_years:g}y</b>, CRQC estimate <b>{p.crqc_year}</b> (z={p.crqc_year - cfg.year}y from {cfg.year}).
Risk if x + y &gt; z for confidentiality; y &gt; z for signatures.{overrides}</div>
<div class="filters">{filters}</div>
<table><thead><tr><th>Severity</th><th>Score</th><th>Algorithm</th><th>Where</th><th>Replace with</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<footer>Static and handshake-level analysis only; see the README for known limitations.</footer>
</main><script>{JS}document.querySelector('.filters button').click();</script></body></html>
"""
