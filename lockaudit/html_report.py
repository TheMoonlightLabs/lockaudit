"""Self-contained HTML report generator for lockaudit."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def _safe_url(url: Any) -> str:
    s = str(url or "").strip()
    if s.startswith("https://") or s.startswith("http://"):
        return html.escape(s, quote=True)
    return ""


def render_html_report(
    findings: Sequence[Mapping[str, Any]],
    *,
    target: str = ".",
    scanned_lockfiles: Sequence[str] = (),
    generated_at: str | None = None,
) -> str:
    """Render a zero-dependency, XSS-safe, interactive HTML report."""
    ts = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(str(f.get("severity", "UNKNOWN")).upper(), 9),
            -(float(f.get("cvss_score") or 0.0)),
            str(f.get("package", "")),
        ),
    )

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    fixable = 0
    direct_count = 0
    ecosystems: set[str] = set()
    for f in sorted_findings:
        sev = str(f.get("severity", "UNKNOWN")).upper()
        counts[sev] = counts.get(sev, 0) + 1
        if f.get("fixed_version"):
            fixable += 1
        if f.get("direct"):
            direct_count += 1
        if f.get("ecosystem"):
            ecosystems.add(str(f["ecosystem"]))

    rows_html: list[str] = []
    for idx, f in enumerate(sorted_findings):
        sev = str(f.get("severity", "UNKNOWN")).upper()
        pkg = _esc(f.get("package", ""))
        ver = _esc(f.get("version", ""))
        eco = _esc(f.get("ecosystem", ""))
        fid = _esc(f.get("id", ""))
        fixed = _esc(f.get("fixed_version") or "—")
        cvss = f"{float(f['cvss_score']):.1f}" if f.get("cvss_score") is not None else "—"
        summary = _esc(f.get("summary") or "No summary provided.")
        lockfile = _esc(f.get("lockfile", ""))
        line = f":{int(f['line'])}" if f.get("line") is not None else ""
        is_direct = bool(f.get("direct"))
        dep_badge = '<span class="badge direct">direct</span>' if is_direct else '<span class="badge trans">transitive</span>'
        remediation = _esc(f.get("remediation") or (f"Upgrade {f.get('package', '')} to {f.get('fixed_version')}" if f.get("fixed_version") else "No fixed version published yet."))

        refs = f.get("references") or []
        ref_links = []
        for r in refs[:3]:
            u = _safe_url(r)
            if u:
                ref_links.append(f'<a href="{u}" target="_blank" rel="noopener noreferrer">advisory</a>')
        refs_html = " · ".join(ref_links) if ref_links else "—"

        rows_html.append(
            f'<tr class="finding-row" data-sev="{sev}" data-eco="{eco}" '
            f'data-direct="{"1" if is_direct else "0"}" data-fixable="{"1" if f.get("fixed_version") else "0"}" '
            f'data-search="{_esc((str(f.get("id","")) + " " + str(f.get("package","")) + " " + str(f.get("summary",""))).lower())}">'
            f'<td><span class="sev sev-{sev.lower()}">{sev}</span></td>'
            f'<td><div class="pkg">{pkg} <span class="ver">@{ver}</span></div><div class="meta">{eco} · {dep_badge}</div></td>'
            f'<td><code>{fid}</code></td>'
            f'<td class="num">{cvss}</td>'
            f'<td><code>{fixed}</code></td>'
            f'<td><div class="summary">{summary}</div><div class="remedy">{remediation}</div></td>'
            f'<td class="loc"><code>{lockfile}{line}</code><div class="refs">{refs_html}</div></td>'
            f"</tr>"
        )

    eco_options = "".join(f'<option value="{_esc(e)}">{_esc(e)}</option>' for e in sorted(ecosystems))
    lockfile_list = ", ".join(_esc(lf) for lf in scanned_lockfiles) if scanned_lockfiles else _esc(target)
    table_body = "\n".join(rows_html) if rows_html else '<tr><td colspan="7" class="empty">No vulnerabilities found.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>lockaudit report — {_esc(target)}</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #3b82f6; --unk: #64748b; --ok: #22c55e;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{ --bg: #f8fafc; --card: #ffffff; --border: #e2e8f0; --text: #0f172a; --muted: #64748b; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px; }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 20px; }}
  h1 {{ margin: 0; font-size: 1.5rem; }}
  .sub {{ color: var(--muted); font-size: 0.875rem; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .card .label {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }}
  .card .val {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; margin-bottom: 16px; }}
  input[type="search"], select {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 0.875rem; }}
  input[type="search"] {{ flex: 1 1 240px; }}
  label.chk {{ font-size: 0.85rem; display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 0.875rem; }}
  th {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .sev {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; color: #fff; }}
  .sev-critical {{ background: var(--crit); }} .sev-high {{ background: var(--high); }}
  .sev-medium {{ background: var(--med); color: #111; }} .sev-low {{ background: var(--low); }} .sev-unknown {{ background: var(--unk); }}
  .badge {{ font-size: 0.7rem; padding: 1px 6px; border-radius: 4px; border: 1px solid var(--border); }}
  .badge.direct {{ border-color: var(--ok); color: var(--ok); }}
  .pkg {{ font-weight: 600; }} .ver {{ color: var(--muted); font-weight: 400; }}
  .meta, .remedy, .refs {{ font-size: 0.78rem; color: var(--muted); margin-top: 3px; }}
  .remedy {{ color: var(--text); opacity: 0.85; }}
  a {{ color: #60a5fa; text-decoration: none; }} a:hover {{ text-decoration: underline; }}
  .empty {{ text-align: center; padding: 32px; color: var(--muted); }}
  .hidden {{ display: none; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>lockaudit Security Report</h1>
      <div class="sub">Target: <code>{lockfile_list}</code> · Generated {ts}</div>
    </div>
    <div class="sub" id="shown-count">{len(sorted_findings)} findings</div>
  </header>

  <section class="cards">
    <div class="card"><div class="label">Total</div><div class="val">{len(sorted_findings)}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val" style="color:var(--crit)">{counts['CRITICAL']}</div></div>
    <div class="card"><div class="label">High</div><div class="val" style="color:var(--high)">{counts['HIGH']}</div></div>
    <div class="card"><div class="label">Medium</div><div class="val" style="color:var(--med)">{counts['MEDIUM']}</div></div>
    <div class="card"><div class="label">Fixable</div><div class="val" style="color:var(--ok)">{fixable}</div></div>
    <div class="card"><div class="label">Direct</div><div class="val">{direct_count}</div></div>
  </section>

  <section class="controls">
    <input type="search" id="q" placeholder="Search package, OSV ID, or summary…">
    <select id="sev">
      <option value="">All severities</option>
      <option value="CRITICAL">Critical</option>
      <option value="HIGH">High</option>
      <option value="MEDIUM">Medium</option>
      <option value="LOW">Low</option>
      <option value="UNKNOWN">Unknown</option>
    </select>
    <select id="eco">
      <option value="">All ecosystems</option>
      {eco_options}
    </select>
    <label class="chk"><input type="checkbox" id="direct-only"> Direct only</label>
    <label class="chk"><input type="checkbox" id="fixable-only"> Fixable only</label>
  </section>

  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Package</th><th>ID</th><th class="num">CVSS</th><th>Fixed</th><th>Summary &amp; Remediation</th><th>Location</th>
      </tr>
    </thead>
    <tbody id="rows">
      {table_body}
    </tbody>
  </table>
</div>
<script>
(function() {{
  const q = document.getElementById('q');
  const sev = document.getElementById('sev');
  const eco = document.getElementById('eco');
  const dir = document.getElementById('direct-only');
  const fix = document.getElementById('fixable-only');
  const countEl = document.getElementById('shown-count');
  const rows = Array.from(document.querySelectorAll('tr.finding-row'));
  function apply() {{
    const term = q.value.trim().toLowerCase();
    let shown = 0;
    for (const r of rows) {{
      const ok = (!term || r.dataset.search.includes(term))
        && (!sev.value || r.dataset.sev === sev.value)
        && (!eco.value || r.dataset.eco === eco.value)
        && (!dir.checked || r.dataset.direct === '1')
        && (!fix.checked || r.dataset.fixable === '1');
      r.classList.toggle('hidden', !ok);
      if (ok) shown++;
    }}
    countEl.textContent = shown + ' of ' + rows.length + ' findings';
  }}
  [q, sev, eco, dir, fix].forEach(el => el.addEventListener('input', apply));
}})();
</script>
</body>
</html>
"""
