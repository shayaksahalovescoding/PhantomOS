"""Report renderers for Markdown, JSON, and standalone dark-themed HTML."""
from __future__ import annotations

import html
import json
from typing import Any


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=False, default=str) + "\n"


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"# {report.get('title', 'PHANTOM Lab Assessment Report')}")
    lines.append("")
    lines.append(f"- **Report ID:** `{report['id']}`")
    lines.append(f"- **Task ID:** `{report['task_id']}`")
    lines.append(f"- **Generated (UTC):** `{report['created_at']}`")
    lines.append(f"- **Integrity SHA-256:** `{report['sha256']}`")
    lines.append("")

    # 1. Executive Summary
    lines.append("## 1. Executive Summary")
    lines.append("")
    lines.append(report.get("executive_summary", "No summary provided."))
    lines.append("")
    stats = report.get("stats", {})
    lines.append("| Metric | Value |")
    lines.append("|---|---|")
    lines.append(f"| Steps Planned / Verified | {stats.get('steps_total', 0)} / {stats.get('steps_verified', 0)} |")
    lines.append(f"| Confirmed Findings (Evidence-Backed) | {stats.get('confirmed_count', 0)} |")
    lines.append(f"| Hypotheses (Unverified Leads) | {stats.get('hypothesis_count', 0)} |")
    lines.append(f"| False Positives Dismissed | {stats.get('false_positive_count', 0)} |")
    sev = stats.get("by_severity", {})
    if sev:
        sev_str = ", ".join(f"{k.upper()}: {v}" for k, v in sev.items() if v)
        lines.append(f"| Confirmed/Hypothesis Severity Breakdown | {sev_str or 'None'} |")
    lines.append("")

    # 2. Scope & Authorization
    lines.append("## 2. Scope & Authorization")
    lines.append("")
    scope = report.get("scope", {})
    lines.append(f"- **Scope Name:** `{scope.get('name') or 'unspecified'}`")
    lines.append(f"- **Authorized By:** `{scope.get('authorized_by') or 'unspecified'}`")
    lines.append(f"- **Autonomy Mode:** `{scope.get('autonomy') or 'lab'}`")
    lines.append(f"- **Lab-Only Enforcement:** `{scope.get('lab_only', True)}`")
    lines.append(f"- **Max Autonomous Risk:** `{scope.get('max_risk') or 'active_safe'}`")
    assets = scope.get("assets") or []
    ip_ranges = scope.get("ip_ranges") or []
    hostnames = scope.get("hostnames") or []
    excluded = scope.get("excluded") or []
    lines.append(f"- **Authorized Assets:** {', '.join(f'`{a}`' for a in assets) if assets else '_none listed_'}")
    lines.append(f"- **Authorized IP Ranges:** {', '.join(f'`{c}`' for c in ip_ranges) if ip_ranges else '_none listed_'}")
    lines.append(f"- **Authorized Hostnames:** {', '.join(f'`{h}`' for h in hostnames) if hostnames else '_none listed_'}")
    lines.append(f"- **Excluded Targets:** {', '.join(f'`{e}`' for e in excluded) if excluded else '_none_'}")
    lines.append("")

    # 3. Methodology & Steps Executed
    lines.append("## 3. Methodology & Steps Executed")
    lines.append("")
    steps = report.get("methodology", [])
    if not steps:
        lines.append("_No execution steps recorded._")
    else:
        lines.append("| Step | Agent | Tool | Target | State | Verified | Summary |")
        lines.append("|---|---|---|---|---|---|---|")
        for st in steps:
            ver = "YES" if st.get("verified") else "NO"
            summary = str(st.get("result_summary") or "").replace("\n", " ").replace("|", "\\|")[:140]
            lines.append(
                f"| `{st.get('id', '')}` | `{st.get('agent', '')}` | `{st.get('tool') or 'analysis'}` | "
                f"`{st.get('target') or '-'}` | `{st.get('state', '')}` | **{ver}** | {summary} |"
            )
    lines.append("")

    # 4. Confirmed Findings
    lines.append("## 4. Confirmed Findings (Evidence-Backed)")
    lines.append("")
    confirmed = report.get("confirmed_findings", [])
    evidence_index: dict[str, dict[str, Any]] = report.get("evidence_index", {})
    if not confirmed:
        lines.append("_No confirmed findings with verified cryptographic evidence._")
        lines.append("")
    else:
        for idx, f in enumerate(confirmed, start=1):
            lines.append(f"### 4.{idx} [{str(f.get('severity', 'info')).upper()}] {f.get('title', 'Untitled')} (`CONFIRMED`)")
            lines.append(f"- **Finding ID:** `{f.get('id')}`")
            lines.append(f"- **Confidence:** `{f.get('confidence', 0.0):.2f}`")
            if f.get("references"):
                lines.append(f"- **Dataset References:** {', '.join(f'`{r}`' for r in f['references'])}")
            lines.append("")
            lines.append(f.get("description") or "_No description._")
            lines.append("")
            lines.append("**Cryptographic Evidence References:**")
            for eid in f.get("evidence_ids", []):
                ev = evidence_index.get(eid, {})
                sha = ev.get("sha256", "unavailable")
                kind = ev.get("kind", "exec_output")
                src = ev.get("source", "")
                lines.append(f"- `{eid}` (`{kind}`, source `{src or 'n/a'}`) — SHA-256: `{sha}`")
            lines.append("")
            if f.get("remediation"):
                lines.append(f"**Remediation:** {f['remediation']}")
                lines.append("")

    # 5. Hypotheses
    lines.append("## 5. Hypotheses & Unverified Leads")
    lines.append("")
    hypotheses = report.get("hypothesis_findings", [])
    if not hypotheses:
        lines.append("_No unverified hypotheses recorded._")
        lines.append("")
    else:
        lines.append("> Hypotheses lack direct verified artifact/execution evidence and require manual lab verification.")
        lines.append("")
        for idx, f in enumerate(hypotheses, start=1):
            lines.append(f"### 5.{idx} [{str(f.get('severity', 'info')).upper()}] {f.get('title', 'Untitled')} (`HYPOTHESIS`)")
            lines.append(f"- **Finding ID:** `{f.get('id')}` | **Confidence:** `{f.get('confidence', 0.0):.2f}`")
            if f.get("references"):
                lines.append(f"- **Dataset References:** {', '.join(f'`{r}`' for r in f['references'])}")
            lines.append("")
            lines.append(f.get("description") or "_No description._")
            if f.get("remediation"):
                lines.append("")
                lines.append(f"**Recommended Check / Mitigation:** {f['remediation']}")
            lines.append("")

    # 6. False-Positive & Verification Notes
    lines.append("## 6. False-Positive & Verification Notes")
    lines.append("")
    lines.append(report.get("false_positive_notes") or "All confirmed findings were cross-checked against captured SHA-256 evidence records.")
    fps = report.get("false_positive_findings", [])
    if fps:
        lines.append("")
        for fp in fps:
            lines.append(f"- **Dismissed (`{fp.get('id')}`):** {fp.get('title')} — {fp.get('description')}")
    lines.append("")

    # 7. Remediation Roadmap
    lines.append("## 7. Remediation Roadmap")
    lines.append("")
    roadmap = report.get("remediation_roadmap", [])
    if not roadmap:
        lines.append("_No remediation actions required based on current observations._")
    else:
        for item in roadmap:
            lines.append(
                f"- **[{item.get('phase', 'Hardening')}]** ({str(item.get('severity', 'info')).upper()}) "
                f"`{item.get('finding_id', '')}` **{item.get('title', '')}**: {item.get('action', '')}"
            )
    lines.append("")
    return "\n".join(lines)


def render_html(report: dict[str, Any]) -> str:
    stats = report.get("stats", {})
    scope = report.get("scope", {})
    steps = report.get("methodology", [])
    confirmed = report.get("confirmed_findings", [])
    hypotheses = report.get("hypothesis_findings", [])
    fps = report.get("false_positive_findings", [])
    roadmap = report.get("remediation_roadmap", [])
    ev_index: dict[str, dict[str, Any]] = report.get("evidence_index", {})

    def sev_badge(sev: str) -> str:
        s = _esc(str(sev).lower())
        return f'<span class="badge sev-{s}">{s.upper()}</span>'

    step_rows = []
    for st in steps:
        ver_cls = "ver-yes" if st.get("verified") else "ver-no"
        ver_txt = "VERIFIED" if st.get("verified") else "UNVERIFIED"
        step_rows.append(
            "<tr>"
            f"<td><code>{_esc(st.get('id'))}</code></td>"
            f"<td>{_esc(st.get('agent'))}</td>"
            f"<td><code>{_esc(st.get('tool') or 'analysis')}</code></td>"
            f"<td><code>{_esc(st.get('target') or '-')}</code></td>"
            f"<td>{_esc(st.get('state'))}</td>"
            f'<td><span class="badge {ver_cls}">{ver_txt}</span></td>'
            f"<td>{_esc(st.get('result_summary'))}</td>"
            "</tr>"
        )

    def render_finding_cards(items: list[dict[str, Any]], kind_cls: str, kind_label: str) -> str:
        if not items:
            return f'<p class="muted">No {_esc(kind_label.lower())} recorded.</p>'
        cards = []
        for f in items:
            evs_html = ""
            if f.get("evidence_ids"):
                ev_li = []
                for eid in f["evidence_ids"]:
                    ev = ev_index.get(eid, {})
                    ev_li.append(
                        f"<li><code>{_esc(eid)}</code> "
                        f"({_esc(ev.get('kind', 'exec_output'))}, source: <code>{_esc(ev.get('source') or 'n/a')}</code>) "
                        f"— SHA-256: <code class=\"sha\">{_esc(ev.get('sha256', 'unavailable'))}</code></li>"
                    )
                evs_html = f'<div class="ev-box"><strong>Cryptographic Evidence:</strong><ul>{"".join(ev_li)}</ul></div>'
            refs_html = ""
            if f.get("references"):
                refs = ", ".join(f"<code>{_esc(r)}</code>" for r in f["references"])
                refs_html = f'<div class="meta-line"><strong>Dataset References:</strong> {refs}</div>'
            rem_html = ""
            if f.get("remediation"):
                rem_html = f'<div class="rem-box"><strong>Remediation:</strong> {_esc(f["remediation"])}</div>'
            cards.append(
                f'<article class="finding-card {kind_cls}">'
                f'<div class="finding-hdr">{sev_badge(f.get("severity", "info"))} '
                f'<span class="badge status-{kind_cls}">{_esc(kind_label)}</span> '
                f'<h3>{_esc(f.get("title"))}</h3>'
                f'<span class="conf">id: <code>{_esc(f.get("id"))}</code> · confidence: {float(f.get("confidence", 0.0)):.2f}</span>'
                f"</div>"
                f"<p>{_esc(f.get('description'))}</p>"
                f"{refs_html}{evs_html}{rem_html}"
                f"</article>"
            )
        return "\n".join(cards)

    roadmap_items = (
        "".join(
            f"<li>{sev_badge(r.get('severity', 'info'))} <strong>[{_esc(r.get('phase'))}] {_esc(r.get('title'))}</strong> "
            f"(<code>{_esc(r.get('finding_id'))}</code>): {_esc(r.get('action'))}</li>"
            for r in roadmap
        )
        if roadmap
        else '<li class="muted">No remediation actions required.</li>'
    )

    fp_items = (
        "<ul>" + "".join(f"<li><code>{_esc(fp.get('id'))}</code> {_esc(fp.get('title'))}: {_esc(fp.get('description'))}</li>" for fp in fps) + "</ul>"
        if fps
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(report.get("title", "PHANTOM Lab Report"))}</title>
<style>
:root {{
  --bg: #0b0f17;
  --panel: #131b2e;
  --panel-alt: #182238;
  --border: #26334d;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --confirmed: #10b981;
  --hypothesis: #f59e0b;
  --crit: #ef4444;
  --high: #f97316;
  --med: #eab308;
  --low: #3b82f6;
  --info: #64748b;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; padding: 32px 20px; background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.6;
}}
.container {{ max-width: 1120px; margin: 0 auto; }}
header {{
  background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
  padding: 24px; margin-bottom: 24px;
}}
h1 {{ margin: 0 0 10px 0; font-size: 1.65rem; color: #f8fafc; }}
h2 {{
  margin-top: 28px; padding-bottom: 8px; border-bottom: 1px solid var(--border);
  font-size: 1.2rem; color: var(--accent);
}}
h3 {{ margin: 0; font-size: 1.05rem; display: inline; }}
code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  background: #090d16; padding: 2px 6px; border-radius: 4px; font-size: 0.88em; color: #cbd5e1;
}}
code.sha {{ color: #6ee7b7; word-break: break-all; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin: 16px 0; }}
.stat-card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
.stat-card .num {{ font-size: 1.5rem; font-weight: 700; color: #f8fafc; }}
.stat-card .lbl {{ font-size: 0.82rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
.panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 18px; margin-bottom: 18px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ color: var(--muted); font-weight: 600; background: var(--panel-alt); }}
.badge {{
  display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem;
  font-weight: 700; letter-spacing: 0.03em; margin-right: 6px;
}}
.sev-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid var(--crit); }}
.sev-high {{ background: rgba(249,115,22,0.2); color: #fdba74; border: 1px solid var(--high); }}
.sev-medium {{ background: rgba(234,179,8,0.2); color: #fde047; border: 1px solid var(--med); }}
.sev-low {{ background: rgba(59,130,246,0.2); color: #93c5fd; border: 1px solid var(--low); }}
.sev-info {{ background: rgba(100,116,139,0.25); color: #cbd5e1; border: 1px solid var(--info); }}
.status-confirmed, .ver-yes {{ background: rgba(16,185,129,0.18); color: #6ee7b7; border: 1px solid var(--confirmed); }}
.status-hypothesis, .ver-no {{ background: rgba(245,158,11,0.18); color: #fcd34d; border: 1px solid var(--hypothesis); }}
.finding-card {{
  background: var(--panel); border: 1px solid var(--border); border-left-width: 4px;
  border-radius: 8px; padding: 16px; margin-bottom: 14px;
}}
.finding-card.confirmed {{ border-left-color: var(--confirmed); }}
.finding-card.hypothesis {{ border-left-color: var(--hypothesis); }}
.finding-hdr {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 8px; }}
.conf {{ margin-left: auto; font-size: 0.82rem; color: var(--muted); }}
.ev-box, .rem-box {{ background: var(--panel-alt); border-radius: 6px; padding: 10px 12px; margin-top: 10px; font-size: 0.9rem; }}
.muted {{ color: var(--muted); }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{_esc(report.get("title", "PHANTOM Lab Assessment Report"))}</h1>
    <div class="muted">
      Report ID: <code>{_esc(report.get("id"))}</code> ·
      Task ID: <code>{_esc(report.get("task_id"))}</code> ·
      Created: <code>{_esc(report.get("created_at"))}</code><br>
      Integrity SHA-256: <code class="sha">{_esc(report.get("sha256"))}</code>
    </div>
  </header>

  <section>
    <h2>1. Executive Summary</h2>
    <div class="panel"><p>{_esc(report.get("executive_summary"))}</p></div>
    <div class="grid">
      <div class="stat-card"><div class="num">{int(stats.get("steps_verified", 0))} / {int(stats.get("steps_total", 0))}</div><div class="lbl">Verified Steps</div></div>
      <div class="stat-card"><div class="num">{int(stats.get("confirmed_count", 0))}</div><div class="lbl">Confirmed Findings</div></div>
      <div class="stat-card"><div class="num">{int(stats.get("hypothesis_count", 0))}</div><div class="lbl">Hypotheses (Unverified)</div></div>
      <div class="stat-card"><div class="num">{int(stats.get("false_positive_count", 0))}</div><div class="lbl">False Positives</div></div>
    </div>
  </section>

  <section>
    <h2>2. Scope &amp; Authorization</h2>
    <div class="panel">
      <strong>Scope:</strong> <code>{_esc(scope.get("name") or "unspecified")}</code> ·
      <strong>Authorized By:</strong> <code>{_esc(scope.get("authorized_by") or "unspecified")}</code> ·
      <strong>Autonomy:</strong> <code>{_esc(scope.get("autonomy") or "lab")}</code> ·
      <strong>Lab-Only:</strong> <code>{_esc(scope.get("lab_only", True))}</code> ·
      <strong>Max Risk:</strong> <code>{_esc(scope.get("max_risk") or "active_safe")}</code><br>
      <strong>Assets:</strong> <code>{_esc(", ".join(scope.get("assets") or []) or "none")}</code> ·
      <strong>IP Ranges:</strong> <code>{_esc(", ".join(scope.get("ip_ranges") or []) or "none")}</code> ·
      <strong>Hostnames:</strong> <code>{_esc(", ".join(scope.get("hostnames") or []) or "none")}</code> ·
      <strong>Excluded:</strong> <code>{_esc(", ".join(scope.get("excluded") or []) or "none")}</code>
    </div>
  </section>

  <section>
    <h2>3. Methodology &amp; Steps Executed</h2>
    <div class="panel">
      <table>
        <thead><tr><th>Step</th><th>Agent</th><th>Tool</th><th>Target</th><th>State</th><th>Verification</th><th>Summary</th></tr></thead>
        <tbody>{"".join(step_rows) if step_rows else '<tr><td colspan="7" class="muted">No steps recorded.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>4. Confirmed Findings (Evidence-Backed)</h2>
    {render_finding_cards(confirmed, "confirmed", "CONFIRMED")}
  </section>

  <section>
    <h2>5. Hypotheses &amp; Unverified Leads</h2>
    {render_finding_cards(hypotheses, "hypothesis", "HYPOTHESIS")}
  </section>

  <section>
    <h2>6. False-Positive &amp; Verification Notes</h2>
    <div class="panel">
      <p>{_esc(report.get("false_positive_notes"))}</p>
      {fp_items}
    </div>
  </section>

  <section>
    <h2>7. Remediation Roadmap</h2>
    <div class="panel"><ul>{roadmap_items}</ul></div>
  </section>
</div>
</body>
</html>
"""
