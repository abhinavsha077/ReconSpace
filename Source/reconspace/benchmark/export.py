from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

from .models import BenchmarkReport


def sanitize_csv_cell(val: Any) -> str:
    """Neutralize formula injection prefixes in CSV fields."""
    s = str(val) if val is not None else ""
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def redact_context(ctx: dict[str, Any]) -> dict[str, Any]:
    """Redact sensitive user identifiers from context."""
    res = dict(ctx)
    for k in ("username", "user_sid", "hostname", "computer_name"):
        if k in res:
            res[k] = "[REDACTED]"
    return res


def export_report_json(report: BenchmarkReport, redact: bool = True) -> str:
    """Export benchmark report to validated JSON."""
    data = report.to_dict()
    if redact:
        data["context"] = redact_context(data.get("context", {}))
    return json.dumps(data, indent=2, ensure_ascii=False)


def export_findings_csv(report: BenchmarkReport, redact: bool = True) -> str:
    """Export findings table to RFC 4180 compliant CSV."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")

    # Header
    writer.writerow([
        "Profile ID",
        "Rule ID",
        "Requirement ID",
        "Title",
        "Category",
        "Severity",
        "Status",
        "Provenance",
        "Semantic State",
        "Observed",
        "Expected",
        "Weight",
        "Reason Code",
        "Requires Elevation",
    ])

    for a in report.assessments:
        writer.writerow([
            sanitize_csv_cell(a.profile_id),
            sanitize_csv_cell(a.rule_id),
            sanitize_csv_cell(a.requirement_id),
            sanitize_csv_cell(a.title),
            sanitize_csv_cell(a.category),
            sanitize_csv_cell(a.severity),
            sanitize_csv_cell(a.status.value),
            sanitize_csv_cell(a.provenance.value),
            sanitize_csv_cell(a.semantic_state.value if a.semantic_state else ""),
            sanitize_csv_cell(a.observed),
            sanitize_csv_cell(a.expected),
            sanitize_csv_cell(a.weight),
            sanitize_csv_cell(a.reason_code),
            sanitize_csv_cell("Yes" if a.requires_elevation else "No"),
        ])

    return output.getvalue()


def export_report_html(report: BenchmarkReport, redact: bool = True) -> str:
    """Generate a clean, print-friendly, self-contained HTML audit report."""
    score = report.scores
    comp_pct = f"{score.compliance_pct}%" if score.compliance_pct is not None else "N/A"
    cov_pct = f"{score.coverage_pct}%" if score.coverage_pct is not None else "N/A"
    grade = score.grade

    rows_html = []
    for a in report.assessments:
        status_color = "#10b981" if a.status.value == "PASS" else ("#ef4444" if a.status.value == "FAIL" else "#f59e0b")
        rows_html.append(f"""
        <tr>
          <td><span style="display:inline-block;padding:2px 8px;border-radius:4px;background:{status_color};color:#fff;font-weight:600;font-size:12px;">{a.status.value}</span></td>
          <td><strong>{a.title}</strong><br><small style="color:#64748b;">{a.rule_id} &middot; {a.category}</small></td>
          <td><span style="text-transform:uppercase;font-size:11px;font-weight:bold;color:#475569;">{a.severity}</span></td>
          <td><code>{str(a.observed)[:60]}</code></td>
          <td><code>{str(a.expected)[:60]}</code></td>
          <td><small>{a.provenance.value}</small></td>
        </tr>
        """)

    table_rows = "".join(rows_html)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconSpace Windows Benchmark Report - {report.report_id}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; }}
  .container {{ max-width: 1200px; margin: 0 auto; background: #ffffff; border-radius: 8px; padding: 32px; box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1); }}
  h1 {{ margin: 0 0 8px 0; font-size: 24px; color: #0f172a; }}
  .subtitle {{ color: #64748b; font-size: 14px; margin-bottom: 24px; }}
  .hero {{ display: flex; gap: 24px; background: #0f172a; color: #fff; padding: 24px; border-radius: 8px; margin-bottom: 24px; }}
  .hero-card {{ flex: 1; text-align: center; border-right: 1px solid #334155; }}
  .hero-card:last-child {{ border-right: none; }}
  .hero-val {{ font-size: 32px; font-weight: bold; color: #38bdf8; }}
  .hero-lbl {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #e2e8f0; }}
  th {{ background: #f1f5f9; color: #475569; font-weight: 600; }}
  code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
  .footer {{ margin-top: 32px; font-size: 12px; color: #94a3b8; text-align: center; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .container {{ box-shadow: none; }} }}
</style>
</head>
<body>
<div class="container">
  <h1>Windows Audit & Benchmark Inspection Report</h1>
  <div class="subtitle">Generated by ReconSpace &middot; Mode: <strong>{report.mode.title()}</strong> &middot; Profiles: <strong>{', '.join(report.profiles)}</strong> &middot; Time: {report.created_at}</div>

  <div class="hero">
    <div class="hero-card">
      <div class="hero-val">{comp_pct}</div>
      <div class="hero-lbl">Compliance Score</div>
    </div>
    <div class="hero-card">
      <div class="hero-val">{grade}</div>
      <div class="hero-lbl">Posture Grade</div>
    </div>
    <div class="hero-card">
      <div class="hero-val">{cov_pct}</div>
      <div class="hero-lbl">Evaluation Coverage</div>
    </div>
    <div class="hero-card">
      <div class="hero-val">{score.counts.get("pass", 0)} / {score.counts.get("fail", 0)}</div>
      <div class="hero-lbl">Passed / Failed Checks</div>
    </div>
  </div>

  <h2>Audit Findings ({len(report.assessments)})</h2>
  <table>
    <thead>
      <tr>
        <th style="width: 100px;">Status</th>
        <th>Rule & Category</th>
        <th style="width: 80px;">Severity</th>
        <th>Observed</th>
        <th>Expected</th>
        <th style="width: 130px;">Provenance</th>
      </tr>
    </thead>
    <tbody>
      {table_rows}
    </tbody>
  </table>

  <div class="footer">
    ReconSpace Windows PC Audit & Benchmark Engine &middot; Catalog Hash: <code>{report.catalog_hash[:16]}</code>
  </div>
</div>
</body>
</html>"""
