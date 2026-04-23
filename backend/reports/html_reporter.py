from __future__ import annotations

from pathlib import Path

from models import Finding, ScanSession


def generate_html_report(scan: ScanSession, findings: list[Finding], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    rows = "\n".join(
        [
            (
                "<tr>"
                f"<td>{finding.severity}</td>"
                f"<td>{finding.module}</td>"
                f"<td>{finding.title}</td>"
                f"<td>{finding.file_path or '-'}</td>"
                f"<td>{finding.line_number or '-'}</td>"
                f"<td>{finding.cwe_id or '-'}</td>"
                f"<td><pre>{(finding.code_snippet or '').replace('<', '&lt;').replace('>', '&gt;')}</pre></td>"
                "</tr>"
            )
            for finding in findings
        ]
    )

    html = f"""
<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\" />
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
  <title>VaultScan Report {scan.id}</title>
  <style>
    body {{ background:#0D1117; color:#E6EDF3; font-family:Inter,Arial,sans-serif; padding:20px; }}
    h1, h2 {{ margin:0 0 12px; }}
    .card {{ background:#161B22; border:1px solid #30363D; border-radius:12px; padding:16px; margin-bottom:16px; }}
    table {{ width:100%; border-collapse:collapse; }}
    th, td {{ border:1px solid #30363D; padding:8px; vertical-align:top; text-align:left; }}
    th {{ background:#21262D; }}
    pre {{ margin:0; white-space:pre-wrap; }}
  </style>
</head>
<body>
  <div class=\"card\">
    <h1>VaultScan Report</h1>
    <p><strong>Scan ID:</strong> {scan.id}</p>
    <p><strong>Status:</strong> {scan.status}</p>
    <p><strong>Path:</strong> {scan.codebase_path}</p>
    <p><strong>Findings:</strong> {scan.total_findings} (Critical: {scan.critical_count}, High: {scan.high_count})</p>
  </div>
  <div class=\"card\">
    <h2>Findings</h2>
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Module</th>
          <th>Title</th>
          <th>File</th>
          <th>Line</th>
          <th>CWE</th>
          <th>Code</th>
        </tr>
      </thead>
      <tbody>
        {rows}
      </tbody>
    </table>
  </div>
</body>
</html>
"""

    output_path.write_text(html, encoding="utf-8")
    return output_path
