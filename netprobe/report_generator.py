"""
report_generator.py - Forensic Network Analysis Report Generator

Generates professional analysis reports in two formats:
  1. HTML: Dark-themed, styled report for human review (uses Jinja2)
  2. JSON: Machine-readable structured output for SIEM ingestion

The HTML report includes:
  - Executive summary with overall risk level
  - Network topology overview (unique IPs, connections, protocols)
  - Threat findings table with severity color coding
  - DNS analysis section (tunneling, DGA, exfiltration)
  - Beacon analysis with timing statistics
  - Port scan findings
  - Data exfiltration findings
  - Protocol anomaly section
  - Top talkers and connection statistics
"""

import html
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    from jinja2 import Environment, BaseLoader, select_autoescape
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False

from .threat_scorer import ThreatReport
from .utils import (
    format_bytes, format_duration, format_timestamp,
    score_to_severity, SEVERITY_COLORS, get_service_name
)


# ─── HTML Template ────────────────────────────────────────────────────────────

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetProbe Analysis Report — {{ report_time }}</title>
<style>
  :root {
    --bg-primary: #0d1117;
    --bg-secondary: #161b22;
    --bg-tertiary: #21262d;
    --border: #30363d;
    --text-primary: #e6edf3;
    --text-secondary: #8b949e;
    --accent-blue: #58a6ff;
    --accent-green: #3fb950;
    --sev-critical: #ff3b3b;
    --sev-high: #ff8c00;
    --sev-medium: #ffd700;
    --sev-low: #00c0ff;
    --sev-info: #8b949e;
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg-primary);
         color: var(--text-primary); line-height: 1.6; }
  .header { background: var(--bg-secondary); border-bottom: 1px solid var(--border);
            padding: 24px 40px; display: flex; align-items: center; gap: 16px; }
  .logo { font-size: 24px; font-weight: 700; color: var(--accent-blue); letter-spacing: -0.5px; }
  .logo span { color: var(--text-secondary); font-weight: 400; font-size: 14px;
               display: block; margin-top: 2px; }
  .header-meta { margin-left: auto; text-align: right; font-size: 13px; color: var(--text-secondary); }
  .container { max-width: 1400px; margin: 0 auto; padding: 32px 40px; }
  .risk-banner { border-radius: 8px; padding: 20px 24px; margin-bottom: 28px;
                 border: 1px solid; display: flex; align-items: center; gap: 16px; }
  .risk-banner.CRITICAL { border-color: var(--sev-critical); background: rgba(255,59,59,0.08); }
  .risk-banner.HIGH { border-color: var(--sev-high); background: rgba(255,140,0,0.08); }
  .risk-banner.MEDIUM { border-color: var(--sev-medium); background: rgba(255,215,0,0.08); }
  .risk-banner.LOW { border-color: var(--sev-low); background: rgba(0,192,255,0.08); }
  .risk-banner.CLEAN { border-color: var(--accent-green); background: rgba(63,185,80,0.08); }
  .risk-label { font-size: 28px; font-weight: 700; }
  .risk-label.CRITICAL { color: var(--sev-critical); }
  .risk-label.HIGH { color: var(--sev-high); }
  .risk-label.MEDIUM { color: var(--sev-medium); }
  .risk-label.LOW { color: var(--sev-low); }
  .risk-label.CLEAN { color: var(--accent-green); }
  .risk-desc { color: var(--text-secondary); font-size: 14px; }
  .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
                gap: 16px; margin-bottom: 28px; }
  .stat-card { background: var(--bg-secondary); border: 1px solid var(--border);
               border-radius: 8px; padding: 16px 20px; }
  .stat-value { font-size: 28px; font-weight: 700; color: var(--accent-blue); }
  .stat-label { font-size: 12px; color: var(--text-secondary); margin-top: 4px;
                text-transform: uppercase; letter-spacing: 0.5px; }
  .section { margin-bottom: 32px; }
  .section-title { font-size: 16px; font-weight: 600; color: var(--text-primary);
                   border-bottom: 1px solid var(--border); padding-bottom: 12px;
                   margin-bottom: 16px; display: flex; align-items: center; gap: 10px; }
  .section-title::before { content: ''; width: 3px; height: 18px;
                            background: var(--accent-blue); border-radius: 2px; }
  .card { background: var(--bg-secondary); border: 1px solid var(--border);
          border-radius: 8px; overflow: hidden; }
  .table-wrapper { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { background: var(--bg-tertiary); color: var(--text-secondary); font-weight: 600;
       padding: 10px 14px; text-align: left; font-size: 11px; text-transform: uppercase;
       letter-spacing: 0.5px; border-bottom: 1px solid var(--border); }
  td { padding: 10px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: rgba(255,255,255,0.02); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px;
           font-weight: 600; letter-spacing: 0.5px; }
  .badge-CRITICAL { background: rgba(255,59,59,0.15); color: var(--sev-critical); border: 1px solid rgba(255,59,59,0.3); }
  .badge-HIGH { background: rgba(255,140,0,0.15); color: var(--sev-high); border: 1px solid rgba(255,140,0,0.3); }
  .badge-MEDIUM { background: rgba(255,215,0,0.15); color: var(--sev-medium); border: 1px solid rgba(255,215,0,0.3); }
  .badge-LOW { background: rgba(0,192,255,0.15); color: var(--sev-low); border: 1px solid rgba(0,192,255,0.3); }
  .badge-INFO { background: rgba(139,148,158,0.15); color: var(--sev-info); border: 1px solid rgba(139,148,158,0.3); }
  .score-bar-wrap { display: flex; align-items: center; gap: 8px; }
  .score-bar { height: 6px; border-radius: 3px; background: var(--bg-tertiary); width: 100px; }
  .score-fill { height: 100%; border-radius: 3px; }
  .evidence-list { list-style: none; font-size: 12px; color: var(--text-secondary); }
  .evidence-list li::before { content: '→ '; color: var(--accent-blue); }
  .evidence-list li { padding: 2px 0; }
  .proto-bar { display: flex; height: 24px; border-radius: 6px; overflow: hidden;
               gap: 1px; margin-bottom: 8px; }
  .proto-seg { display: flex; align-items: center; justify-content: center;
               font-size: 10px; font-weight: 600; color: white; min-width: 30px; }
  .footer { text-align: center; padding: 24px; color: var(--text-secondary); font-size: 12px;
            border-top: 1px solid var(--border); margin-top: 40px; }
  code { background: var(--bg-tertiary); padding: 1px 6px; border-radius: 3px;
         font-family: 'Consolas', 'Monaco', monospace; font-size: 12px; color: #79c0ff; }
  .empty-state { color: var(--text-secondary); font-size: 13px; padding: 20px;
                 text-align: center; font-style: italic; }
  .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  @media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } .container { padding: 16px; } }
</style>
</head>
<body>

<div class="header">
  <div>
    <div class="logo">NetProbe
      <span>Network Traffic Analysis &amp; Threat Detection</span>
    </div>
  </div>
  <div class="header-meta">
    <div>Analysis Report</div>
    <div>{{ report_time }}</div>
    {% if pcap_file %}<div>{{ pcap_file }}</div>{% endif %}
  </div>
</div>

<div class="container">

  <!-- Risk Banner -->
  <div class="risk-banner {{ overall_risk }}">
    <div>
      <div class="risk-label {{ overall_risk }}">{{ overall_risk }}</div>
      <div class="risk-desc">Overall Risk Level — {{ max_score | round(1) }}/100 threat score</div>
    </div>
    <div style="margin-left: auto; text-align: right;">
      <div style="font-size: 13px; color: var(--text-secondary);">
        {{ critical_count }} Critical &nbsp;|&nbsp;
        {{ high_count }} High &nbsp;|&nbsp;
        {{ medium_count }} Medium &nbsp;|&nbsp;
        {{ low_count }} Low
      </div>
    </div>
  </div>

  <!-- Stats Overview -->
  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-value">{{ total_packets | format_num }}</div>
      <div class="stat-label">Packets Analyzed</div>
    </div>
    <div class="stat-card">
      <div class="stat-value">{{ unique_ips }}</div>
      <div class="stat-label">Unique IPs</div>
    </div>
    <div class="stat-card">
      <div class="stat-value">{{ total_sessions }}</div>
      <div class="stat-label">TCP Sessions</div>
    </div>
    <div class="stat-card">
      <div class="stat-value" style="color: var(--sev-critical);">{{ critical_count + high_count }}</div>
      <div class="stat-label">High-Priority Threats</div>
    </div>
    <div class="stat-card">
      <div class="stat-value">{{ dns_count }}</div>
      <div class="stat-label">DNS Queries</div>
    </div>
    <div class="stat-card">
      <div class="stat-value">{{ capture_duration }}</div>
      <div class="stat-label">Capture Duration</div>
    </div>
  </div>

  <!-- Protocol Distribution -->
  {% if show_protocol %}
  <div class="section">
    <div class="section-title">Protocol Distribution</div>
    <div class="card" style="padding: 20px;">
      <div class="proto-bar">
        <div class="proto-seg" style="background:#58a6ff; width:{{ tcp_pct }}%;">
          {% if tcp_pct > 8 %}TCP {{ tcp_pct|round(0)|int }}%{% endif %}
        </div>
        <div class="proto-seg" style="background:#3fb950; width:{{ udp_pct }}%;">
          {% if udp_pct > 8 %}UDP {{ udp_pct|round(0)|int }}%{% endif %}
        </div>
        <div class="proto-seg" style="background:#f78166; width:{{ icmp_pct }}%;">
          {% if icmp_pct > 5 %}ICMP {{ icmp_pct|round(0)|int }}%{% endif %}
        </div>
        <div class="proto-seg" style="background:#8b949e; flex:1;">Other</div>
      </div>
      <div style="font-size:12px; color:var(--text-secondary); display:flex; gap:16px; flex-wrap:wrap;">
        <span>■ TCP: {{ tcp_pct|round(1) }}%</span>
        <span>■ UDP: {{ udp_pct|round(1) }}%</span>
        <span>■ ICMP: {{ icmp_pct|round(1) }}%</span>
        <span>🔒 Encrypted: {{ encrypted_pct|round(1) }}%</span>
        <span>Top port: {{ top_port }}</span>
      </div>
    </div>
  </div>
  {% endif %}

  <!-- Threat Findings -->
  <div class="section">
    <div class="section-title">Threat Findings by Host</div>
    <div class="card table-wrapper">
      {% if threat_entries %}
      <table>
        <thead>
          <tr>
            <th>IP / Endpoint</th>
            <th>Score</th>
            <th>Severity</th>
            <th>Categories</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
        {% for entry in threat_entries %}
          <tr>
            <td><code>{{ entry.ip }}</code></td>
            <td>
              <div class="score-bar-wrap">
                <span style="font-weight:600; min-width:32px;">{{ entry.threat_score|round(0)|int }}</span>
                <div class="score-bar">
                  <div class="score-fill" style="width:{{ entry.threat_score }}%;
                       background:{% if entry.threat_score >= 80 %}var(--sev-critical)
                       {% elif entry.threat_score >= 60 %}var(--sev-high)
                       {% elif entry.threat_score >= 40 %}var(--sev-medium)
                       {% else %}var(--sev-low){% endif %};"></div>
                </div>
              </div>
            </td>
            <td><span class="badge badge-{{ entry.severity }}">{{ entry.severity }}</span></td>
            <td>{% for cat in entry.categories %}<span class="badge badge-INFO" style="margin:1px;">{{ cat }}</span>{% endfor %}</td>
            <td>
              <ul class="evidence-list">
                {% for ev in entry.evidence[:3] %}
                <li>{{ ev }}</li>
                {% endfor %}
              </ul>
            </td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
      {% else %}
      <div class="empty-state">No significant threats detected in this capture.</div>
      {% endif %}
    </div>
  </div>

  <!-- C2 Beacons -->
  {% if top_c2_beacons %}
  <div class="section">
    <div class="section-title">C2 Beacon Detection</div>
    <div class="card table-wrapper">
      <table>
        <thead>
          <tr><th>Source IP</th><th>Destination</th><th>Period</th><th>Jitter (CV)</th><th>Connections</th><th>Score</th><th>Evidence</th></tr>
        </thead>
        <tbody>
        {% for b in top_c2_beacons %}
          <tr>
            <td><code>{{ b.src_ip }}</code></td>
            <td><code>{{ b.dst_ip }}:{{ b.dst_port }}</code><br>
                <span style="font-size:11px;color:var(--text-secondary);">{{ b.service }}</span></td>
            <td>{{ b.timing.formatted_period }}</td>
            <td style="color:{% if b.timing.cv_interval < 0.1 %}var(--sev-critical){% else %}var(--sev-medium){% endif %};">
                {{ b.timing.cv_interval }}</td>
            <td>{{ b.connection_count }}</td>
            <td><span class="badge badge-{{ b.severity }}">{{ b.beacon_score }}</span></td>
            <td><ul class="evidence-list">{% for e in b.evidence[:2] %}<li>{{ e }}</li>{% endfor %}</ul></td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- DNS Analysis -->
  {% if top_dns_findings %}
  <div class="section">
    <div class="section-title">DNS Threat Findings</div>
    <div class="card table-wrapper">
      <table>
        <thead>
          <tr><th>Domain</th><th>Type</th><th>Severity</th><th>Score</th><th>Packets</th><th>Evidence</th></tr>
        </thead>
        <tbody>
        {% for f in top_dns_findings %}
          <tr>
            <td><code>{{ f.domain }}</code></td>
            <td><span class="badge badge-INFO">{{ f.type }}</span></td>
            <td><span class="badge badge-{{ f.severity }}">{{ f.severity }}</span></td>
            <td>{{ f.score|round(0)|int }}</td>
            <td>{{ f.packet_count }}</td>
            <td><ul class="evidence-list">{% for e in f.evidence[:2] %}<li>{{ e }}</li>{% endfor %}</ul></td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- Exfiltration Findings -->
  {% if top_exfil_events %}
  <div class="section">
    <div class="section-title">Data Exfiltration Findings</div>
    <div class="card table-wrapper">
      <table>
        <thead>
          <tr><th>Source IP</th><th>Destination</th><th>Type</th><th>Bytes Out</th><th>Upload Ratio</th><th>Severity</th></tr>
        </thead>
        <tbody>
        {% for e in top_exfil_events %}
          <tr>
            <td><code>{{ e.src_ip }}</code></td>
            <td><code>{{ e.dst_ip }}:{{ e.dst_port }}</code></td>
            <td><span class="badge badge-INFO">{{ e.type }}</span></td>
            <td style="color:var(--sev-high);">{{ e.bytes_out }}</td>
            <td>{{ e.upload_ratio }}</td>
            <td><span class="badge badge-{{ e.severity }}">{{ e.severity }}</span></td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- Scan Findings -->
  {% if top_scan_events %}
  <div class="section">
    <div class="section-title">Network Reconnaissance Findings</div>
    <div class="card table-wrapper">
      <table>
        <thead>
          <tr><th>Scanner IP</th><th>Scan Type</th><th>Ports Hit</th><th>IPs Hit</th><th>Pattern</th><th>Score</th></tr>
        </thead>
        <tbody>
        {% for s in top_scan_events %}
          <tr>
            <td><code>{{ s.scanner_ip }}</code></td>
            <td><span class="badge badge-HIGH">{{ s.scan_type }}</span></td>
            <td>{{ s.unique_ports_hit }}</td>
            <td>{{ s.unique_ips_hit }}</td>
            <td>{{ s.scan_pattern }}</td>
            <td><span class="badge badge-{{ s.severity }}">{{ s.score|round(0)|int }}</span></td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- Protocol Anomalies -->
  {% if protocol_anomalies %}
  <div class="section">
    <div class="section-title">Protocol Anomalies</div>
    <div class="card table-wrapper">
      <table>
        <thead>
          <tr><th>Anomaly Type</th><th>Description</th><th>Packets</th><th>Severity</th></tr>
        </thead>
        <tbody>
        {% for a in protocol_anomalies %}
          <tr>
            <td><code>{{ a.type }}</code></td>
            <td>{{ a.description }}</td>
            <td>{{ a.packet_count }}</td>
            <td><span class="badge badge-{{ a.severity }}">{{ a.severity }}</span></td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

</div>

<div class="footer">
  NetProbe v1.0 · Generated {{ report_time }} ·
  <a href="https://github.com/marez8505/NetProbe" style="color:var(--accent-blue);">github.com/marez8505/NetProbe</a>
</div>

</body>
</html>"""


# ─── Report Generator ─────────────────────────────────────────────────────────

class ReportGenerator:
    """
    Generates HTML and JSON forensic network analysis reports.

    Usage:
        gen = ReportGenerator()
        gen.generate_html(report, output_dir="./reports/", pcap_file="capture.pcap")
        gen.generate_json(report, output_dir="./reports/")
    """

    def __init__(self):
        if JINJA2_AVAILABLE:
            self._env = Environment(loader=BaseLoader(), autoescape=True)
            self._env.filters["format_num"] = lambda n: f"{n:,}"
        else:
            self._env = None

    def generate_html(
        self,
        report: ThreatReport,
        output_dir: str = ".",
        pcap_file: str = "",
        filename: str = "netprobe_report.html",
    ) -> str:
        """
        Generate an HTML report from a ThreatReport.

        Args:
            report: The ThreatReport to render.
            output_dir: Directory to write the report.
            pcap_file: Optional PCAP filename to display in report header.
            filename: Output filename.

        Returns:
            Path to the generated HTML file.
        """
        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, filename)

        report_time = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

        # Collect template context
        ctx = self._build_context(report, report_time, pcap_file)

        if JINJA2_AVAILABLE and self._env:
            tmpl = self._env.from_string(HTML_TEMPLATE)
            html = tmpl.render(**ctx)
        else:
            # Fallback: basic HTML without Jinja2
            html = self._render_fallback(ctx)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return output_path

    def generate_json(
        self,
        report: ThreatReport,
        output_dir: str = ".",
        filename: str = "netprobe_report.json",
        indent: int = 2,
    ) -> str:
        """
        Generate a JSON report from a ThreatReport.

        Args:
            report: The ThreatReport to serialize.
            output_dir: Directory to write the report.
            filename: Output filename.
            indent: JSON indentation level.

        Returns:
            Path to the generated JSON file.
        """
        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, filename)

        data = report.to_dict()

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=indent, default=str)

        return output_path

    def _build_context(
        self, report: ThreatReport, report_time: str, pcap_file: str
    ) -> dict:
        """Build template rendering context from report."""
        # Compute unique IPs across all threat entries
        unique_ips = len(report.threat_entries)
        total_sessions = 0
        if report.connection_result:
            total_sessions = report.connection_result.total_sessions

        # DNS packet count
        dns_count = 0
        if report.dns_result:
            dns_count = report.dns_result.total_dns_packets

        # Protocol stats
        show_protocol = False
        tcp_pct = udp_pct = icmp_pct = encrypted_pct = 0.0
        top_port = "N/A"
        if report.protocol_result and report.protocol_result.total_packets > 0:
            show_protocol = True
            pr = report.protocol_result
            tcp_pct = pr.tcp_percentage
            udp_pct = pr.udp_percentage
            icmp_pct = pr.icmp_percentage
            encrypted_pct = pr.encrypted_percentage
            if pr.top_dst_ports:
                top_port_num = pr.top_dst_ports[0][0]
                top_port = f"{top_port_num}/{get_service_name(top_port_num)}"

        return {
            "report_time": report_time,
            "pcap_file": pcap_file,
            "overall_risk": report.overall_risk,
            "max_score": report.max_score,
            "critical_count": report.critical_count,
            "high_count": report.high_count,
            "medium_count": report.medium_count,
            "low_count": report.low_count,
            "total_packets": report.total_packets,
            "unique_ips": unique_ips,
            "total_sessions": total_sessions,
            "dns_count": dns_count,
            "capture_duration": format_duration(report.capture_duration),
            "show_protocol": show_protocol,
            "tcp_pct": tcp_pct,
            "udp_pct": udp_pct,
            "icmp_pct": icmp_pct,
            "encrypted_pct": encrypted_pct,
            "top_port": top_port,
            "threat_entries": [e.to_dict() for e in report.threat_entries[:30]],
            "top_c2_beacons": report.top_c2_beacons[:5],
            "top_dns_findings": report.top_dns_findings[:10],
            "top_exfil_events": report.top_exfil_events[:5],
            "top_scan_events": report.top_scan_events[:5],
            "protocol_anomalies": report.protocol_anomalies[:10],
        }

    def _render_fallback(self, ctx: dict) -> str:
        """Generate basic HTML without Jinja2 (no template dependency)."""
        risk = ctx["overall_risk"]
        lines = [
            "<!DOCTYPE html><html><head><meta charset='UTF-8'>",
            "<title>NetProbe Report</title>",
            "<style>body{font-family:sans-serif;background:#0d1117;color:#e6edf3;}",
            "table{border-collapse:collapse;width:100%;}",
            "th,td{border:1px solid #30363d;padding:8px;text-align:left;}",
            "th{background:#161b22;}</style></head><body>",
            f"<h1>NetProbe Analysis Report</h1>",
            f"<p>Generated: {ctx['report_time']}</p>",
            f"<h2>Overall Risk: {risk}</h2>",
            f"<p>Total Packets: {ctx['total_packets']:,} | "
            f"Critical: {ctx['critical_count']} | High: {ctx['high_count']}</p>",
            "<h3>Threat Findings</h3>",
            "<table><tr><th>IP</th><th>Score</th><th>Severity</th><th>Categories</th></tr>",
        ]
        for entry in ctx.get("threat_entries", []):
            lines.append(
                f"<tr><td>{html.escape(str(entry['ip']))}</td>"
                f"<td>{html.escape(str(entry['threat_score']))}</td>"
                f"<td>{html.escape(str(entry['severity']))}</td>"
                f"<td>{html.escape(', '.join(entry['categories']))}</td></tr>"
            )
        lines += ["</table>", "</body></html>"]
        return "\n".join(lines)


def generate_report(
    report: ThreatReport,
    output_dir: str = ".",
    formats: list = None,
    pcap_file: str = "",
) -> dict:
    """
    Convenience function to generate reports in one or more formats.

    Args:
        report: The ThreatReport to render.
        output_dir: Output directory.
        formats: List of formats to generate ('html', 'json'). Defaults to both.
        pcap_file: PCAP filename for display.

    Returns:
        Dict mapping format name to output file path.
    """
    if formats is None:
        formats = ["html", "json"]

    gen = ReportGenerator()
    outputs = {}

    if "html" in formats:
        path = gen.generate_html(report, output_dir=output_dir, pcap_file=pcap_file)
        outputs["html"] = path

    if "json" in formats:
        path = gen.generate_json(report, output_dir=output_dir)
        outputs["json"] = path

    return outputs
