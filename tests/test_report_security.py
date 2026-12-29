"""
test_report_security.py - Regression tests for untrusted-value escaping in HTML reports

Covers:
  - Jinja2 report rendering escapes malicious DNS domains and evidence text
  - The no-Jinja fallback escapes threat entry values
  - Both install paths require Jinja2 >= 3.1.6 (patched release)
"""

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netprobe.report_generator import ReportGenerator
from netprobe.threat_scorer import ThreatReport, ThreatEntry

PAYLOAD = "<script>alert('xss')</script>"


class ReportEscapingTests(unittest.TestCase):
    def _render(self, report, use_jinja=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        gen = ReportGenerator()
        if not use_jinja:
            gen._env = None
        path = gen.generate_html(report, output_dir=tmp.name)
        with open(path, encoding="utf-8") as f:
            return f.read()

    def test_jinja_report_escapes_malicious_dns_domain(self):
        report = ThreatReport(top_dns_findings=[{
            "domain": PAYLOAD + ".com",
            "type": "tunneling",
            "severity": "HIGH",
            "score": 90.0,
            "evidence": ["High query volume: 60 queries to " + PAYLOAD + ".com"],
            "src_ip": "10.0.0.5",
            "dst_ip": "8.8.8.8",
            "packet_count": 60,
            "estimated_bytes": "1 KB",
        }])
        html = self._render(report)
        self.assertNotIn(PAYLOAD, html)
        self.assertIn("&lt;script&gt;", html)

    def test_fallback_escapes_threat_entry_values(self):
        report = ThreatReport(threat_entries=[ThreatEntry(
            ip_or_key=PAYLOAD,
            threat_score=90.0,
            severity="HIGH",
            categories={"C2"},
            evidence_summary=["x"],
        )])
        html = self._render(report, use_jinja=False)
        self.assertNotIn(PAYLOAD, html)
        self.assertIn("&lt;script&gt;", html)


class Jinja2DependencyPolicyTests(unittest.TestCase):
    def _floor(self, path):
        text = Path(path).read_text(encoding="utf-8")
        match = re.search(
            r"jinja2\s*(>=|==|~=|>|<)?\s*([0-9]+\.[0-9]+\.[0-9]+)",
            text, re.IGNORECASE,
        )
        self.assertIsNotNone(match, f"no Jinja2 version specifier in {path}")
        return tuple(int(part) for part in match.group(2).split("."))

    def test_requirements_requires_patched_jinja2(self):
        self.assertGreaterEqual(
            self._floor(os.path.join(os.path.dirname(__file__), "..", "requirements.txt")),
            (3, 1, 6),
        )

    def test_setup_requires_patched_jinja2(self):
        self.assertGreaterEqual(
            self._floor(os.path.join(os.path.dirname(__file__), "..", "setup.py")),
            (3, 1, 6),
        )


if __name__ == "__main__":
    unittest.main()