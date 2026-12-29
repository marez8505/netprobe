"""
test_terminal_sanitize.py - Regression tests for terminal escape injection

Covers:
  - ANSI CSI sequences are removed
  - OSC strings (including BEL/ST terminators) are removed
  - DCS strings (including ST terminators) are removed
  - Unicode format characters (e.g. zero-width joiner) are removed
  - Printable text, tabs, newlines, and carriage returns are preserved
  - Non-string values pass through unchanged
  - print_finding sanitizes attacker-controlled text
"""

import contextlib
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netprobe.utils import sanitize_terminal


class TerminalSanitizeTests(unittest.TestCase):
    def test_strips_csi_sequences(self):
        self.assertEqual(sanitize_terminal("evil\x1b[31mRED\x1b[0m"), "evilRED")

    def test_strips_osc_strings(self):
        self.assertEqual(sanitize_terminal("osc\x1b]0;title\x07end"), "oscend")

    def test_strips_dcs_strings(self):
        self.assertEqual(sanitize_terminal("dcs\x1bP1;2q\x1b\\end"), "dcsend")

    def test_removes_unicode_format_characters(self):
        self.assertEqual(sanitize_terminal("zero\u200bwidth"), "zerowidth")

    def test_preserves_printable_text_and_whitespace(self):
        self.assertEqual(
            sanitize_terminal("tab\tkeep\nlf\rreturn"),
            "tab\tkeep\nlf\rreturn",
        )

    def test_passes_non_strings_through(self):
        self.assertIsNone(sanitize_terminal(None))
        self.assertEqual(sanitize_terminal(42), 42)


class PrintFindingSanitizeTests(unittest.TestCase):
    def test_print_finding_does_not_emit_payload_escapes(self):
        from netprobe.main import print_finding

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            print_finding("HIGH", "evil\x1b[31mx\x1b[0mRED")
        output = buffer.getvalue()
        self.assertNotIn("\x1b[31m", output)
        self.assertNotIn("\x1b[0m", output)
        self.assertIn("evilxRED", output)


if __name__ == "__main__":
    unittest.main()