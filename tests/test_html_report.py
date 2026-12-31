import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
SCAN_SCRIPT = os.path.join(SCRIPTS_DIR, "scan_repo.py")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import graph
import html_report


class TestHtmlReport(unittest.TestCase):
    def _sample_findings(self):
        return [
            {
                "rule": "kex-ecdh",
                "category": "key-exchange",
                "severity": "HIGH",
                "confidence": "high",
                "path_type": "infra",
                "config_source": "hardcoded",
                "file": "nginx.conf",
                "line": 2,
                "lines": [2, 5],
                "count": 2,
                "snippet": "ssl_ecdh_curve X25519;",
                "note": "Classical key agreement.",
            },
            {
                "rule": "rsa-keygen",
                "category": "key-generation",
                "severity": "MEDIUM",
                "confidence": "high",
                "path_type": "src",
                "config_source": "hardcoded",
                "file": "app.go",
                "line": 3,
                "lines": [3],
                "count": 1,
                "snippet": "rsa.GenerateKey(rand.Reader, 2048)",
                "note": "RSA key generation.",
            },
            {
                "rule": "jwt-sig",
                "category": "signature",
                "severity": "MEDIUM",
                "confidence": "high",
                "path_type": "src",
                "config_source": "hardcoded",
                "file": "jwt.js",
                "line": 1,
                "lines": [1],
                "count": 1,
                "snippet": "jwt.sign(p, k, { algorithm: 'RS256' });",
                "note": "JWT signature algorithm.",
            },
            {
                "rule": "pqc-present",
                "category": "pqc-present",
                "severity": "INFO",
                "confidence": "medium",
                "path_type": "src",
                "config_source": "hardcoded",
                "file": "pq.go",
                "line": 10,
                "lines": [10],
                "count": 1,
                "snippet": "crypto/mlkem",
                "note": "Post-quantum crypto already referenced here.",
            },
        ]

    def test_html_structure_csp_and_no_external_assets_or_scripts(self):
        findings = self._sample_findings()
        out = html_report.render_html(
            findings,
            files_scanned=4,
            repo_name="demo-repo",
            skill_version="1.1.0",
        )
        self.assertTrue(out.startswith("<!DOCTYPE html>\n"))
        self.assertIn('<html lang="en">', out)
        self.assertIn("</html>", out)
        self.assertIn(
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\';">',
            out,
        )
        self.assertNotIn("<script", out.lower())
        self.assertNotIn("javascript:", out.lower())
        self.assertIsNone(re.search(r"<[^>]+(?:src|href)\s*=", out, re.IGNORECASE))
        self.assertIsNone(re.search(r"<[^>]*\s+on[a-z]+\s*=", out, re.IGNORECASE))
        for banned in ("quantum-safe", "quantum-proof", "clearly better", "unhackable"):
            self.assertNotIn(banned, out.lower())
        self.assertIn("Heuristic scan disclaimer:", out)
        self.assertIn("demo-repo", out)
        self.assertIn("1.1.0", out)

    def test_bucket_grouping_reuses_graph_score_finding(self):
        findings = self._sample_findings()
        expected_buckets = {}
        for f in findings:
            expected_buckets.setdefault(graph.score_finding(f)["bucket"], []).append(f["rule"])
        out = html_report.render_html(findings, files_scanned=4, repo_name="bucket-test")
        for bucket, rules in expected_buckets.items():
            slug = bucket.lower().replace(" ", "-")
            m = re.search(rf'<section class="panel" id="bucket-{slug}">(.*?)</section>', out, re.DOTALL)
            self.assertIsNotNone(m, f"Missing section for bucket {bucket}")
            section = m.group(1)
            for rid in rules:
                self.assertIn(f"<code>{rid}</code>", section)

    def test_empty_findings_and_optional_sections(self):
        out = html_report.render_html(
            [],
            files_scanned=0,
            repo_name="empty-repo",
            pqcignore_hits=[("legacy/<x>.py", "legacy/*.py", 'reason with "quotes" & <tag>')],
            is_repo_local=True,
            long_line_skips=["big/<line>.js"],
            max_line_len=2000,
            skipped_counts={"symlink": 2, "oversized": 1},
        )
        self.assertIn("No HIGH or MEDIUM patterns were flagged", out)
        self.assertIn("No findings in this bucket.", out)
        self.assertIn("Suppressed by .pqcignore (repo-local ignore file applied)", out)
        self.assertIn("legacy/*.py", out)
        self.assertIn("reason with &quot;quotes&quot; &amp; &lt;tag&gt;", out)
        self.assertIn("Skipped long lines (&gt; 2000 chars)", out)
        self.assertIn("big/&lt;line&gt;.js", out)
        self.assertIn("Not checked (skipped inputs)", out)
        self.assertIn("symlink", out)
        self.assertIn("oversized", out)

    def test_xss_payloads_escaped_in_all_dynamic_fields(self):
        payload = '<script>alert(1)</script>" onmouseover="alert(2)\' onerror=\'alert(3)'
        bad_finding = {
            "rule": f"rule-{payload}",
            "category": f"cat-{payload}",
            "severity": "HIGH",
            "confidence": "high",
            "path_type": "src",
            "config_source": "hardcoded",
            "file": f"dir/{payload}.py",
            "line": 1,
            "lines": [1],
            "count": 1,
            "snippet": f"x = {payload}",
            "note": f"note {payload}",
        }
        out = html_report.render_html(
            [bad_finding],
            files_scanned=1,
            repo_name=f"repo-{payload}",
            skill_version=f"v-{payload}",
            pqcignore_hits=[("a.py", f"pat-{payload}", f"why-{payload}")],
            is_repo_local=True,
            long_line_skips=[f"long-{payload}.js"],
            skipped_counts={f"skip-{payload}": 1},
        )
        self.assertNotIn("<script>", out)
        self.assertNotIn("</script>", out)
        self.assertNotIn('onmouseover="alert', out)
        self.assertNotIn("onerror='alert", out)
        self.assertIsNone(re.search(r"<[^>]*\s+on[a-z]+\s*=", out, re.IGNORECASE))
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", out)
        self.assertIn("&quot; onmouseover=&quot;alert(2)", out)
        self.assertIn("&#x27; onerror=&#x27;alert(3)", out)


class TestHtmlReportCLI(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, SCAN_SCRIPT] + list(args),
            check=False, capture_output=True, text=True, timeout=30,
        )

    def test_html_stdout_mode_and_fail_on(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_protocols TLSv1.2;\n")
            r = self._run(d, "--html")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(r.stdout.startswith("<!DOCTYPE html>\n"))
            self.assertIn("default-src 'none'; style-src 'unsafe-inline';", r.stdout)
            self.assertIn("tls-protocols", r.stdout)
            self.assertNotIn("<script", r.stdout.lower())

            r_fail = self._run(d, "--html", "--fail-on", "HIGH")
            self.assertEqual(r_fail.returncode, 1)
            self.assertTrue(r_fail.stdout.startswith("<!DOCTYPE html>\n"))

    def test_html_mutually_exclusive_with_other_stdout_modes(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")
            for other in ("--json", "--full", "--sarif", "--cbom", "--graph"):
                r = self._run(d, "--html", other)
                self.assertEqual(r.returncode, 2, f"Expected exit 2 for --html {other}")
                self.assertIn("not allowed with argument", r.stderr)

    def test_html_out_combines_with_other_out_flags(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir = os.path.join(d, "repo")
            out_dir = os.path.join(d, "out")
            os.makedirs(repo_dir)
            with open(os.path.join(repo_dir, "a.conf"), "w", encoding="utf-8") as fh:
                fh.write("ssl_protocols TLSv1.2;\n")
            with open(os.path.join(repo_dir, "jwt.js"), "w", encoding="utf-8") as fh:
                fh.write("jwt.sign(p, k, { algorithm: 'RS256' });\n")

            html_path = os.path.join(out_dir, "report.html")
            json_path = os.path.join(out_dir, "report.json")
            sarif_path = os.path.join(out_dir, "report.sarif")
            r = self._run(repo_dir, "--html-out", html_path, "--json-out", json_path, "--sarif-out", sarif_path)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("# PQC readiness scan", r.stdout)

            with open(html_path, encoding="utf-8") as fh:
                html_txt = fh.read()
            self.assertTrue(html_txt.startswith("<!DOCTYPE html>\n"))
            self.assertIn("tls-protocols", html_txt)
            self.assertIn("jwt-sig", html_txt)

            with open(json_path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["files_scanned"], 2)

            with open(sarif_path, encoding="utf-8") as fh:
                sarif = json.load(fh)
            self.assertEqual(sarif["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
