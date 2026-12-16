import contextlib
import io
import json
import os
import unittest

import csp_policy_builder as cpb

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = cpb.main(list(args))
    return code, out.getvalue()


class CspBuilderTests(unittest.TestCase):
    def test_spa_preset_is_locked_down(self):
        policy = cpb.policy_string(cpb.build("spa")["directives"])
        self.assertIn("default-src 'self'", policy)
        self.assertIn("object-src 'none'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn("unsafe", policy)

    def test_new_directive_keeps_default_self(self):
        res = cpb.build("static-site", {"script": ["cdn.example.com"]})
        self.assertEqual(dict(res["directives"])["script-src"], ["'self'", "cdn.example.com"])
        self.assertEqual(res["warnings"], [])

    def test_unsafe_sources_skipped_unless_allowed(self):
        res = cpb.build("spa", {"script": ["*", "'unsafe-inline'", "http://cdn.example.org"]})
        self.assertEqual(dict(res["directives"])["script-src"], ["'self'"])
        self.assertEqual(len(res["warnings"]), 3)
        kept = cpb.build("spa", {"script": ["'unsafe-inline'"]}, allow_unsafe=True)
        self.assertIn("'unsafe-inline'", dict(kept["directives"])["script-src"])
        self.assertEqual(len(kept["warnings"]), 1)

    def test_invalid_sources_rejected(self):
        for bad in ("bad;host", "evil.com 'unsafe-eval'", "", "java script:"):
            with self.assertRaises(cpb.CspError):
                cpb.normalize_source(bad)
        self.assertEqual(cpb.normalize_source("self"), "'self'")

    def test_nonce_given_and_generated(self):
        res = cpb.build("spa", nonce="abcdefghijklmnop1234")
        script = dict(res["directives"])["script-src"]
        self.assertEqual(script[0], "'nonce-abcdefghijklmnop1234'")
        self.assertIn("'strict-dynamic'", script)
        with self.assertRaises(cpb.CspError):
            cpb.build("spa", nonce="short")
        code, out = run("--nonce", "--quiet")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"'nonce-[A-Za-z0-9_-]{24}'")

    def test_output_formats(self):
        res = cpb.build("strict", report_uri="https://example.com/r", report_to="csp")
        nginx, _, _ = cpb.render(res, "nginx", report_uri="https://example.com/r", report_to="csp")
        self.assertTrue(nginx[0].startswith('add_header Content-Security-Policy "default-src'))
        self.assertIn('csp="https://example.com/r"', nginx[1])
        apache, _, _ = cpb.render(res, "apache", report_only=True)
        self.assertTrue(apache[0].startswith("Header always set Content-Security-Policy-Report-Only"))
        meta, notes, emitted = cpb.render(res, "meta")
        self.assertNotIn("frame-ancestors", meta[0])
        self.assertNotIn("report-uri", emitted)
        self.assertTrue(any("meta" in n for n in notes))

    def test_example_configs_and_exit_codes(self):
        code, out = run("--config", os.path.join(EX, "marketing-site.json"), "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertIn("fonts.gstatic.com", data["policy"])
        self.assertEqual(data["warnings"], [])
        code, out = run("--config", os.path.join(EX, "risky-request.json"))
        self.assertEqual(code, 1)
        self.assertIn("[WARN] skipped *", out)
        self.assertEqual(run("--allow-img", "bad;host")[0], 2)
        self.assertEqual(run("--report-uri", "ftp://x")[0], 2)


if __name__ == "__main__":
    unittest.main()
