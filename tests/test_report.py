"""Report format, aggregation and untrusted host output regression tests."""

from html.parser import HTMLParser
import unittest

from lib.models import Finding, Report, TargetResult
from lib.report import render_html, render_markdown


class _Document(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.ids = []
        self.links = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        for key, value in attrs:
            if key == "id":
                self.ids.append(value)
            if key == "href":
                self.links.append(value)


class ReportTests(unittest.TestCase):
    def test_both_formats_cover_all_targets_and_count_findings(self):
        report = Report("2026-04-19T14:02:08+00:00", [
            TargetResult("workstation", "local", {
                "ssh": [Finding("PASS", "Protocol"), Finding("FAIL", "Root access", "yes", "Review")],
                "ports": [Finding("INFO", "TCP [::1]:80")],
            }),
            TargetResult("edge", "ssh", {
                "ssh": [Finding("UNKNOWN", "Configuration unavailable")],
            }),
        ])
        html, md = render_html(report), render_markdown(report)
        for output in [md, html]:
            for text in ("Sec Ops Toolkit", "2 targets · 3 checks · 4 findings", report.generated_at,
                         "workstation", "edge", "Root access", "yes", "Review", "Configuration unavailable"):
                self.assertIn(text, output)
        self.assertIn("| 1 | 0 | 1 | 1 | 1 |", md)
        self.assertIn("<dt>UNKNOWN</dt><dd>1</dd>", html)
        doc = _Document(html)
        self.assertEqual(doc.tags.count("article"), 4)
        self.assertEqual(len(doc.ids), len(set(doc.ids)))
        self.assertCountEqual(doc.links, ["#" + anchor for anchor in doc.ids])

    def test_host_output_cannot_add_tags_or_markdown_links(self):
        injected = 'x</pre><img src="x" onerror="bad()"><script>bad()</script>'
        detail = "one\n# two\n![image](https://example.org/)\n```\n| row |"
        item = Finding("WARN", injected, detail, "x < y & z")
        report = Report("now", [TargetResult(injected, "local", {injected: [item]})])
        html, md = render_html(report), render_markdown(report)
        doc = _Document(html)
        self.assertNotIn("img", doc.tags)
        self.assertNotIn("script", doc.tags)
        self.assertIn("Content-Security-Policy", html)
        self.assertIn(detail, html)
        self.assertNotIn("<img", md)
        self.assertNotIn("![image]", md)
        self.assertNotIn("```", md)
        self.assertIn(r"one<br>\# two", md)
        self.assertIn(r"\| row \|", md)
        for output in [md, html]:
            self.assertIn("x &lt; y &amp; z", output)

    def test_review_links_are_prioritized_and_bounded(self):
        items = [Finding("UNKNOWN", "unreadable") for _ in range(8)]
        items.extend([Finding("WARN", "warning"), Finding("FAIL", "urgent <tag>")])
        report = Report("now", [TargetResult("web", "ssh", {"accounts": items})])
        for output in (render_html(report), render_markdown(report)):
            self.assertIn("8 of 10 flagged findings", output)
            self.assertLess(output.index("urgent &lt;tag&gt;"), output.index("warning"))
            self.assertLess(output.index("warning"), output.index("unreadable"))
        document = _Document(render_html(report))
        self.assertEqual(len(document.links), 9)
        self.assertEqual(set(document.links), {"#" + i for i in document.ids if i != "t0"})

    def test_single_target_and_empty_optional_fields(self):
        item = Finding("INFO", "No additional data")
        report = Report("now", [TargetResult("localhost", "local", {"logins": [item]})])
        for renderer in [render_markdown, render_html]:
            output = renderer(report)
            self.assertIn("1 target · 1 check · 1 finding", output)
            self.assertNotIn("Next step", output)
            self.assertNotIn("Evidence", output)
            self.assertEqual(output, renderer(report))
