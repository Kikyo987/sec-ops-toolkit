"""Offline security reports. Treat all target output as untrusted text."""

from collections import Counter
from html import escape
import re

from .models import STATUSES, Finding, Report

_LABELS = {
    "connection": "Connection",
    "ssh": "SSH configuration",
    "password": "Password policy",
    "firewall": "Firewall",
    "services": "Critical services",
    "kernel": "Kernel parameters",
    "ports": "Listening sockets",
    "logins": "Failed logins",
    "accounts": "Accounts and sudo",
    "integrity": "File integrity",
}
_NOTE = "UNKNOWN means evidence was incomplete. INFO records observations for review."


def _safe(value: str) -> str:
    # All variable fields are text nodes. Quotes are safe and more readable in Markdown.
    return escape(value, quote=False)


def _md(value: str) -> str:
    # Keep host text inside its paragraph, including lines starting with '#', etc.
    text = re.sub(r"([\\`*_\[\]~|#!$])", r"\\\1", _safe(value))
    return text.replace("\n", "<br>")


def _summary(report: Report):
    groups = [items for target in report.targets for items in target.checks.values()]
    counts = Counter(item.status for items in groups for item in items)
    totals = [(len(report.targets), "target"), (len(groups), "check"), (sum(counts.values()), "finding")]
    scope = " · ".join(f"{n} {word}{'' if n == 1 else 's'}" for n, word in totals)
    return scope, counts


def _review(report: Report, counts):
    """Link the most actionable findings on long reports to their evidence."""
    items = []
    total = sum(counts[s] for s in ("FAIL", "WARN", "UNKNOWN"))
    if sum(counts.values()) <= 5 or not total:
        return "", items
    heading = "Review first" if total <= 8 else f"Review first · 8 of {total} flagged findings"
    for state in ("FAIL", "WARN", "UNKNOWN"):
        for i, target in enumerate(report.targets):
            for j, (key, findings) in enumerate(target.checks.items()):
                for k, item in enumerate(findings):
                    if item.status == state:
                        items.append((f"t{i}c{j}f{k}", target.name, _LABELS.get(key, key), item))
                        if len(items) == 8:
                            return heading, items
    return heading, items


def render_markdown(report: Report) -> str:
    """Render a Markdown document suitable for a local viewer or a review ticket."""
    scope, counts = _summary(report)
    lines = [
        "# Sec Ops Toolkit — Linux security report",
        f"Generated {_md(report.generated_at)}",
        scope,
        "| " + " | ".join(STATUSES) + " |\n"
        + "| " + " | ".join(["---:"] * len(STATUSES)) + " |\n"
        + "| " + " | ".join(str(counts[s]) for s in STATUSES) + " |",
        _NOTE,
    ]
    heading, review = _review(report, counts)
    if review:
        lines.append(f"## {heading}")
        rows = ["| Status | Target | Check | Finding |", "| --- | --- | --- | --- |"]
        for _, target_name, label, item in review:
            rows.append(f"| {item.status} | {_md(target_name)} | {_md(label)} | {_md(item.title)} |")
        lines.append("\n".join(rows))
    for target in report.targets:
        lines.append(f"## {_md(target.name)} · {_md(target.connection.upper())}")
        for key, findings in target.checks.items():
            lines.append(f"### {_md(_LABELS.get(key, key))}")
            for item in findings:
                lines.append(f"**{item.status}** · **{_md(item.title)}**")
                if item.detail:
                    lines.append(f"**Evidence** · {_md(item.detail)}")
                if item.recommendation:
                    lines.append(f"**Next step** · {_md(item.recommendation)}")
    return "\n\n".join(lines) + "\n"


_STYLE = """
* {box-sizing:border-box}
body {margin:0; background:#f3f6f9; color:#182a41; font:16px/1.5 system-ui,sans-serif;
      overflow-wrap:anywhere}
main {max-width:1080px; margin:auto; padding:36px 5% 64px; box-sizing:content-box}
header {background:#152a43; color:white; padding:28px 32px; border-radius:14px 14px 0 0}
.brand, time, .badge, small {font:600 .82rem/1.6 ui-monospace,monospace}
.brand {color:#91f2df; letter-spacing:.13em; text-transform:uppercase}
.brand:before {content:""; display:inline-block; width:.65em; height:.65em;
               background:currentColor; margin-right:.7em; transform:rotate(45deg)}
time {color:#c9dbed}
.row {display:flex; flex-wrap:wrap; gap:6px 14px; justify-content:space-between; align-items:center}
h1,h2,h3,h4,p,dl,dd {margin:0}
h1 {font-size:clamp(1.75rem,5vw,2.5rem); line-height:1.2; letter-spacing:-.035em; margin:18px 0 6px}
header p {color:#d2e0ed; font-variant-numeric:tabular-nums}
.FAIL {--ink:#ae2037; --bg:#ffeaee}
.WARN {--ink:#8a4907; --bg:#fff2d2}
.UNKNOWN {--ink:#6345a5; --bg:#f1ebff}
.PASS {--ink:#076349; --bg:#def8ef}
.INFO {--ink:#23588e; --bg:#e7f2ff}
dl {display:flex; flex-wrap:wrap; background:white; padding:12px 0; border-radius:0 0 14px 14px}
dl div {flex:1 1 96px; color:var(--ink); padding:6px 12px; text-align:center}
dt,.badge {font-size:.76rem; font-weight:700; letter-spacing:.05em}
dd {font-size:1.85rem; font-weight:700; font-variant-numeric:tabular-nums}
.note {font-size:.88rem; color:#52647a; margin:12px 0}
nav {display:flex; flex-wrap:wrap; gap:6px 18px; font-size:.92rem}
a {color:#1a577d; text-underline-offset:3px}
section {scroll-margin-top:1rem}
h2 {font-size:1.6rem; margin:36px 0 10px; letter-spacing:-.02em}
small {color:#495f78; margin-left:6px}
.check {margin-top:20px; background:white; border:1px solid #d7e1eb; border-radius:10px}
.review {padding:16px 22px}
.review h2 {margin:0 0 10px; font-size:1.06rem}
.review a {display:grid; grid-template-columns:6rem minmax(12rem,1fr) minmax(0,1.6fr);
           gap:8px 16px; padding:6px 0; text-decoration:none; align-items:baseline}
.review b {font-size:.94rem; text-decoration:underline; font-weight:600}
.review small {font:inherit; font-size:.89rem; margin:0}
article:target {outline:2px solid #20688b; scroll-margin-top:1rem; background:#f5fbff}
h3 {font-size:1.06rem; padding:14px 22px}
article {border-top:1px solid #e1e8f0; display:grid; grid-template-columns:6rem minmax(0,1fr);
         padding:16px 22px; gap:8px 16px; align-items:start}
.badge {padding:3px 6px; text-align:center; border-radius:5px; color:var(--ink); background:var(--bg)}
pre {font: .88rem/1.6 ui-monospace,monospace; white-space:pre-wrap; margin:4px 0 0; color:#384c65}
article p {margin-top:8px; font-size:.94rem; color:#31475f; white-space:pre-wrap}
@media (max-width:580px) {
  main {padding:16px 4% 32px}
  header {padding:20px}
  article,h3 {padding:14px}
  article {display:block}
  .review {padding:14px}
  .review a {grid-template-columns:5.5rem minmax(0,1fr); gap:2px 10px}
  .review b {grid-column:2}
  .badge {display:inline-block; margin-bottom:6px}
}
@media print {
  main {padding:0; max-width:none}
  body,header,.brand,header p,time,.badge {color:black; background:white}
  header {padding:0}
  nav {display:none}
  h2,h3,h4 {break-after:avoid}
  article {break-inside:avoid; display:block; padding:10px}
  .badge {padding:0}
}
"""


def _article(item: Finding, anchor: str = "") -> str:
    status = item.status
    attr = f' id="{anchor}"' if anchor else ""
    detail = f"<pre>{_safe(item.detail)}</pre>" if item.detail else ""
    action = f"<p><strong>Next step</strong> · {_safe(item.recommendation)}</p>" if item.recommendation else ""
    return (
        f'<article{attr}><span class="badge {status}">{status}</span>'
        f'<div><h4>{_safe(item.title)}</h4>{detail}{action}</div></article>'
    )


def render_html(report: Report) -> str:
    """Render an offline, script-free report with internal links and print styles."""
    scope, counts = _summary(report)
    parts = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">""",
        '<title>Sec Ops Toolkit — Linux security report</title>',
        f'<style>{_STYLE}</style></head><body><main>',
        '<header><div class="row"><span class="brand">Sec Ops Toolkit</span>',
        f'<time>{_safe(report.generated_at)}</time></div>',
        f'<h1>Linux security report</h1><p>{scope}</p></header>',
        '<dl aria-label="Findings by status">',
    ]
    for status in STATUSES:
        parts.append(f'<div class="{status}"><dt>{status}</dt><dd>{counts[status]}</dd></div>')
    parts.append(f'</dl><p class="note">{_NOTE}</p>')
    heading, review = _review(report, counts)
    anchors = {anchor for anchor, _, _, _ in review}
    if review:
        parts.append(f'<section class="check review"><h2>{heading}</h2>')
        for anchor, target_name, label, item in review:
            parts.append(f'<a href="#{anchor}"><span class="badge {item.status}">{item.status}</span>'
                         f'<small>{_safe(target_name)} · {_safe(label)}</small>'
                         f'<b>{_safe(item.title)}</b></a>')
        parts.append('</section>')
    if len(report.targets) > 1:
        parts.append('<nav aria-label="Targets">')
        for i, target in enumerate(report.targets):
            parts.append(f'<a href="#t{i}">{_safe(target.name)}</a>')
        parts.append('</nav>')

    # Numeric IDs keep remote strings out of attributes, even on repeated checks.
    for i, target in enumerate(report.targets):
        parts.append(f'<section id="t{i}"><h2>{_safe(target.name)} '
                     f'<small>{_safe(target.connection.upper())}</small></h2>')
        parts.append('<nav aria-label="Checks">')
        for j, key in enumerate(target.checks):
            parts.append(f'<a href="#t{i}c{j}">{_safe(_LABELS.get(key, key))}</a>')
        parts.append('</nav>')
        for j, (key, findings) in enumerate(target.checks.items()):
            parts.append(f'<section class="check" id="t{i}c{j}"><h3>{_safe(_LABELS.get(key, key))}</h3>')
            for k, item in enumerate(findings):
                anchor = f"t{i}c{j}f{k}"
                parts.append(_article(item, anchor if anchor in anchors else ""))
            parts.append('</section>')
        parts.append('</section>')
    parts.append('</main></body></html>')
    return '\n'.join(parts) + '\n'
