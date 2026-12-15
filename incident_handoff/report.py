import json
from html import escape
from pathlib import Path

STATUS = {
    "present": "Evidence present",
    "missing": "Evidence missing from packet",
    "unresolved": "Evidence unresolved",
}
STYLE = """
:root {
  color-scheme: light;
  --page: #eaf0ee; --panel: #fcfdfb; --ink: #142422; --muted: #4a6059;
  --line: #ccd7d3; --night: #122622; --link: #0b5a48;
  background: var(--page); color: var(--ink); font: 16px/1.5 system-ui, sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; }
main { max-width: 61rem; margin: auto; padding: clamp(1.35rem, 4.5vw, 3.3rem) 1.15rem 3rem; }
header { border-bottom: 1px solid #adbdba; padding-bottom: 1.05rem; }
h1, h2, p { margin: 0 0 .6rem; }
h1 { font-size: clamp(2rem, 5vw, 3.35rem); line-height: 1.05; letter-spacing: -.06em; }
h2 { font-size: 1.12rem; letter-spacing: -.018em; }
small, .muted, dt { color: var(--muted); }
a { color: var(--link); font-weight: 650; text-underline-offset: .17em; }
a:focus-visible { outline: 2px solid #22796b; outline-offset: 3px; }
.status { margin-top: 1.2rem; padding: 1rem 1.2rem; border-radius: .55rem; background: var(--night);
  border-left: .25rem solid #ffdc91; color: #edf6f0; }
.status a { color: #b3f4d5; }
.status a:focus-visible { outline-color: #e0fff1; }
.status h2 { font-size: 1.42rem; }
.present { border-left-color: #9cf1c9; }
.missing { border-left-color: #ffa99d; }
.sample { margin-top: .8rem; color: #744909; font-weight: 650; }
dl { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 9rem), 1fr)); gap: .65rem; margin: 1rem 0; }
dl > div { background: var(--panel); border: 1px solid var(--line); padding: .6rem .75rem; border-radius: .38rem; }
dd { margin: 0; overflow-wrap: anywhere; }
dt { font-size: .78rem; font-weight: 650; }
section { margin-top: 1.25rem; }
.record { padding: 1rem 1.1rem; color: #edf6f0; background: var(--night); border-radius: .55rem; }
.record .muted { color: #c0d9ce; }
.locator { display: block; color: #adf5cd; font-size: clamp(1rem, 2.2vw, 1.45rem); font-weight: 700; margin-bottom: .6rem; }
.record > code + p { margin-top: .55rem; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: .52rem 0 .78rem; font-size: .83rem; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap: anywhere; }
ul { padding: 0; list-style: none; background: var(--panel); border: 1px solid var(--line); border-radius: .45rem; }
li { padding: .67rem .78rem; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
li:last-child { border-bottom: 0; }
footer { margin-top: 1.25rem; color: var(--muted); }
.status p:last-child, section > p:last-child { margin-bottom: 0; }
@media print {
  :root { --page: white; --night: #e9f1ed; }
  .record, .record .muted, .status, .status a, .locator { color: #14392c; }
}
"""


def document(title, content):
    return f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{escape(title)}</title>
<style>{STYLE}</style>
<main>{content}</main>
</html>
"""


def render(report, overview=False):
    title = STATUS[report["status"]]
    sample = ""
    if report["sample"]:
        label = ("Includes a synthetic session control" if report["recorded"]
                 else "Synthetic sample · no target capture")
        sample = f'<p class="sample">{label}</p>'
    back = '<p><a href="../index.html">All cases</a></p>' if overview else ""
    identity = "".join(
        f"<div><dt>{escape(label.title())}</dt><dd>{escape(value)}</dd></div>"
        for label, value in report["identity"].items()
    )
    entries = []
    for capture in report["captures"]:
        label = escape(capture["capture"])
        decision = escape(capture["decision"].capitalize())
        reason = escape(capture["reason"])
        origin = ""
        if "origin" in capture:
            origin = (
                f'<br><small>{escape(capture["kind"].capitalize())} · '
                f'QNX {escape(capture["release"])} · PID {capture["pid"]} · '
                f'{escape(capture["origin"])}</small>'
            )
        entries.append(f"<li><strong>{decision}</strong> · {label}<br>{reason}{origin}</li>")

    proof = ""
    if report["record"]:
        record = report["record"]
        identity += f'<div><dt>Verified PID</dt><dd><code>{record["pid"]}</code></dd></div>'
        source = escape(record["source"])
        locator = record.get("original_export_location", record)
        locator_text = f'{escape(locator["source"])}:{locator["line"]}'
        if anchor := record.get("anchor_raw"):
            anchor_proof = (f'<p><strong>Instance anchor at line {record["anchor_line"]}</strong></p>'
                            f'<pre><code>{escape(anchor)}</code></pre>')
        else:
            anchor_proof = f'<p>Instance anchor at line {record["anchor_line"]}</p>'
        digest_kind = "normalized replay input" if record.get("original_export_sha256") else "export"
        original_proof = ""
        if original_digest := record.get("original_export_sha256"):
            original_proof = f'<p class="muted">SHA-256 of original export</p><code>{escape(original_digest)}</code>'
        proof = f"""<section aria-labelledby="proof-title">
<h2 id="proof-title">Source record</h2>
<div class="record" id="source-record">
<code class="locator">{locator_text}</code>
{anchor_proof}
<strong>{source}, incident at line {record['line']}</strong>
<pre><code>{escape(record['raw'])}</code></pre>
<p class="muted">SHA-256 of {digest_kind}</p>
<code>{escape(record['sha256'])}</code>
{original_proof}
</div>
</section>"""

    jump = '<p><a href="#source-record">Inspect source record</a></p>' if proof else ""
    return document(f"{title} · Incident Handoff", f"""
<header>{back}<p class="muted">Incident Handoff</p><h1>QNX incident evidence</h1>{sample}</header>
<section class="status {report['status']}" aria-labelledby="status">
<h2 id="status">{title}</h2><p>{escape(report['reason'])}</p>{jump}
</section>
<dl>{identity}</dl>
<p><strong>Requested event</strong> <code>{escape(report['event'])}</code> · code {report['code']}</p>
{proof}
<section aria-labelledby="review-title">
<h2 id="review-title">Capture decisions</h2><ul>{''.join(entries)}</ul>
</section>
<footer><p>Target, session and instance come from the capture owner.
The digest checks file contents. The report covers the supplied records.</p>
<p><a href="handoff.txt" download>Download handoff note</a> · <a href="report.json">Open JSON receipt</a></p></footer>
""")


def handoff_note(report):
    identity = report["identity"]
    lines = [
        f'QNX incident handoff · {STATUS[report["status"]]}',
        f'Target {identity["target"]} · Boot {identity["session"]} · Instance {identity["instance"]}',
        report["reason"],
    ]
    record = report["record"]
    if record is not None:
        source = record["source"]
        lines += [
            f'PID {record["pid"]} · source {source}:{record["line"]} · instance anchor {source}:{record["anchor_line"]}',
            f'Source SHA-256 {record["sha256"]}',
        ]
        if original_digest := record.get("original_export_sha256"):
            lines.append(f'Original export SHA-256 {original_digest}')
        if original := record.get("original_export_location"):
            lines.append(f'Original export source {original["source"]}:{original["line"]}')
        lines.append("Attach the reviewed receipt when escalating this incident.")
    elif report["status"] == "missing":
        lines.append(f'Request the retained slog2 export for boot {identity["session"]} '
                     f'and instance {identity["instance"]} from target {identity["target"]}.')
    else:
        lines.append("Resolve invalid or competing captures before attributing this incident.")
    if provenance := report.get("provenance"):
        lines.append(provenance)
    if report["sample"]:
        lines.append("This review includes synthetic inputs.")
    return "\n".join(lines) + "\n"


def write_report(report, output, overview=False):
    html = render(report, overview)
    receipt = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    output.mkdir(parents=True, exist_ok=False)
    (output / "report.json").write_text(receipt, encoding="utf-8")
    (output / "handoff.txt").write_text(handoff_note(report), encoding="utf-8")
    (output / "index.html").write_text(html, encoding="utf-8")
    return output / "index.html"


def demo_index(output: Path, cases, sample=True):
    links = "".join(
        f'<li><a href="{case_name}/index.html">{escape(label)}</a><br>'
        f'<small>{STATUS[status]}</small></li>'
        for case_name, label, status in cases
    )
    source = (
        'Synthetic sample · no target capture' if sample else
        'Recorded on QNX 8.0 · Case 2 uses a synthetic session label as a negative control'
    )
    index = output / "index.html"
    title = "Incident Handoff synthetic sample" if sample else "Incident Handoff · QNX capture"
    index.write_text(document(title, f"""
<header><h1>Incident Handoff</h1><p>Check which QNX app instance produced an incident record.</p>
<p class="sample">{source}</p></header>
<section><h2>Try the three cases</h2><ul>{links}</ul></section>
"""), encoding="utf-8")
    return index
