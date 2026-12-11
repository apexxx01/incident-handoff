import json
from html import escape
from pathlib import Path

STATUS = {
    "present": "Evidence present",
    "missing": "Evidence missing from packet",
    "unresolved": "Evidence unresolved",
}
STYLE = """
:root{color-scheme:dark;background:#101722;color:#eaf0fa;font:16px/1.55 system-ui,sans-serif}
*{box-sizing:border-box}body{margin:0}main{max-width:930px;margin:0 auto;padding:3rem 1.25rem 4rem}
header{border-bottom:1px solid #344358;padding-bottom:1.25rem}h1,h2,p{margin:0 0 .65rem}
h1{font-size:clamp(2rem,5vw,3.4rem);line-height:1.06;letter-spacing:-.045em}
h2{font-size:1.2rem}small,.muted,dt{color:#acbad0}a{color:#a8ceff;text-underline-offset:.22em}
a:focus-visible{outline:2px solid #fff;outline-offset:4px}
.status{margin-top:1.4rem;padding:1.3rem 1.4rem;border:1px solid #465874;border-left:5px solid #eab970;border-radius:.6rem;background:#182435}
.present{border-left-color:#72e1ad}.missing{border-left-color:#ff9e9e}
.sample{margin-top:1rem;color:#f4cd88;font-weight:650}
dl{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.8rem;margin:1.25rem 0}
dl>div{background:#182435;padding:.65rem .85rem;border-radius:.35rem}
dd{margin:0;overflow-wrap:anywhere}dt{font-size:.87rem}
section{margin-top:1.45rem}.record{padding:1rem;background:#182435;border:1px solid #465874;border-radius:.5rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:.6rem 0}
code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
ul{padding:0;list-style:none}li{padding:.7rem .8rem;border-bottom:1px solid #344358}
footer{margin-top:1.6rem;color:#acbad0}.status p:last-child,section>p:last-child{margin-bottom:0}
@media(max-width:560px){main{padding-top:1.6rem}dl{grid-template-columns:1fr}}
@media print{:root{color-scheme:light;background:white;color:black}.record,.status,dl>div{background:#f1f1f1}a,small,.muted,dt,footer,.sample{color:#222}}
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
        source = escape(record["source"])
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
