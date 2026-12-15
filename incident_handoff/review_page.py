import base64
import hashlib
import re
from html import escape
from urllib.parse import quote


STATUS = {
    "missing": "Evidence missing from packet",
    "present": "Evidence present",
    "unresolved": "Evidence unresolved",
}
IDENTITY_FIELDS = (("target", "Target"), ("session", "Boot session"), ("instance", "App instance"))

STYLE = """
:root {
  color-scheme: light;
  --page: #eaf0ee;
  --panel: #fcfdfb;
  --line: #ccd7d3;
  --ink: #142422;
  --muted: #4a6059;
  --night: #122622;
  --link: #0b5a48;
  --red: #9a332b;
  --green: #116445;
  --amber: #744909;
  background: var(--page);
  color: var(--ink);
  font: 16px/1.45 system-ui, sans-serif;
}
* { box-sizing: border-box; }
body, h1, h2, h3, p, pre { margin: 0; }
code, .technical { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
code, a { overflow-wrap: anywhere; }
a { color: var(--link); text-underline-offset: .2em; }
a:focus-visible, summary:focus-visible, [role="tabpanel"]:focus-visible {
  outline: 2px solid #22796b;
  outline-offset: 3px;
}
[hidden] { display: none !important; }
.shell { width: min(92rem, 100%); margin: auto; padding-inline: clamp(1rem, 4vw, 4rem); }
.masthead { background: var(--night); color: #eef6f2; }
.masthead-inner { display: flex; min-height: 4.3rem; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .6rem 1rem; padding-block: .7rem; }
.brand { display: flex; align-items: center; gap: .72rem; font-size: 1rem; font-weight: 680; letter-spacing: -.02em; }
.mark {
  display: grid; place-items: center; width: 1.85rem; height: 1.85rem;
  border-radius: .38rem; background: #c6f3dd;
}
.mark::before {
  content: ""; width: .72rem; height: .66rem;
  border-top: 2px solid var(--night); border-bottom: 2px solid var(--night);
  background: linear-gradient(var(--night), var(--night)) left center / .48rem 2px no-repeat;
}
.collection { color: #c3ddd1; font-size: .76rem; }
.collection.synthetic { color: #ffd88f; }
.hero { padding: clamp(1.45rem, 4vw, 2.8rem) 0 1.65rem; }
.eyebrow { color: var(--link); font-size: .75rem; font-weight: 650; letter-spacing: .1em; text-transform: uppercase; }
h1 { margin: .4rem 0; font-size: clamp(2rem, 5.2vw, 3.65rem); line-height: 1.04; letter-spacing: -.065em; }
.intro { color: var(--muted); font-size: clamp(.92rem, 1.4vw, 1.06rem); }
.workspace { display: grid; grid-template-columns: minmax(11.5rem, 17%) minmax(0, 1fr); gap: 1rem; align-items: start; }
.rail, .cases { min-width: 0; }
.rail h2 { margin: 0 0 .55rem; color: var(--muted); font-size: .73rem; letter-spacing: .075em; text-transform: uppercase; }
.case-tabs { display: grid; gap: .48rem; }
.case-tab {
  display: flex; align-items: flex-start; gap: .58rem; min-width: 0;
  padding: .72rem .68rem; border: 1px solid transparent; border-radius: .45rem;
  color: var(--ink); font-size: .86rem; font-weight: 630; line-height: 1.26; text-decoration: none;
}
.case-tab:hover { background: #e0ebe5; }
.case-tab[aria-selected="true"] { background: var(--panel); border-color: #9fb8ab; box-shadow: 0 1px 2px #14242214; }
.case-tab small { display: block; margin-top: .24rem; font-size: .72rem; font-weight: 620; }
.case-outcome { color: var(--verdict); }
.synthetic { color: var(--amber); }
.companion { border-top: 1px solid #c6d4ce; margin: 1.1rem 0 0; padding: .9rem .18rem; color: var(--muted); font-size: .79rem; }
.companion a { display: inline-block; margin-bottom: .25rem; font-weight: 680; }
.case-panel { border: 1px solid var(--line); border-radius: .7rem; background: var(--panel); overflow: hidden; box-shadow: 0 8px 30px #213d3210; }
.missing { --verdict: var(--red); --accent: #ffa99d; --tint: #fff1eb; }
.present { --verdict: var(--green); --accent: #9cf1c9; --tint: #e4f5ec; }
.unresolved { --verdict: var(--amber); --accent: #ffdc91; --tint: #fff3d6; }
.status-dot { flex: 0 0 auto; width: .55rem; height: .55rem; margin-top: .23rem; border: 2px solid var(--verdict); border-radius: 50%; }
.present .status-dot { background: var(--verdict); }
.verdict {
  display: flex; align-items: flex-start; gap: .85rem; padding: 1.2rem clamp(.9rem, 2.1vw, 1.6rem);
  border-left: .24rem solid var(--accent); color: #f8fcfa; background: var(--night);
}
.verdict .status-dot { width: .65rem; height: .65rem; margin-top: .52rem; border-color: var(--accent); }
.present .verdict .status-dot { background: var(--accent); }
.verdict h2 { font-size: clamp(1.38rem, 2.35vw, 2rem); line-height: 1.15; letter-spacing: -.035em; }
.verdict p { margin-top: .36rem; color: #d0e0d9; font-size: .9rem; }
.verdict .next-step { margin-top: .48rem; }
.verdict .next-step a {
  display: inline-block; padding: .42rem .62rem; color: #0d3528; background: var(--accent);
  border-radius: .28rem; font-size: .83rem; font-weight: 680; text-decoration: none;
}
.verdict .next-step a:hover { background: #d5f9e7; }
.verdict .next-step a:focus-visible { outline-color: #e0fff1; }
.review-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.12fr); }
.review-grid > section { min-width: 0; padding: 1.15rem clamp(.9rem, 2.1vw, 1.55rem); }
.review-grid > section + section { border-left: 1px solid var(--line); background: #f2f7f3; }
.section-title { margin-bottom: .55rem; font-size: 1.05rem; letter-spacing: -.02em; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: .83rem; }
th, td { padding: .6rem .35rem; border-bottom: 1px solid #dce4df; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
tr:last-child > * { border-bottom: 0; }
thead th { color: var(--muted); font-size: .72rem; font-weight: 660; }
thead .field { width: 26%; }
tbody th { color: var(--muted); font-size: .8rem; font-weight: 580; }
th:first-child { padding-left: 0; }
td:last-child { padding-right: 0; }
.different { background: var(--tint); }
.different code, .difference-label { color: var(--red); }
.different code { font-weight: 710; }
.difference-label { display: block; font-size: .7rem; }
.pid-note, .source-empty, .source-note { color: var(--muted); font-size: .82rem; }
.pid-note, .source-empty { margin-top: .45rem; }
.source-note { margin-bottom: .55rem; }
.source-request, .log-block {
  padding: .65rem .72rem; border: 1px solid #314842; border-radius: .38rem;
  color: #ecf6f1; background: #132722;
}
.source-request > code, .log-block pre { display: block; font-size: .77rem; }
.source-label {
  display: flex; justify-content: space-between; flex-wrap: wrap; align-items: baseline;
  column-gap: .55rem; margin-bottom: .28rem; color: #bad4c9; font-size: .75rem; font-weight: 650;
}
.source-label span { color: #baf5df; }
.log-block + .log-block { margin-top: .48rem; }
.log-event { border-left: 3px solid #98e8bf; }
.log-block pre { white-space: pre-wrap; overflow-wrap: anywhere; }
.panel-footer {
  display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between;
  gap: .6rem 1rem; border-top: 1px solid var(--line); padding: .73rem clamp(.9rem, 2.1vw, 1.55rem);
  color: var(--muted); font-size: .81rem;
}
.panel-footer summary { width: fit-content; cursor: pointer; }
.panel-footer details { flex: 1 1 15rem; }
.panel-footer ul { margin: .55rem 0 0; padding-left: 1.25rem; overflow-wrap: anywhere; }
.panel-footer li + li { margin-top: .45rem; }
.panel-footer strong { color: var(--ink); }
.receipts { display: flex; gap: .65rem; flex-wrap: wrap; }
.receipts a { padding: .2rem .42rem; font-weight: 630; }
.closing { margin: .65rem 0 1.6rem; color: var(--muted); font-size: .76rem; }
@media (max-width: 920px) {
  .workspace { grid-template-columns: minmax(0, 1fr); }
  .case-tabs { grid-auto-flow: column; grid-auto-columns: 1fr; }
  .companion { border: 0; margin: .48rem 0 0; padding: .35rem 0; }
}
@media (max-width: 635px) {
  .review-grid { grid-template-columns: 1fr; }
  .review-grid > section + section { border-left: 0; border-top: 1px solid var(--line); }
}
@media (max-width: 480px) {
  .case-tabs { grid-auto-flow: row; gap: .18rem; }
  .case-tab { padding-block: .55rem; }
}
@media print {
  :root { --page: white; --panel: white; --night: #ebf1ee; --ink: #121b17; --muted: #26392f; }
  .masthead, .collection, .verdict, .verdict p { color: #183127; }
  .shell { padding-inline: 0; }
  .rail { display: none; }
  .workspace { display: block; }
}
"""

SCRIPT = """
const navigation = document.querySelector('.case-tabs');
const tabs = [...navigation.querySelectorAll('.case-tab')];
const panels = tabs.map(tab => document.getElementById(tab.hash.slice(1)));
const stacked = window.matchMedia('(max-width: 480px)');

function syncTabOrientation() {
  navigation.setAttribute('aria-orientation', stacked.matches ? 'vertical' : 'horizontal');
}

function selectCase(index, focus = false) {
  tabs.forEach((tab, position) => {
    const selected = position === index;
    tab.setAttribute('aria-selected', selected);
    tab.tabIndex = selected ? 0 : -1;
    panels[position].hidden = !selected;
  });
  if (focus) tabs[index].focus();
}

function caseFromLocation() {
  return Math.max(tabs.findIndex(tab => tab.hash === location.hash), 0);
}

navigation.setAttribute('role', 'tablist');
stacked.addEventListener('change', syncTabOrientation);
syncTabOrientation();
tabs.forEach((tab, index) => {
  tab.setAttribute('role', 'tab');
  tab.setAttribute('aria-controls', panels[index].id);
  panels[index].setAttribute('role', 'tabpanel');
  panels[index].setAttribute('aria-labelledby', tab.id);
  panels[index].tabIndex = 0;
  tab.addEventListener('click', event => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    selectCase(index, true);
    history.replaceState(null, '', tab.hash);
  });
  tab.addEventListener('keydown', event => {
    const next = {
      [stacked.matches ? 'ArrowUp' : 'ArrowLeft']: (index + tabs.length - 1) % tabs.length,
      [stacked.matches ? 'ArrowDown' : 'ArrowRight']: (index + 1) % tabs.length,
      Home: 0,
      End: tabs.length - 1,
      ' ': index,
    }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    selectCase(next, true);
    history.replaceState(null, '', tabs[next].hash);
  });
});
window.addEventListener('hashchange', () => selectCase(caseFromLocation()));
selectCase(caseFromLocation());
"""


def _html(value):
    return escape(str(value)) if value is not None else "—"


def _capture_for_comparison(report):
    captures = report["captures"]
    if report["record"]:
        capture_name = report["record"]["capture"]
        selected = next((capture for capture in captures if capture["capture"] == capture_name), None)
        if selected is not None:
            return selected

    def same_identity_fields(capture):
        observed = capture.get("identity") or {}
        return sum(observed.get(field) == report["identity"][field] for field, _ in IDENTITY_FIELDS)

    return max(captures, key=same_identity_fields, default={})


def _identity_table(report, selected, original_pid):
    expected = report["identity"]
    observed = selected.get("identity") or {}
    rows = []
    for field, label in IDENTITY_FIELDS:
        expected_value, observed_value = expected[field], observed.get(field)
        differs = observed_value is not None and expected_value != observed_value
        compared = f'<code>{_html(observed_value)}</code>'
        if differs:
            compared += '<span class="difference-label">Differs</span>'
        rows.append(
            f'<tr><th scope="row">{label}</th><td><code>{_html(expected_value)}</code></td>'
            f'<td class="{"different" if differs else ""}">{compared}</td></tr>'
        )

    pid = selected.get("pid")
    if pid is not None or original_pid is not None:
        rows.append(
            f'<tr><th scope="row">Process ID</th><td><code>{_html(original_pid)}</code></td>'
            f'<td><code>{_html(pid)}</code></td></tr>'
        )

    pid_note = ""
    if original_pid is not None:
        pid_note = '<p class="pid-note">The original PID comes from the retained capture.</p>'
    session = observed.get("session")
    if original_pid is not None and original_pid == pid and session is not None and session != expected["session"]:
        pid_note = '<p class="pid-note">The PID matches the original. The boot session differs.</p>'
    if selected and not observed:
        pid_note = '<p class="pid-note">The compared capture has no identity details in this receipt.</p>'

    return f'''<section>
<h3 class="section-title">Identity comparison</h3>
<table>
<thead><tr><th scope="col" class="field">Field</th><th scope="col">Incident request</th>
<th scope="col">Compared capture</th></tr></thead>
<tbody>{"".join(rows)}</tbody>
</table>{pid_note}
</section>'''


def _source_evidence(report):
    record = report["record"]
    if record:
        source = _html(record["source"])
        anchor_line = _html(record["anchor_line"])
        anchor_raw = record.get("anchor_raw")
        anchor = (
            f'<div class="log-block"><p class="source-label">Instance anchor '
            f'<span class="technical">{source}:{anchor_line}</span></p>'
            f'<pre><code>{_html(anchor_raw)}</code></pre></div>'
            if anchor_raw else
            f'<p class="source-note">Instance anchor <code>{source}:{anchor_line}</code></p>'
        )
        termination = report.get("termination")
        termination_note = ""
        if termination:
            termination_note = (f'<p class="source-note">Controlled termination recorded by '
                                f'<code>{_html(termination["method"])}</code>. PID '
                                f'<code>{_html(termination["pid"])}</code> ended on '
                                f'<code>{_html(termination["signal"])}</code>.</p>')
        native_location = ""
        if original := record.get("original_export_location"):
            native_location = (f'<p class="source-note">Native receipt locator '
                               f'<code>{_html(original["source"])}:{_html(original["line"])}</code></p>')
        source_title = 'Replayed source evidence' if record.get('original_export_sha256') else 'Source evidence'
        return f'''<section>
<h3 class="section-title">{source_title}</h3>
{termination_note}
{native_location}
{anchor}
<div class="log-block log-event"><p class="source-label">Incident event
<span class="technical">{source}:{_html(record['line'])}</span></p>
<pre><code>{_html(record['raw'])}</code></pre></div>
</section>'''

    source_status = ("No matching source line in this packet." if report["status"] == "missing"
                     else "No source line selected.")
    same_event = ('<p class="source-note">The replacement logged this identical diagnostic and code on the same boot.</p>'
                  if report.get("replacement_event_identical") else "")
    return f'''<section>
<h3 class="section-title">Source evidence</h3>
{same_event}
<div class="source-request"><p class="source-label">Requested event
<span>Code {_html(report['code'])}</span></p><code>{_html(report['event'])}</code></div>
<p class="source-empty">{source_status}</p>
</section>'''


def _capture_details(report, selected):
    entries = []
    for capture in report["captures"]:
        origin = capture.get("origin")
        annotation = f'<br>{_html(origin)}' if origin else ''
        entries.append(
            f'<li><strong>{_html(capture["decision"].capitalize())}</strong> · '
            f'<code>{_html(capture["capture"])}</code><br>{_html(capture["reason"])}{annotation}</li>'
        )

    release = f'QNX {_html(selected["release"])} · ' if selected.get("release") else ''
    source = f'<code>{_html(selected["source"])}</code>' if selected.get("source") else ''
    snapshot = f'{source} · ' if source else ''
    count = len(entries)
    decisions = f'{count} capture {"decision" if count == 1 else "decisions"}'
    return f'<details><summary>{release}{snapshot}{decisions}</summary><ul>{"".join(entries)}</ul></details>'


def _case_summary(report, selected, case_path):
    if report["status"] == "present":
        record = report["record"]
        locator = record.get("original_export_location", record)
        location = f'{_html(locator["source"])}:{_html(locator["line"])}'
        return ("Original confirmed", "The original boot, instance and event match.",
                f'<a href="{case_path}/index.html#source-record">Open source <code>{location}</code></a>')
    if report["status"] == "unresolved":
        return "Needs review", _html(report["reason"]), "Inspect capture decisions before handing this off."

    observed = selected.get("identity") or {}
    expected = report["identity"]
    recover = (f'Request the retained slog2 export for boot <code>{_html(expected["session"])}</code> '
               f'and instance <code>{_html(expected["instance"])}</code>.')
    if observed and any(observed.get(key) != expected[key] for key in ("target", "session", "instance")):
        differences = [label.lower() for key, label in IDENTITY_FIELDS if observed.get(key) != expected[key]]
        explanation = f'Capture excluded: different {", ".join(differences)}.'
        return "Excluded", explanation, recover
    return "Source missing", _html(report["reason"]), recover


def render_review(cases, sample=False, wrong_boot=False):
    """Render an offline case switcher using the CLI's evidence decisions."""
    cases = list(cases)
    originals = {
        tuple(report["identity"][field] for field, _ in IDENTITY_FIELDS): report["record"]["pid"]
        for _, _, report in cases if report["record"]
    }
    tabs, panels = [], []
    for index, (slug, label, report) in enumerate(cases, 1):
        selected = _capture_for_comparison(report)
        identity = tuple(report["identity"][field] for field, _ in IDENTITY_FIELDS)
        original_pid = originals.get(identity)
        case_id = f'case-{index}'
        status = report["status"]
        title = re.sub(r'^\s*\d+\.\s*', '', label)
        case_path = quote(slug, safe='')
        outcome, explanation, next_step = _case_summary(report, selected, case_path)
        case_kind = ""
        if report["sample"] and report["recorded"]:
            case_kind = '<small class="synthetic">Synthetic session control</small>'
        elif report["sample"] and not sample:
            case_kind = '<small class="synthetic">Synthetic fixture</small>'
        elif not report["sample"] and sample:
            case_kind = '<small>Recorded capture</small>'
        tabs.append(f'''<a id="tab-{index}" class="case-tab {_html(status)}" href="#{case_id}">
<span class="status-dot" aria-hidden="true"></span><span>{_html(title)}
<small class="case-outcome">{outcome}</small>{case_kind}</span></a>''')
        panels.append(f'''<article class="case-panel {_html(status)}" id="{case_id}">
<header class="verdict"><span class="status-dot" aria-hidden="true"></span>
<div><h2>{STATUS[status]}</h2><p>{explanation}</p><p class="next-step">{next_step}</p></div></header>
<div class="review-grid">{_identity_table(report, selected, original_pid)}{_source_evidence(report)}</div>
<footer class="panel-footer">{_capture_details(report, selected)}
<div class="receipts"><a href="{case_path}/handoff.txt" download>Handoff note</a>
<a href="{case_path}/index.html">Full receipt</a>
<a href="{case_path}/report.json">JSON receipt</a></div></footer>
</article>''')

    replay = any(report.get("provenance", "").startswith("Replayed") for _, _, report in cases)
    capture_modes = {report.get("capture_mode") for _, _, report in cases}
    headline = "Trace the original incident."
    if sample:
        collection = '<span class="collection synthetic">Synthetic fixtures</span>'
    else:
        provenance = 'Replay of QNX 8.0 capture' if replay else 'Recorded on QNX 8.0'
        mode = {"reboot": "Guest reboot", "restart": "App restart"}.get(next(iter(capture_modes))) if len(capture_modes) == 1 else None
        collection = f'<span class="collection">{provenance}{f" · {mode}" if mode else ""}</span>'
        if mode == "App restart":
            headline = "Same error. Two processes."
    closing = ('The replay receipt lists the SHA-256 of the normalized records and the original export separately.'
               if replay else 'The verdict covers the captures supplied in this packet.')
    companion = ('<p class="companion"><a href="wrong-boot/index.html#case-2">Try the earlier two-boot control</a><br>'
                 'Includes a synthetic same-PID comparison.</p>' if wrong_boot else "")
    script_hash = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode('ascii')
    switcher = (f'<div class="workspace"><aside class="rail"><h2>Evidence cases</h2>'
                f'<nav class="case-tabs" aria-label="Evidence cases">{"".join(tabs)}</nav>{companion}</aside>'
                f'<div class="cases">{"".join(panels)}<p class="closing">{closing}</p></div></div>'
                f'<script>{SCRIPT}</script>' if tabs else '<p>No cases to review.</p>')

    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'">
<title>Incident Handoff · QNX Evidence Review</title>
<style>{STYLE}</style>
</head>
<body>
<header class="masthead"><div class="shell masthead-inner">
<p class="brand"><span class="mark" aria-hidden="true"></span>Incident Handoff</p>
{collection}
</div></header>
<main class="shell">
<header class="hero">
<p class="eyebrow technical">QNX 8.0 / Slog2 evidence review</p>
<h1>{headline}</h1>
<p class="intro">Compare capture identities and find the original app’s retained log.</p>
</header>
{switcher}
</main></body>
</html>
'''
