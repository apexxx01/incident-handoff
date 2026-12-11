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
  color-scheme: dark;
  --background: #101722;
  --surface: #182435;
  --panel: #141e2c;
  --line: #344358;
  --text: #eaf0fa;
  --muted: #acbad0;
  --link: #a8ceff;
  --red: #ff9e9e;
  --green: #72e1ad;
  --amber: #f4cd88;
  background: var(--background);
  color: var(--text);
  font: 16px/1.5 system-ui, sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; }
main { max-width: 77rem; margin: auto; padding: 2.4rem clamp(1rem, 4vw, 3rem) 2rem; }
h1, h2, h3, p, pre { margin: 0; }
code, .technical { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
code { overflow-wrap: anywhere; }
a { color: var(--link); text-underline-offset: .22em; }
a:focus-visible, summary:focus-visible, [role="tabpanel"]:focus-visible {
  outline: 2px solid var(--link);
  outline-offset: 4px;
}
[hidden] { display: none !important; }
.hero { border-top: 2px solid var(--line); padding-top: 1.6rem; }
.eyebrow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: .35rem 1rem;
  color: var(--link);
  font-size: .73rem;
  font-weight: 680;
  letter-spacing: .1em;
  text-transform: uppercase;
}
.collection { color: var(--muted); }
.synthetic { color: var(--amber); }
h1 { font-size: clamp(2.5rem, 6vw, 4.4rem); line-height: 1.03; letter-spacing: -.062em; margin: .65rem 0 .65rem; }
.intro { color: var(--muted); font-size: clamp(1rem, 2vw, 1.15rem); }
.case-tabs { display: grid; grid-auto-columns: 1fr; grid-auto-flow: column; gap: .55rem; margin: 1.7rem 0 .9rem; }
.case-tab {
  display: flex;
  align-items: center;
  gap: .65rem;
  min-width: 0;
  min-height: 3.7rem;
  padding: .65rem .85rem;
  border: 1px solid var(--line);
  border-radius: .5rem;
  background: var(--panel);
  color: var(--text);
  font-size: .88rem;
  font-weight: 660;
  line-height: 1.28;
  text-decoration: none;
}
.case-tab:hover { border-color: var(--link); }
.case-tab[aria-selected="true"] { background: var(--surface); border-color: var(--link); }
.case-tab small { display: block; margin-top: .17rem; font-size: .72rem; font-weight: 550; }
.case-outcome { color: var(--verdict); }
.case-panel {
  overflow: hidden;
  margin-bottom: 1rem;
  border: 1px solid var(--line);
  border-radius: .65rem;
  background: var(--panel);
}
.missing { --verdict: var(--red); }
.present { --verdict: var(--green); }
.unresolved { --verdict: var(--amber); }
.status-dot {
  flex: 0 0 auto;
  width: .58rem;
  height: .58rem;
  border: 2px solid var(--verdict);
  border-radius: 50%;
}
.present .status-dot { background: var(--verdict); }
.verdict {
  display: flex;
  align-items: center;
  gap: .85rem;
  padding: .8rem 1.1rem;
  border-left: .24rem solid var(--verdict);
  border-bottom: 1px solid var(--line);
  background: var(--surface);
}
.verdict p { color: var(--muted); font-size: .87rem; }
.verdict h2 { color: var(--verdict); font-size: clamp(1.12rem, 2.5vw, 1.4rem); letter-spacing: -.02em; }
.verdict .next-step { margin-top: .28rem; color: var(--text); }
.verdict .next-step a { font-weight: 650; }
.review-grid { display: grid; grid-template-columns: 1fr 1fr; }
.review-grid > section { min-width: 0; padding: 1rem 1.1rem; }
.review-grid > section + section { border-left: 1px solid var(--line); }
.section-title { margin-bottom: .55rem; font-size: 1rem; letter-spacing: -.01em; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: .85rem; }
th, td { padding: .53rem .38rem; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
tr:last-child > * { border-bottom: 0; }
thead th { color: var(--muted); font-size: .73rem; font-weight: 650; }
thead .field { width: 27%; }
tbody th { color: var(--muted); font-size: .82rem; font-weight: 550; }
th:first-child { padding-left: 0; }
td:last-child { padding-right: 0; }
.different code { color: var(--red); font-weight: 660; }
.difference-label { display: block; color: var(--red); font-size: .72rem; }
.pid-note { margin-top: .45rem; color: var(--muted); font-size: .78rem; }
.source-empty, .source-note { color: var(--muted); font-size: .86rem; }
.source-request, .log-block, .source-empty {
  padding: .6rem .7rem;
  border: 1px solid var(--line);
  border-radius: .4rem;
  background: var(--background);
}
.source-request { margin-bottom: .5rem; }
.source-request > code, .log-block pre { display: block; font-size: .76rem; }
.source-label {
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  align-items: baseline;
  column-gap: .55rem;
  margin-bottom: .25rem;
  color: var(--muted);
  font-size: .75rem;
  font-weight: 670;
}
.source-label span { color: var(--link); }
.log-block + .log-block { margin-top: .4rem; }
.log-event { border-left: 3px solid var(--green); }
.log-block pre { white-space: pre-wrap; overflow-wrap: anywhere; }
.source-note { margin-bottom: .4rem; }
.panel-footer {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: .55rem 1rem;
  border-top: 1px solid var(--line);
  padding: .7rem 1.1rem;
  color: var(--muted);
  font-size: .81rem;
}
.panel-footer summary { width: fit-content; cursor: pointer; }
.panel-footer details { flex: 1 0 55%; }
.panel-footer ul { margin: .55rem 0 0; padding-left: 1.25rem; overflow-wrap: anywhere; }
.panel-footer li + li { margin-top: .45rem; }
.panel-footer strong { color: var(--text); }
.receipts { display: flex; gap: 1rem; flex-wrap: wrap; }
.closing { color: var(--muted); font-size: .79rem; }
@media (max-width: 740px) {
  .review-grid { grid-template-columns: 1fr; }
  .review-grid > section + section { border-left: 0; border-top: 1px solid var(--line); }
}
@media (max-width: 480px) {
  main { padding-top: 1rem; }
  .case-tabs { grid-auto-flow: row; margin-top: 1.1rem; gap: .35rem; }
  .case-tab { min-height: 2.8rem; }
  .review-grid > section, .panel-footer { padding-right: .8rem; padding-left: .8rem; }
}
@media print {
  :root { color-scheme: light; --background: white; --surface: #f3f5f8; --panel: white;
    --text: black; --muted: #333; --link: #173a6a; --red: #8c2020; --green: #07542e; --amber: #664300; }
  main { padding: 0; }
  .case-tabs { display: none; }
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
        location = f'{_html(record["source"])}:{_html(record["line"])}'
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
    if sample:
        collection = '<span class="collection synthetic">Synthetic fixtures</span>'
    else:
        provenance = 'Replay of QNX 8.0 capture' if replay else 'Recorded on QNX 8.0'
        mode = {"reboot": "Guest reboot", "restart": "App restart"}.get(next(iter(capture_modes))) if len(capture_modes) == 1 else None
        collection = f'<span class="collection">{provenance}{f" · {mode}" if mode else ""}</span>'
    closing = ('The replay receipt lists the SHA-256 of the normalized records and the original export separately.'
               if replay else 'The verdict covers the captures supplied in this packet.')
    companion = ('<p class="closing"><a href="wrong-boot/index.html#case-2">Try the earlier two-boot control</a>. '
                 'That capture includes a labelled synthetic same-PID comparison.</p>' if wrong_boot else "")
    script_hash = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode('ascii')
    switcher = (f'<nav class="case-tabs" aria-label="Evidence cases">{"".join(tabs)}</nav>'
                f'{"".join(panels)}<script>{SCRIPT}</script>' if tabs else '<p>No cases to review.</p>')

    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'">
<title>Incident Handoff · QNX Evidence Review</title>
<style>{STYLE}</style>
</head>
<body><main>
<header class="hero">
<p class="eyebrow technical"><span>QNX 8.0 / Slog2 evidence review</span>{collection}</p>
<h1>Incident Handoff</h1>
<p class="intro">Find the QNX log from the app instance that actually failed.</p>
</header>
{switcher}
{companion}
<p class="closing">{closing}</p>
</main></body>
</html>
'''
