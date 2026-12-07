"""Offline HTML review page. Every value derived from a record is escaped as text.

Presentation only: this module reads the casebook and the gate's own evaluation. It never
records, merges or reinterprets evidence. The page is a review queue with one focus view per
obligation; source records and the audit trail open on demand. Drafts it offers are plain text
for the owner to send in conversation. Nothing on the page records or approves anything.
"""
import base64
import hashlib
import json
import re
from pathlib import Path
from html import escape

from .store import Invalid, digest, environment, harness, raw_digest


def esc(value):
    return escape(str(value), quote=True)


# ---------------------------------------------------------------- vocabulary

FINDING = {'met': ('Met', 'good'), 'unmet': ('Not met', 'bad'),
           'undetermined': ('Undetermined', 'warn'), 'inapplicable': ('Not applicable', 'neutral')}
DECISION = {'met': ('Accepted as met', 'good'), 'unmet': ('Judged not met', 'bad'),
            'more-evidence': ('More evidence requested', 'warn'), 'declined': ('Declined', 'bad'),
            'undetermined': ('Judged undetermined', 'warn')}
OUTCOME = {'pass': ('Passed', 'good'), 'fail': ('Failed', 'bad'), 'timeout': ('Timed out', 'bad'),
           'error': ('Errored', 'bad'), 'missing': ('Not run', 'warn')}
APPLIES = {'merge': 'Applies from merge', 'release': 'Applies at release',
           'inapplicable': 'Not applicable', 'unknown': 'Scope not decided'}
METHOD = {
    'digest': 'Compares the SHA-512 of {file} with a pinned value.',
    'orderly': 'Exercises the explicit exit command only.',
    'crash': 'Exercises a forced process termination after two acknowledged saves.',
}
# (substring of the gate's reason, short title, plain explanation)
RULES = [
    ('SDLC-008', 'No owner decision', 'The owner has not recorded a decision on this exact candidate and evidence.'),
    ('SDLC-011', 'Second investigation missing', 'Policy requires initial findings from at least two distinct models.'),
    ('SDLC-009', 'Confirmed violation', 'A human recorded an in-scope violation. Acceptance cannot waive it.'),
    ('SDLC-039', 'Check not authorized', 'A required check lacks an independent review or explicit human approval.'),
    ('SDLC-041', 'Required check did not pass', 'The latest run of an approved check on this candidate did not pass.'),
    ('SDLC-015', 'Owner did not accept', 'The recorded owner decision is something other than “met”.'),
    ('SDLC-029', 'Decision predates new findings', 'Findings arrived after the owner decided; the decision no longer covers them.'),
    ('SDLC-042', 'Scope not decided', 'No one has recorded when this obligation starts to bind.'),
    ('Open material doubt', 'Unanswered material doubt', 'An investigator raised a material doubt the owner has not answered.'),
    ('policy or register is stale', 'Candidate out of date', 'The register or policy changed after this candidate was frozen.'),
    ('Verification machinery', 'Verifier or environment changed',
     'The verifier code or operating environment differs from what was recorded when this candidate was frozen.'),
    ('superseded', 'Newer candidate exists', 'A later candidate was frozen on this branch.'),
    ('No ratified obligations', 'Nothing ratified', 'The register has no ratified obligations.'),
]
TRUST = [
    'Ratified intent becomes numbered obligations.',
    'The operator freezes exact source bytes, environment and verifier identity as a candidate.',
    'Independent investigators examine the same frozen packet in separate initial contexts.',
    'Approved checks run on the frozen bytes; every outcome is kept.',
    'The owner judges each obligation against the exact evidence set.',
    'The gate lists blockers for the requested action. This page only reads that record.',
]
LIMITS = ('Cache disabled; every acceptance is fresh. Process isolation, reviewer identity, independent '
          'contexts, branch history and protection of the local operator account require external controls. '
          'Mechanical eligibility has local prototype scope.')

HEX = re.compile(r'(?<![0-9A-Za-z])[0-9a-f]{40,}(?![0-9A-Za-z])')
CODE = re.compile(r'(import |from \S+ import |def |class |for |while |with |if |elif |else:|try:|except|'
                  r'print\(|return |#!|\s{2,}\S)')


# ---------------------------------------------------------------- primitives

def badge(text, tone):
    return f'<span class="pill {tone}">{esc(text)}</span>'


def labelled(mapping, key):
    text, tone = mapping.get(key, (str(key), 'neutral'))
    return badge(text, tone)


def inline(text):
    """Escaped text with long hex identifiers visually shortened. The full value stays in the DOM."""
    return HEX.sub(lambda m: f'<span class="hash" title="{m.group(0)}">{m.group(0)}</span>', esc(text))


def ident(value, label='identifier'):
    value = str(value)
    if len(value) <= 20:
        return f'<code>{esc(value)}</code>'
    return (f'<details class="ident"><summary><code>{esc(value[:12])}…</code>'
            f'<span class="sr"> show full {esc(label)}</span></summary><code class="full">{esc(value)}</code></details>')


def prose(text, script='Script'):
    """Paragraphs, with any trailing code block moved into a labelled disclosure."""
    lines = str(text).split('\n')
    start = next((i for i, line in enumerate(lines) if CODE.match(line)), None)
    head = lines if start is None else lines[:start]
    out = ''.join('<p>' + inline(line) + '</p>' for line in head if line.strip())
    if start is not None:
        code = '\n'.join(lines[start:])
        n = code.count('\n') + 1
        out += (f'<details class="script"><summary>{esc(script)} · {n} line{"s" if n != 1 else ""}</summary>'
                f'<pre><code>{esc(code)}</code></pre></details>')
    return out or '<p class="muted">Empty.</p>'


def human_key(key):
    return str(key).replace('_', ' ').replace('-', ' ').capitalize()


def value_code(value):
    return '<code>' + esc(json.dumps(value, ensure_ascii=False)) + '</code>'


def data_view(value):
    """Readable rendering of arbitrary structured data without a raw JSON dump."""
    if value is None:
        return '<span class="muted">None</span>'
    if isinstance(value, bool):
        return badge('Yes', 'good') if value else badge('No', 'neutral')
    if isinstance(value, (int, float)):
        return esc(value)
    if isinstance(value, str):
        if HEX.fullmatch(value):
            return ident(value)
        return prose(value) if '\n' in value else inline(value)
    if isinstance(value, dict):
        if not value:
            return '<span class="muted">None</span>'
        return '<dl class="kv">' + ''.join(f'<dt>{esc(human_key(k))}</dt><dd>{data_view(v)}</dd>'
                                          for k, v in value.items()) + '</dl>'
    if isinstance(value, list):
        if not value:
            return '<span class="muted">None</span>'
        if all(isinstance(v, dict) for v in value):
            return table(value)
        return '<ul>' + ''.join('<li>' + data_view(v) + '</li>' for v in value) + '</ul>'
    return inline(value)


def table(records, caption=None, labels=None):
    labels = labels or {}
    columns = []
    for record in records:
        columns += [k for k in record if k not in columns]
    head = ''.join(f'<th scope="col">{esc(labels.get(c, human_key(c)))}</th>' for c in columns)
    body = ''.join('<tr>' + ''.join(f'<td data-label="{esc(labels.get(c, human_key(c)))}">{data_view(r.get(c))}</td>'
                                    for c in columns) + '</tr>' for r in records)
    cap = f'<caption>{esc(caption)}</caption>' if caption else ''
    return (f'<div class="table" role="region" tabindex="0" aria-label="{esc(caption or "Table")}">'
            f'<table class="stack">{cap}<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')


def explain(reason):
    for key, title, plain in RULES:
        if key in reason:
            detail = reason.split(' · ', 2)[-1] if key in ('Open material doubt', 'SDLC-009') else ''
            return title, plain, detail
    return 'Blocking condition', 'The gate reported this condition.', ''


def blocker(reason):
    title, plain, detail = explain(reason)
    quote = f'<blockquote>{inline(detail)}</blockquote>' if detail else ''
    return (f'<li><strong>{esc(title)}</strong> — {esc(plain)}{quote}'
            f'<p class="gate">Gate reason: {inline(reason)}</p></li>')


def titles(reasons):
    """Short, de-duplicated blocker titles in first-seen order."""
    counts = {}
    for reason in reasons:
        t = explain(reason)[0]
        counts[t] = counts.get(t, 0) + 1
    return [t + (f' ×{n}' if n > 1 else '') for t, n in counts.items()]


def plural(n, word, many=None):
    return f'{n} {word if n == 1 else (many or word + "s")}'


# ---------------------------------------------------------------- evidence views

def parse_steps(observation):
    try:
        steps = json.loads(observation)
    except (TypeError, ValueError):
        return None
    return steps if isinstance(steps, list) else None


def run_brief(observation):
    """One line: what the check read back versus what it expected, when the run records it."""
    steps, last = parse_steps(observation), None
    for step in steps or []:
        if isinstance(step, dict) and set(step) == {'acknowledgement', 'expected'}:
            last = step['expected']
        if isinstance(step, dict) and set(step) == {'relaunched_read'} and last is not None:
            got = step['relaunched_read']
            value = got.get('value') if isinstance(got, dict) else got
            return f'Read back {value_code(value)}; expected the last saved value {value_code(last)}.'
    return ''


def replay_steps(observation):
    steps = parse_steps(observation)
    if steps is None:
        return prose(observation)
    out, last = [], None
    for step in steps:
        keys = set(step) if isinstance(step, dict) else None
        if keys == {'acknowledgement', 'expected'}:
            last = step['expected']
            ok = step['acknowledgement'] == {'saved': last}
            out.append(f'Saved {value_code(last)}; the tool acknowledged {value_code(step["acknowledgement"])} '
                       + badge('as expected' if ok else 'unexpected reply', 'good' if ok else 'bad'))
        elif keys == {'termination', 'returncode'}:
            how = {'orderly': 'sent the exit command', 'crash': 'force-killed the process'}
            out.append(f'Ended the writer: {esc(how.get(step["termination"], step["termination"]))}; '
                       f'exit status {value_code(step["returncode"])}')
        elif keys == {'relaunched_read'}:
            got = step['relaunched_read']
            value = got.get('value') if isinstance(got, dict) else got
            ok = isinstance(got, dict) and last is not None and value == last
            out.append(f'Relaunched and read back {value_code(value)}'
                       + (f'; expected {value_code(last)} ' + badge('match' if ok else 'mismatch', 'good' if ok else 'bad')
                          if last is not None else ''))
        else:
            out.append(data_view(step))
    return '<ol class="steps">' + ''.join('<li>' + s + '</li>' for s in out) + '</ol>'


def check_card(book, cid, req, name):
    check = book.checks[name]
    pid = digest(check)
    review, approval = book.reviews.get(pid), book.approvals.get(pid)
    runs = [r for r in book.observations(cid, req) if r['name'] == name]
    latest = runs[-1] if runs else None
    what = METHOD.get(check['method'], 'Fixed method {method} on {file}.').format(file=check['file'], method=check['method'])
    brief = run_brief(latest['observation']) if latest else 'Not run on this candidate.'
    history = ''.join(
        f'<li>{labelled(OUTCOME, r["outcome"])} <span class="muted">'
        f'{"latest · counts for the gate" if i == len(runs) - 1 else "earlier run · retained"}</span>'
        f'{replay_steps(r["observation"])}</li>' for i, r in enumerate(runs))
    auth = ('<dl class="kv">'
            '<dt>Reviewed by</dt><dd>' + (f'{esc(review["actor"])}{prose(review["rationale"])}' if review else badge('Missing', 'bad')) +
            '</dd><dt>Approved by</dt><dd>' + (f'{esc(approval["actor"])}{prose(approval["rationale"])}' if approval else badge('Missing', 'bad')) +
            f'</dd><dt>Procedure</dt><dd>{ident(pid, "procedure digest")}</dd>'
            f'<dt>Pinned file</dt><dd>{ident(check["expected"], "pinned digest")}</dd>'
            f'<dt>Verifier at registration</dt><dd>{ident(check["harness"], "verifier digest")}</dd></dl>')
    nameplate = 'Approved test' if approval else 'Proposed test'
    return (f'<article class="check"><details><summary>{nameplate} · {esc(name)} · '
            f'{esc(OUTCOME[latest["outcome"] if latest else "missing"][0])}</summary><p>{brief}</p>'
            f'{"<ol class=runs>" + history + "</ol>" if runs else ""}{auth}</details><p>{esc(what)}</p></article>')


def short_excerpt(text, limit=175):
    line = next((line.strip() for line in str(text).splitlines() if line.strip()), '')
    if len(line) <= limit:
        return line
    sentence = re.search(r'[.!?](?=\s)', line[:limit])
    return line[:sentence.end()] if sentence else line[:limit].rsplit(' ', 1)[0] + '…'


def finding_card(f, fid, parent=None, note=None):
    kind = 'Initial finding' if f['initial'] else 'Follow-up'
    respond = (f'<p class="muted small">Responds to {esc(parent or "an earlier finding")}’s finding.</p>' if f['parent'] else '')
    doubts = ''
    if f['doubts']:
        doubts = '<ul class="doubts">' + ''.join(
            f'<li>{badge("Material doubt" if d["material"] else "Doubt", "warn" if d["material"] else "neutral")} {inline(d["concern"])}</li>'
            for d in f['doubts']) + '</ul>'
    fields = [('Mechanism', f['mechanism']), ('Observations', f['observations']), ('Assumptions', f['assumptions']),
              ('Limitations', f['limitations']), ('What could make this wrong', f['challenge']),
              ('Controls', f['controls'])]
    full = ''.join(f'<h5>{esc(t)}</h5>{prose(v, "Reproduction script")}' for t, v in fields)
    if f['doubts']:
        full += '<h5>Doubt records</h5><ul>' + ''.join(
            f'<li><code>{esc(d["id"])}</code> · about {inline(d["target"])} · '
            f'{"material" if d["material"] else "not material"}</li>' for d in f['doubts']) + '</ul>'
    full += (f'<dl class="kv"><dt>Model</dt><dd><code>{esc(f["model"])}</code></dd><dt>Run</dt><dd><code>{esc(f["run"])}</code></dd>'
             f'<dt>Finding</dt><dd>{ident(fid, "finding digest")}</dd>'
             + (f'<dt>Parent</dt><dd>{ident(f["parent"], "parent digest")}</dd>' if f['parent'] else '') + '</dl>')
    display_model = {'gpt-6.2-sol': 'GPT-6.2 Sol', 'gpt-6.2-astra': 'GPT-6.2 Astra'}.get(f['model'], f['model'])
    observed = note['observed'] if note else short_excerpt(f['observations'])
    interpretation = note['interpretation'] if note else short_excerpt(f['argument'])
    limit = note['limit'] if note else short_excerpt(f['limitations'])
    presentation = 'Presentation summary' if note else 'Excerpts'
    return (f'<article class="card finding" aria-label="{esc(f["investigator"])} {esc(kind.lower())}">'
            f'<header><p class="who">{esc(display_model)}</p>'
            f'<span class="assessment">{esc(FINDING[f["assessment"]][0])}</span></header>{respond}'
            f'<p>{inline(observed)}</p><p class="interpretation">{inline(interpretation)}</p>'
            f'<details id="finding-{esc(fid)}"><summary>View argument and evidence</summary>'
            f'<p><b>Test limits</b> · {inline(limit)}</p>'
            f'<p class="muted small">{presentation} above. Original submission from {esc(f["investigator"])} follows.</p>'
            f'<h5>Original argument</h5>{prose(f["argument"])}'
            f'{doubts}{full}</details></article>')


def proposal_view(book, pid, p):
    current = p['base'] == digest(book.register)
    status = badge('Open · not ratified', 'warn') if current else badge('Not current · register changed since', 'neutral')
    changes = []
    for key, noun in (('intents', 'Intent'), ('requirements', 'Obligation')):
        old, new = book.register[key], p['register'][key]
        for name in sorted(set(old) | set(new)):
            if old.get(name) != new.get(name):
                changes.append({'item': f'{noun} {name}', 'current': old.get(name), 'proposed': new.get(name)})
    diff = table(changes, 'Differences from the current register',
                 {'item': 'Item', 'current': 'Current text', 'proposed': 'Proposed text'}) if changes else \
        '<p>No textual differences from the current register.</p>'
    return (f'<li><p>{status} {inline(p["explanation"])}</p>{diff}'
            f'<div class="muted small">Proposal {ident(pid, "proposal digest")}</div></li>')


# ---------------------------------------------------------------- cases

def build_case(book, cid, req, row):
    fs = book.submissions(cid, req)
    d = book.decision(cid, req)
    doubts = book.doubts(cid, req)
    stale = bool(d and d['investigations'] != book.investigation_set(cid, req))
    answered = {} if stale else (d or {}).get('answered', {})
    open_doubts = [(k, v) for k, v in doubts.items() if v['material'] and k not in answered]
    checks = book.bindings.get(req, {}).get('checks', [])
    outcomes = {}
    for name in checks:
        runs = [r for r in book.observations(cid, req) if r['name'] == name]
        outcomes[name] = runs[-1]['outcome'] if runs else 'missing'
    violations = [v for v in book.violations if (v['candidate'], v['requirement']) == (cid, req)]

    return dict(req=req, row=row, fs=fs, d=d, doubts=doubts, open=open_doubts,
                outcomes=outcomes, stale=stale, violations=violations)


# Editorial labels for the two ratified demo statements. The full wording remains
# visible on the case. An edited or unfamiliar statement uses its own wording.
CASE_NAMES = {
    "After an orderly exit and relaunch, the tool MUST return the last setting it acknowledged as saved.": "Orderly restart",
    "After a process crash and relaunch, the tool MUST return the last setting it acknowledged as saved.": "Crash recovery",
}


# ---------------------------------------------------------------- page

CSS = '''
:root{color-scheme:light dark;--bg:#f7f7f4;--panel:#fff;--ink:#141a19;--muted:#5a6663;--line:#dfe3e0;--soft:#eef1ef;
--accent:#1f5fae;--accent-ink:#fff;--good:#17603d;--good-bg:#e4f3ea;--bad:#9b2216;--bad-bg:#fbe9e6;--warn:#7a5200;--warn-bg:#fcf1d6;
--neutral:#46524f;--neutral-bg:#eceeed;--focus:#1f5fae;--radius:12px}
@media (prefers-color-scheme:dark){:root{--bg:#111514;--panel:#1a201e;--ink:#e8eeeb;--muted:#a3b0ab;--line:#2f3936;--soft:#222a28;
--accent:#8fc1ff;--accent-ink:#0b1a2c;--good:#9ddfb8;--good-bg:#173526;--bad:#ffb1a6;--bad-bg:#43201b;--warn:#f3d27f;--warn-bg:#3b3012;
--neutral:#c6d0cc;--neutral-bg:#29322f;--focus:#8fc1ff}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Instrument Sans",system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:var(--accent)}:focus-visible{outline:3px solid var(--focus);outline-offset:2px;border-radius:4px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
main{max-width:960px;margin:auto;padding:20px 16px 72px}
p,li,dd,blockquote{overflow-wrap:anywhere}td{overflow-wrap:break-word}p{margin:.4em 0}
h1,h2,h3,h4,h5{line-height:1.2;margin:0}
code,pre{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}code{background:var(--soft);padding:0 .3em;border-radius:4px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--soft);padding:.8em;border-radius:8px}pre code{padding:0;background:none}
.muted{color:var(--muted)}.small{font-size:.875rem}
.topbar{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1rem;justify-content:space-between;font-size:.9rem;color:var(--muted);margin-bottom:28px}
.topbar strong{color:var(--ink)}
.fixture{background:var(--warn-bg);color:var(--warn);border-radius:8px;padding:.5rem .8rem;font-size:.9rem;font-weight:600;margin:0 0 20px}
.pill{display:inline-block;font-size:.78rem;font-weight:650;line-height:1.4;padding:.1em .6em;border-radius:999px;white-space:nowrap}
.good{color:var(--good);background:var(--good-bg)}.bad{color:var(--bad);background:var(--bad-bg)}
.warn{color:var(--warn);background:var(--warn-bg)}.neutral{color:var(--neutral);background:var(--neutral-bg)}
.hero{padding:8px 0 28px}.hero h1{font-size:clamp(28px,5vw,44px);letter-spacing:-.01em;margin:.25em 0 .3em;max-width:22ch}
.hero h1{font-family:"Charter",Georgia,serif;font-weight:550;letter-spacing:-.035em}.hero .lede{font-size:1.1rem;color:var(--muted);max-width:60ch}
.cta{display:inline-flex;align-items:center;gap:.5em;margin-top:18px;background:var(--accent);color:var(--accent-ink);text-decoration:none;
font-weight:650;padding:.8em 1.3em;border-radius:10px;font-size:1.05rem}.cta:hover{filter:brightness(1.08)}
.notice{border-left:4px solid var(--bad);background:var(--panel);border-radius:8px;padding:.7rem 1rem;margin:18px 0 0;max-width:70ch}
.queue h2{font-size:1rem;margin:24px 0 4px}
.queue ol{list-style:none;margin:0;padding:0;border-top:1px solid var(--line)}
.qgo{grid-column:2;grid-row:1/3;align-self:center;color:var(--accent)}.qitem+.qitem{border-top:1px solid var(--line)}
.qitem a{display:grid;grid-template-columns:1fr auto;gap:.2rem 1rem;padding:12px 4px;color:inherit;text-decoration:none}
.qitem a:hover{background:var(--soft)}.qtitle{font-weight:600;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.qmeta{grid-column:1;font-size:.88rem;color:var(--muted)}.qitem .pill{grid-row:1;grid-column:2;align-self:start}
.qid{font-weight:700;color:var(--muted);margin-right:.4em}
.filter{margin:24px 0 0}.filter input{width:100%;font:inherit;padding:.6rem .8rem;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--ink)}
.foot{margin-top:40px;font-size:.92rem;display:flex;flex-wrap:wrap;gap:.4rem 1.4rem}
.home{display:block}.view{display:none}.view:target{display:block}.view:focus{outline:none}main:has(.view:target) .home{display:none}
.casebar{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;justify-content:space-between;font-size:.92rem;margin-bottom:22px}
.casebar .pos{color:var(--muted)}.casebar .step{display:flex;gap:.4rem}
.btn{display:inline-block;border:1px solid var(--line);background:var(--panel);color:var(--ink);text-decoration:none;padding:.4em .85em;border-radius:8px;font:inherit;font-weight:600;cursor:pointer}
.btn[aria-disabled=true]{opacity:.45;pointer-events:none}
.kicker{font-size:.88rem;color:var(--muted);display:flex;flex-wrap:wrap;gap:.4rem .7rem;align-items:center}
.view h2{font-size:clamp(22px,3.6vw,30px);margin:.35em 0 .2em;max-width:36ch}
.issue{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:16px 18px;margin:20px 0}
.issue .sum{font-weight:600}.issue blockquote{margin:.6rem 0 0;font-size:1.12rem;line-height:1.45}.issue cite{display:block;font-style:normal;font-size:.85rem;color:var(--muted);margin-top:.3rem}
.section-label{font-size:.8rem;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:28px 0 10px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(280px,100%),1fr));gap:12px;align-items:start}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px}
.card header{display:flex;gap:.5rem;justify-content:space-between;align-items:flex-start;margin-bottom:.3rem}
.who{font-weight:650;margin:0}.result{font-size:.95rem}.argument{font-size:1rem}
ul.doubts{list-style:none;padding:0;margin:.6rem 0 0}ul.doubts li{margin:.3rem 0;font-size:.92rem}
details{margin:.5rem 0 0}summary{cursor:pointer;font-weight:600;color:var(--accent);font-size:.92rem}
details[open]>summary{margin-bottom:.4rem}
details.ident{display:inline-block;margin:0}details.ident summary{color:inherit;font-weight:400;display:inline}details.ident .full{display:block;overflow-wrap:anywhere;margin-top:.2rem}
.card h5{font-size:.78rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:.9rem 0 .2rem}
.hash{display:inline-block;max-width:12ch;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;font-family:ui-monospace,monospace;font-size:.9em}
.decide{background:var(--panel);border:2px solid var(--accent);border-radius:var(--radius);padding:16px 18px;margin-top:28px}
.decide h3{font-size:1.15rem;margin-bottom:.3rem}.decide textarea{width:100%;min-height:4.5rem;font:inherit;padding:.7rem;border:1px solid var(--line);border-radius:8px;background:var(--soft);color:var(--ink);resize:vertical}
.decide .row{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center;margin-top:.5rem}
.blocks{margin:.4rem 0;padding-left:1.1rem}
.audit{margin-top:28px;border-top:1px solid var(--line);padding-top:12px}
.audit>details>summary{font-size:1rem}.audit ul{padding-left:1.1rem}
.gate{font-size:.82rem;color:var(--muted);margin:.2rem 0 .6rem}blockquote{margin:.3rem 0;padding-left:.8rem;border-left:3px solid var(--line)}
dl.kv{display:grid;grid-template-columns:minmax(8rem,max-content) 1fr;gap:.3rem 1rem;margin:.6rem 0}dl.kv dt{color:var(--muted);font-weight:600}dl.kv dd{margin:0}
ol.steps,ol.runs{padding-left:1.3rem}
.table{overflow-x:auto;margin:.6rem 0;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
table{border-collapse:collapse;width:100%;font-size:.92rem}caption{text-align:left;font-weight:650;padding:.6rem .8rem}
th,td{text-align:left;vertical-align:top;padding:.55rem .75rem;border-top:1px solid var(--line)}thead th{background:var(--soft);border-top:0}
td ul{margin:0;padding-left:1.1rem}
.page h2{font-size:1.6rem;margin:.2em 0 .6em}.page h3{font-size:1.05rem;margin:1.6em 0 .5em}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:14px 18px;margin:.6rem 0}
@media (max-width:640px){table.stack thead{position:absolute;left:-9999px}table.stack,table.stack tbody,table.stack tr,table.stack td{display:block;width:100%}
table.stack tr{border-top:1px solid var(--line);padding:.4rem 0}table.stack td{border:0;padding:.25rem .75rem}
table.stack td::before{content:attr(data-label);display:block;font-size:.72rem;font-weight:650;color:var(--muted);text-transform:uppercase}
dl.kv{grid-template-columns:1fr}dl.kv dd{margin-bottom:.4rem}.qitem a{grid-template-columns:1fr}.qitem .pill{grid-row:auto;grid-column:1;justify-self:start}}
.view:not(.page){max-width:800px;margin:auto}.view>h3{margin:1.45rem 0 .35rem;font-size:1.1rem}
.casehead h2{font-family:Charter,Georgia,serif;font-weight:550;letter-spacing:-.025em;font-size:clamp(1.8rem,4vw,2.6rem);max-width:none}
.case-status{font-weight:650;color:var(--muted)}.statement{color:var(--muted);font-size:.98rem}
.story{font-size:1.08rem;max-width:68ch}.agent-note{padding:.65rem .9rem;border-left:3px solid var(--warn);background:var(--warn-bg);margin:.9rem 0;font-size:.88rem}
.agent-note b{color:var(--warn)}.investigations{margin-bottom:1rem}.finding{border:0;border-top:1px solid var(--line);border-radius:0;padding:.68rem 0;background:transparent}
.finding header{align-items:baseline}.finding .who small{color:var(--muted);font-weight:400}.assessment{font-weight:650;font-size:.87rem}
.interpretation{color:var(--muted)}.check{border-left:3px solid var(--line);padding:.65rem .9rem;background:var(--soft)}
.check p{margin:.2em 0}.decide{border:1px solid var(--line);margin-top:1.3rem}.decide fieldset{margin:.7rem 0;padding:0;border:0}
.jump{font:inherit;font-weight:600;color:var(--accent);border:0;background:none;padding:.3rem 0;cursor:pointer}.choice{display:block;padding:.35rem .2rem;cursor:pointer}.choice input{accent-color:var(--accent)}
.decide .btn{background:var(--accent);color:var(--accent-ink);border-color:var(--accent)}.decide .row{margin-top:.6rem}
.human{border-left:3px solid var(--accent);padding-left:.7rem}.observed{padding-left:1.2rem}
@media print{.view,.home{display:block!important}.cta,.casebar,.filter,button{display:none!important}.view{break-before:page}}
'''

SCRIPT = ("(function(){var f=document.getElementById('filter'),s=document.getElementById('filter-status');"
          "if(f){f.addEventListener('input',function(){var q=f.value.trim().toLowerCase(),n=0,t=0;"
          "document.querySelectorAll('.qitem').forEach(function(r){var hit=!q||r.textContent.toLowerCase().indexOf(q)>=0;"
          "r.hidden=!hit;t++;if(hit)n++;});"
          "document.querySelectorAll('details.overflow-cases').forEach(function(d){"
          "if(q){if(!('previous' in d.dataset))d.dataset.previous=String(d.open);"
          "d.hidden=!d.querySelector('li:not([hidden])');d.open=!d.hidden;}"
          "else{d.hidden=false;if('previous' in d.dataset){d.open=d.dataset.previous==='true';delete d.dataset.previous;}}});"
          "s.textContent=q?n+' of '+t+' criteria match':'';});}"
          "document.querySelectorAll('button[data-jump]').forEach(function(b){b.hidden=false;"
          "b.addEventListener('click',function(){document.getElementById(b.dataset.jump).focus();});});"
          "document.querySelectorAll('button[data-copy]').forEach(function(b){b.hidden=false;"
          "b.addEventListener('click',function(){var t=document.getElementById(b.dataset.copy),status=b.nextElementSibling;"
          "var option=b.closest('.decide').querySelector('input:checked');var reply=[option&&option.value,t.value.trim()].filter(Boolean).join(' ');if(!reply){status.textContent='Choose a response or write your own.';t.focus();return;}"
          "var text=reply+'\\n\\n'+b.dataset.context;"
          "var done=function(){status.textContent='Copied with the case reference. Paste into the conversation.';};"
          "var legacy=function(){var a=t.nextElementSibling;if(!a||!a.classList.contains('manual-copy')){a=document.createElement('textarea');a.className='manual-copy';a.setAttribute('aria-label','Reply with case reference');t.after(a);}a.value=text;a.select();"
          "try{if(document.execCommand('copy')){a.remove();done();return;}}catch(e){}"
          "status.textContent='Select and copy the prepared reply.';a.readOnly=true;};"
          "if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(done,legacy);}else{legacy();}});});"
          "})();")

GROUPS = [('clarify', 'Needs clarification'), ('scope', 'Scope to define'), ('judgment', 'Needs your interpretation'), ('ready', 'Ready for acceptance'),
          ('violation', 'Confirmed violations'), ('reported', 'Reported failures'), ('evidence', 'Needs evidence'),
          ('stale', 'Previously accepted · stale'), ('refresh', 'Verification pending'),
          ('accepted', 'Accepted'), ('decided', 'Other owner decisions'), ('later', 'Not binding for this action')]


def review_group(c, issues, note, previously_met):
    d = c['d']
    if c['violations'] or (d and not c['stale'] and d['assessment'] == 'unmet'):
        return 'violation'
    if c['row']['first'] == 'unknown':
        return 'scope'
    if previously_met and (not d or (d['assessment'] == 'met' and (issues or c['stale']))):
        return 'stale'
    if d and not c['stale']:
        if d['assessment'] == 'met':
            return 'accepted' if not issues and not c['row']['reasons'] and all(v == 'pass' for v in c['outcomes'].values()) else 'evidence'
        if d['assessment'] == 'more-evidence':
            return 'evidence'
        return 'decided'
    if not c['row']['binding']:
        return 'later'
    if note and note['kind'] == 'clarify' and c['open']:
        return 'clarify'
    if any(f['assessment'] == 'unmet' for f in c['fs']) or 'fail' in c['outcomes'].values():
        return 'reported'
    if issues:
        return 'refresh'
    if c['open'] and all(r.startswith(('Open material doubt', 'SDLC-008', 'SDLC-029')) for r in c['row']['reasons']):
        return 'judgment'
    if any(not r.startswith('SDLC-008') and not r.startswith('SDLC-029') for r in c['row']['reasons']):
        return 'evidence'
    return 'ready'


def response_options(group, note, stale):
    if note and group in ('clarify', 'reported'):
        return note['question'], note['choices']
    choices = {
        'judgment': ('Does the open concern change your confidence?', ['I need this concern tested.', 'I can explain why the concern is resolved.']),
        'scope': ('When should this criterion apply?', ['Bind at development merge.', 'Bind at release.', 'Discuss applicability.']),
        'ready': ('Are you confident this criterion is met?', ['I have enough evidence to accept this criterion.', 'Request more evidence.']),
        'reported': ('What follow-up would help?', ['Investigate the reported failure.', 'Repair the behavior and retest.', 'Request more evidence.']),
        'violation': ('What should the agents do next?', ['Repair the confirmed violation and retest.', 'Propose a requirement revision.']),
        'evidence': ('What evidence is missing?', ['Test the unresolved concern.', 'Investigate an additional scenario.']),
    }
    if group in choices:
        return choices[group]
    if stale or group in ('stale', 'refresh'):
        return 'Anything else you want the agents to test?', ['Include an additional scenario.']
    return 'Any follow-up?', ['Request a new investigation.', 'Clarify the requirement.']


def load_review_notes():
    # Optional editorial layer. A summary only applies to the reviewed snapshot,
    # obligation revision and exact evidence set. Unannotated cases render normally.
    path = Path(__file__).resolve().parent / 'assets' / 'settings-review.json'
    return json.loads(path.read_text()) if path.is_file() else {}



def render(book, cid, action, extra=None, review_notes=None):
    issues, rows = book.evaluate(cid, action, harness(), environment())
    candidate = book.candidates[cid]
    register = book.register
    branch = candidate['branch']
    blocks = issues + [k + ' · ' + r for k, row in rows.items() for r in row['reasons']]
    eligible = not blocks
    by_id = {digest(f): f for f in book.findings.values()}

    cases = {req: build_case(book, cid, req, row) for req, row in rows.items()}
    notes = load_review_notes() if review_notes is None else review_notes
    notes = notes.get('cases', {}) if notes.get('candidate') == cid else {}
    past_met = {d['requirement'] for d in book.decisions if d['assessment'] == 'met'
                and book.candidates[d['candidate']]['branch'] == branch}
    for req, c in cases.items():
        n = notes.get(req)
        if n and (n['revision'] != book.revision(req) or n['evidence'] != book.evidence_set(cid, req)):
            n = None
        c['note'] = n
        c['group'] = review_group(c, issues, n, req in past_met)
        c['state'] = n['status'] if n and c['group'] == n['kind'] else dict(GROUPS)[c['group']]
    grouped = {g: [r for r,c in cases.items() if c['group'] == g] for g, _ in GROUPS}
    order = [r for group in grouped.values() for r in group]
    status = ('Eligible' if eligible else 'Blocked') + (' · fixture only' if book.fixture else '')

    out = [f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-FILTERHASH'; base-uri 'none'; form-action 'none'">
<title>{esc(status)} · {esc(register['subject'])} · {esc(action.title())} review</title><style>{CSS}</style></head><body><main>''']

    pill = badge(status, 'good' if eligible else 'bad')
    out.append(f'<div class="topbar" id="top"><span><strong>{esc(register["subject"])}</strong> · {esc(action.title())} review</span>{pill}</div>')
    if book.fixture:
        out.append('<p class="fixture" role="note">Fixture casebook · Simulated findings and decisions.</p>')

    # ---- home: one task, one primary action, a queue with each case once
    if grouped['clarify']:
        first_note = cases[grouped['clarify'][0]]['note']
        headline, lede = first_note['question'], ''
    elif grouped['scope']:
        headline, lede = 'Define the scope', 'Choose when these criteria should apply.'
    elif grouped['judgment']:
        headline, lede = 'Review an open question', ''
    elif grouped['ready']:
        headline, lede = 'Review completed work', ''
    elif issues:
        headline, lede = 'Review the last experiment', ''
    elif eligible:
        headline, lede = f'Ready for {action}', ''
    else:
        headline, lede = 'Review outstanding criteria', ''
    first = order[0] if order else None
    if first:
        title = CASE_NAMES.get(register['requirements'][first], first)
        verb = 'Review scope' if cases[first]['group'] == 'scope' else 'Review ' + (title.lower() if title != first else first)
        cta = (f'<a class="cta" href="#case-{esc(first)}">{esc(verb)} <span aria-hidden="true">→</span>'
               f'<span class="sr"> with {esc(first)}</span></a>')
    else:
        cta = '<a class="cta" href="#audit">See the candidate</a>'
    out.append(f'<div class="home"><section class="hero" aria-labelledby="headline"><h1 id="headline">{esc(headline)}</h1>' +
               (f'<p class="lede">{esc(lede)}</p>' if lede else '') + cta + '</section>')

    if issues:
        out.append('<aside class="agent-note"><b>Historical results.</b> Agents must verify the current version before acceptance. '
                   '<a href="#audit">Why?</a></aside>')
    out.append('<section class="queue" aria-label="Review queue">')
    if len(order) > 8:
        out.append('<div class="filter"><label class="sr" for="filter">Filter criteria</label>'
                   '<input id="filter" type="search" placeholder="Filter criteria by ID, text or status" autocomplete="off">'
                   '<p id="filter-status" class="muted small" aria-live="polite"></p></div>')
    for g, label in GROUPS:
        if not grouped[g]:
            continue
        heading = label if g != 'later' else f'Not required for {action}'
        out.append(f'<h2>{esc(heading)} · {len(grouped[g])}</h2><ol>')
        fold_after = 6 if len(grouped[g]) > 10 else None
        for i, r in enumerate(grouped[g]):
            if i == fold_after:
                out.append(f'</ol><details class="overflow-cases"><summary>Show {len(grouped[g])-i} more criteria</summary><ol>')
            c = cases[r]
            out.append(f'<li class="qitem"><a href="#case-{esc(r)}"><span class="qtitle"><span class="qid">{esc(r)}</span>'
                       f'{inline(c["note"]["title"] if c["note"] else CASE_NAMES.get(register["requirements"][r], register["requirements"][r]))}</span>'
                       f'<span class="sr"> {esc(label)} </span>'
                       + (f'<span class="qmeta">{esc(c["note"]["outcome"])}</span>' if c['note'] and c['note'].get('outcome') else '')
                       + '<span class="qgo" aria-hidden="true">→</span></a></li>')
        out.append('</ol></details>' if fold_after else '</ol>')
    out.append('</section>')
    foot = ['<a href="#audit">Candidate and audit trail</a>', '<a href="#history">Requirements history</a>']
    if extra:
        foot.append('<a href="#experiments">Gate experiments</a>')
    out.append('<nav class="foot" aria-label="More">' + ''.join(foot) + '</nav></div>')

    # ---- one focus view per case
    for i, r in enumerate(order):
        c, row = cases[r], rows[r]
        prev_ = f'<a class="btn" href="#case-{esc(order[i - 1])}">← Previous</a>' if i else \
            '<span class="btn" aria-disabled="true">← Previous</span>'
        next_ = f'<a class="btn" href="#case-{esc(order[i + 1])}">Next →</a>' if i + 1 < len(order) else \
            '<span class="btn" aria-disabled="true">Next →</span>'
        bar = (f'<nav class="casebar" aria-label="Criterion navigation"><a href="#top">← All criteria</a>'
               f'<span class="pos">{esc(r)} · Criterion {i + 1} of {len(order)}</span><span class="step">{prev_}{next_}</span></nav>')
        bind = book.bindings.get(r, {})
        note = c['note']
        title = note['title'] if note else CASE_NAMES.get(register['requirements'][r], register['requirements'][r])
        statement = register['requirements'][r]
        out.append(f'<section class="view" id="case-{esc(r)}" tabindex="-1" aria-labelledby="h-{esc(r)}">{bar}'
                   '<div class="casehead">'
                   f'<p class="case-status">{esc(c["state"])}</p><h2 id="h-{esc(r)}">{inline(title)}</h2>')
        origin = register['origins'].get(r)
        if origin in register['intents']:
            out.append(f'<p class="intent"><b>What you asked for</b> · {inline(register["intents"][origin])}</p>')
        if title != statement:
            out.append(f'<details class="small"><summary>Exact criterion</summary><p>{inline(statement)}</p></details>')
        if c['group'] in ('clarify', 'ready', 'judgment'):
            prompt = 'Answer the scope question' if c['group'] == 'clarify' else 'Review your decision'
            out.append(f'<button class="jump" type="button" data-jump="d-{esc(r)}" hidden>{prompt} ↓</button>')
        out.append('</div>')
        if issues:
            out.append('<aside class="agent-note"><b>Agents must rerun verification.</b> '
                       'Acceptance waits for current results. <a href="#audit">Why?</a></aside>')
        out.append('<h3>What was built</h3>')
        if note:
            out.append(f'<p>{inline(note["built"])}</p>')
        elif c['fs']:
            mechanisms = list(dict.fromkeys(short_excerpt(f['mechanism']) for f in c['fs'] if f['initial']))
            out.append('<ul class="observed">' + ''.join(f'<li>{inline(m)}</li>' for m in mechanisms) + '</ul>')
        else:
            out.append('<p>No implementation demonstration has been submitted.</p>')
        out.append('<h3>How it behaved in testing</h3>')
        if note:
            out.append(f'<p class="story">{esc(note["story"])}</p>')
            out.append(f'<p><b>Given</b> · {inline(note["given"])}</p>')
            out.append(table([dict(when=step, expected=expected, observed=value, outcome=outcome)
                              for step, expected, value, outcome in note['experiments']],
                             'On relaunch', dict(when='When', expected='Expected', observed='Observed', outcome='Result')))
        else:
            if not c['fs'] and not book.observations(cid, r):
                out.append('<p>No experimental results have been submitted for this case.</p>')
            else:
                out.append('<ul class="observed">' + ''.join(
                    f'<li><b>{esc(f["investigator"])}</b> · {inline(short_excerpt(f["observations"]))}</li>'
                    for f in c['fs'] if f['initial']) + ''.join(
                    f'<li><b>Automated test · {esc(name)}</b> · {esc(OUTCOME[outcome][0])}</li>'
                    for name,outcome in c['outcomes'].items()) + '</ul>')
        for v in c['violations']:
            out.append(f'<p class="notice"><b>Confirmed violation</b> · {inline(v["observation"])} — {esc(v["human"])}</p>')
        for name in c['outcomes']:
            out.append(check_card(book, cid, r, name))
        out.append('<h3>What each agent found</h3><div class="investigations">')
        for f in c['fs']:
            if not f['initial']:
                out.append('<h4>Follow-up</h4>')
            fid = digest(f)
            out.append(finding_card(f, fid, by_id.get(f['parent'], {}).get('investigator'),
                                    note['findings'].get(fid) if note else None))
        models = {f['model'] for f in c['fs'] if f['initial']}
        if len(models) < 2:
            out.append(f'<p class="muted">Awaiting initial findings from {plural(2-len(models), "more distinct model")}.</p>')
        out.append('</div>')

        # Open concerns retain their author and target. Even when the case has an
        # editorial brief the originals, including conflicting objections, are available.
        question, choices = response_options(c['group'], note, bool(issues))
        needs_clarification = c['group'] == 'clarify'
        if needs_clarification:
            out.append(f'<h3 tabindex="-1" id="d-{esc(r)}">{esc(question)}</h3>')
        else:
            out.append('<h3>What remains unproven</h3>')
        if c['open']:
            if not needs_clarification:
                lead = (note.get('uncertainty') if note else None) or short_excerpt(c['open'][0][1]['concern'])
                out.append(f'<p>{inline(lead)}</p>')
            out.append(f'<details><summary>Inspect {plural(len(c["open"]), "open concern")}</summary><ul>')
            for key, doubt in c['open']:
                f = by_id[key.split('/')[0]]
                out.append(f'<li><b>{esc(f["investigator"])}</b> · {inline(doubt["concern"])}</li>')
            out.append('</ul></details>')
        elif not c['fs']:
            out.append('<p>No independent demonstration establishes this behavior yet.</p>')
        else:
            limits = list(dict.fromkeys(short_excerpt(f['limitations']) for f in c['fs'] if f['initial']))
            out.append('<p>' + ' '.join(inline(limit) for limit in limits) + '</p>')
        d = c['d']
        if d:
            out.append(f'<p class="human"><b>Recorded owner judgment</b> · {esc(DECISION[d["assessment"]][0])} · {esc(d["human"])}'
                       + (' · historical' if c['stale'] or issues else '') + f'</p>{prose(d["rationale"])}')
        did = f'draft-{r}'
        optional_feedback = bool(note and note.get('next_step') and c['group'] == 'reported')
        if optional_feedback:
            out.append(f'<p><b>Next step for the agents</b> · {inline(note["next_step"])}</p>'
                       '<details><summary>Request another experiment</summary>')
        context = (f"{r} · {action} review\nCandidate: {cid}\nEvidence: {book.evidence_set(cid, r)}")
        if issues:
            context += "\nSnapshot is stale; this is a follow-up for discussion."
        out.append(f'<section class="decide" aria-labelledby="d-{esc(r)}">')
        if not needs_clarification:
            out.append(f'<h3 tabindex="-1" id="d-{esc(r)}">{esc(question)}</h3>')
        if choices:
            out.append('<fieldset><legend class="sr">Choose a response</legend>')
            for answer in choices:
                out.append(f'<label class="choice"><input type="radio" name="answer-{esc(r)}" value="{esc(answer)}"> {esc(answer)}</label>')
            out.append('</fieldset>')
        out.append(f'<label for="{esc(did)}" class="{ "small" if choices else "sr" }">Your own response or additional detail</label>'
                   f'<textarea id="{esc(did)}" rows="2"></textarea>'
                   f'<div class="row"><button type="button" class="btn" data-copy="{esc(did)}" data-context="{esc(context)}" hidden>'
                   'Copy response for agent</button><span class="muted small" role="status">Draft only. No decision is recorded here.</span></div></section>')
        if optional_feedback:
            out.append('</details>')
        # Source details and audit trail, on demand
        out.append('<div class="audit"><details><summary>Source details and audit trail</summary>')
        out.append('<h4>Scope</h4><dl class="kv">'
                   f'<dt>First binding action</dt><dd>{esc(APPLIES.get(row["first"], row["first"]))}</dd>'
                   f'<dt>Rationale</dt><dd>{inline(bind.get("rationale", "Not recorded."))}</dd>'
                   + (f'<dt>Recorded by</dt><dd>{inline(bind["human"])}</dd>' if bind else '') + '</dl>')
        if row['protected']:
            out.append('<p class="small">Protected: an earlier acceptance on this branch makes it bind for later merges.</p>')
        reasons = issues + row['reasons']
        out.append('<h4>Gate reasons</h4>' + ('<ul>' + ''.join(blocker(x) for x in reasons) + '</ul>' if reasons
                                              else '<p>None.</p>'))
        if d:
            out.append('<h4>Recorded decision is bound to</h4><dl class="kv">'
                       f'<dt>Evidence set</dt><dd>{ident(d["evidence"], "evidence digest")}</dd>'
                       f'<dt>Investigation set</dt><dd>{ident(d["investigations"], "investigation digest")}</dd>'
                       f'<dt>Revision</dt><dd>{ident(d["revision"], "revision digest")}</dd>'
                       f'<dt>Policy</dt><dd>{ident(d["policy"], "policy digest")}</dd></dl>')
            if d['answered']:
                out.append('<h4>Doubts the owner answered</h4><ul>' + ''.join(
                    f'<li><p class="muted">{inline(c["doubts"][k]["concern"]) if k in c["doubts"] else ident(k)}</p>{prose(v)}</li>'
                    for k, v in d['answered'].items()) + '</ul>')
        out.append('<h4>Operator command</h4>' + operator_command(book, cid, r, branch, c, issues))
        prior = [f for f in book.findings.values() if f['requirement'] == r and f['candidate'] != cid]
        history = [v for v in book.decisions if v['requirement'] == r and v is not d]
        if history:
            out.append('<h4>Earlier decisions</h4><ul>' + ''.join(
                f'<li>{labelled(DECISION, v["assessment"])} by {esc(v["human"])} · candidate {ident(v["candidate"], "candidate digest")}'
                f'{prose(v["rationale"])}</li>' for v in history) + '</ul>')
        if prior:
            out.append('<h4>Findings on earlier candidates</h4><div class="cards">'
                       + ''.join(finding_card(f, digest(f)) for f in prior) + '</div>')
        out.append('</details></div>' + bar.replace('aria-label="Criterion navigation"', 'aria-label="Criterion navigation, end"')
                   + '</section>')

    # ---- candidate and audit trail
    back = '<nav class="casebar" aria-label="Back"><a href="#top">← All criteria</a></nav>'
    same_harness, same_env = candidate['harness'] == harness(), candidate['environment'] == environment()
    files = [{'path': p, 'size': f'{len(base64.b64decode(v))} bytes', 'sha512': raw_digest(base64.b64decode(v))}
             for p, v in candidate['files'].items()]
    out.append(f'<section class="view page" id="audit" tabindex="-1" aria-labelledby="h-audit">{back}'
               '<h2 id="h-audit">Candidate and audit trail</h2>')
    if issues:
        out.append('<div class="notice"><strong>Whole-candidate blockers</strong><ul>' + ''.join(blocker(i) for i in issues) + '</ul></div>')
    out.append('<div class="panel"><dl class="kv">'
               f'<dt>Branch</dt><dd>{esc(branch)}</dd><dt>Candidate</dt><dd>{ident(cid, "candidate digest")}</dd>'
               + (f'<dt>Freeze ID</dt><dd><code>{esc(candidate["freeze_id"])}</code></dd>' if 'freeze_id' in candidate else '') +
               f'<dt>Verifier</dt><dd>{badge("matches this run", "good") if same_harness else badge("differs from this run", "bad")} '
               f'{ident(candidate["harness"], "verifier digest")}</dd>'
               f'<dt>Environment</dt><dd>{badge("matches this run", "good") if same_env else badge("differs from this run", "bad")}'
               f'{data_view(candidate["environment"])}</dd>'
               f'<dt>Register</dt><dd>{ident(candidate["register"], "register digest")}</dd>'
               f'<dt>Policy</dt><dd>{ident(candidate["policy"], "policy digest")}</dd></dl>'
               + table(files, 'Frozen files', {'path': 'Path', 'size': 'Size', 'sha512': 'SHA-512'}) + '</div>')
    if book.checks:
        recs = []
        for name, check in book.checks.items():
            pid = digest(check)
            recs.append({'check': name, 'method': check['method'], 'file': check['file'],
                         'reviewed by': (book.reviews.get(pid) or {}).get('actor'),
                         'approved by': (book.approvals.get(pid) or {}).get('actor')})
        out.append('<h3>Check register</h3>' + table(recs, 'All registered checks'))
    out.append('<h3>How evidence flows</h3><ol>' + ''.join(f'<li>{esc(s)}</li>' for s in TRUST) + '</ol>'
               f'<h3>What this prototype cannot enforce</h3><p>{esc(LIMITS)}</p></section>')

    # ---- requirements history
    out.append(f'<section class="view page" id="history" tabindex="-1" aria-labelledby="h-history">{back}'
               '<h2 id="h-history">Requirements history</h2>')
    for intent, wording in register['intents'].items():
        linked = [r for r in rows if register['origins'][r] == intent]
        out.append(f'<div class="panel"><p class="muted small">Intent {esc(intent)} · {plural(len(linked), "obligation")}</p>'
                   f'<p>{inline(wording)}</p>')
        gaps = [g['text'] for g in book.gaps if g['intent'] == intent]
        if gaps:
            out.append('<p class="small"><strong>Recorded gaps in coverage</strong></p><ul>'
                       + ''.join('<li>' + inline(g) + '</li>' for g in gaps) + '</ul>')
        out.append('</div>')
    out.append('<h3>Ratification</h3>' + ''.join(
        f'<div class="panel"><p><strong>“{inline(b["reply"])}”</strong></p><p class="muted small">{inline(b["source"])}</p>'
        f'<p class="small">Covers {", ".join("<code>" + esc(i) + "</code>" for i in b["ids"])}</p></div>'
        for b in register['ratifications']))
    if register['lineage']:
        out.append('<h3>Draft lineage</h3>' + table([{'draft': k, 'outcome': v} for k, v in register['lineage'].items()],
                                                  'Draft identifiers not ratified as written',
                                                  {'draft': 'Draft ID', 'outcome': 'What happened'}))
    if book.proposals:
        out.append('<h3>Proposals</h3><p class="muted">A proposal has no effect until the owner ratifies it.</p><ul>'
                   + ''.join(proposal_view(book, pid, p) for pid, p in book.proposals.items()) + '</ul>')
    out.append('</section>')

    if extra:
        title = 'Gate experiments (fixtures)' if book.fixture else 'Engineering observations'
        labels = {'experiment': 'Experiment', 'action': 'Action', 'expected': 'Expected gate reasons',
                  'observed': 'Observed gate reasons', 'eligible': 'Eligible', 'matched': 'Matched expectation'}
        body = table(extra, title, labels) if isinstance(extra, list) and extra and all(isinstance(x, dict) for x in extra) \
            else data_view(extra)
        out.append(f'<section class="view page" id="experiments" tabindex="-1" aria-labelledby="h-exp">{back}'
                   f'<h2 id="h-exp">{esc(title)}</h2>{body}</section>')

    hash64 = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    out.append('<script>' + SCRIPT + '</script></main></body></html>')
    return ''.join(out).replace('sha256-FILTERHASH', 'sha256-' + hash64, 1)


def operator_command(book, cid, req, branch, case, issues):
    """The CLI command an operator runs after the owner decides. Withheld for an out-of-date candidate."""
    if issues:
        return ('<p class="small">No command: this candidate is out of date. '
                'An operator must refreeze it before a decision can be recorded.</p>')
    try:
        book.current(cid, req)
    except (Invalid, KeyError):
        return '<p class="small">No command: this candidate is not current.</p>'
    ref = branch if book.latest.get(branch) == cid else cid
    cmd = (f"python3 -B -m ferm --state STATE decide {ref} {req} {book.evidence_set(cid, req)} "
           "ASSESSMENT 'OWNER NAME' 'REASON'")
    keys = [k for k, d in case['doubts'].items() if d['material']]
    extra = ''
    if keys:
        extra = ('<p class="small">To accept as met, add <code>--answers FILE</code> mapping each material doubt key to the '
                 'owner’s answer:</p><ul class="small">' + ''.join(f'<li><code>{esc(k)}</code></li>' for k in keys) + '</ul>')
    return ('<p class="small">Run only after the owner has decided. ASSESSMENT is met, unmet, more-evidence, declined or '
            f'undetermined.</p><pre><code>{esc(cmd)}</code></pre>{extra}')
