"""Incident reports as single HTML files. Everything that comes from logs or models is escaped: it is shown, never run."""
from html import escape

STYLE = """
:root{--paper:#f7f8f9;--card:#fff;--ink:#17202a;--soft:#56626f;--line:#dbe1e7;--bad:#a4262c;--bad-bg:#fbeceb;--good:#1c6b3f;--good-bg:#e9f5ee;--unsure:#7a5200;--unsure-bg:#fdf3dc;
--link:#1d4f91;--text:system-ui,"Segoe UI",Roboto,sans-serif;--code:ui-monospace,Consolas,"Cascadia Mono",monospace}
@media (prefers-color-scheme:dark){:root{--paper:#12171c;--card:#1a2128;--ink:#e6ebf0;--soft:#9dabb8;--line:#2d3843;--bad:#ff9a94;--bad-bg:#3a1f20;--good:#85d6a5;--good-bg:#173024;
--unsure:#f0c56b;--unsure-bg:#352a13;--link:#8fbcf5}}
*{box-sizing:border-box}html,body{overflow-x:clip}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 var(--text)}
main{max-width:1080px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:1.9rem;line-height:1.2;margin:0 0 6px;overflow-wrap:break-word}h2{font-size:1.15rem;margin:40px 0 12px}
p{max-width:70ch;margin:0 0 12px}.soft{color:var(--soft)}a{color:var(--link)}a:focus-visible,summary:focus-visible{outline:3px solid var(--link);outline-offset:2px}
.verdict{display:flex;flex-wrap:wrap;gap:6px 28px;align-items:baseline;margin:22px 0;padding:16px 20px;border-radius:8px}
.verdict strong{font-size:1.3rem}.malicious{background:var(--bad-bg);color:var(--bad)}.benign{background:var(--good-bg);color:var(--good)}.inconclusive{background:var(--unsure-bg);color:var(--unsure)}
.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:8px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:10px 14px;border-bottom:1px solid var(--line)}tr:last-child td{border-bottom:0}th{color:var(--soft);font-weight:600;font-size:.9rem}
code,pre{font-family:var(--code);font-size:.84rem}td code{overflow-wrap:anywhere}td code:not(.id){display:block;min-width:18rem}pre{margin:6px 0 16px;white-space:pre-wrap;overflow-wrap:anywhere}.id{white-space:nowrap}
"""
WORDS = {"malicious": "Attack", "benign": "Harmless", "inconclusive": "Not decided"}


def _html(title, body):
    return f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{escape(title)}</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>\n'


def _table(head, rows):
    return ('<div class="scroll"><table><thead><tr>' + "".join(f"<th>{h}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows) + "</tbody></table></div>")


def page(case, result):
    e, f, review = lambda v: escape(str(v)), result.get("findings") or {}, result.get("review") or {}
    verdict = f.get("verdict", "inconclusive")
    rows = sorted(((x["entry"], x) for x in f.get("evidence", [])), key=lambda r: r[0].split(" | ")[1:2])
    evidence = _table(["Id", "Log entry", "What it shows"], [[f'<code class="id">{e(x["event_id"])}</code>', f"<code>{e(line)}</code>", e(x.get("why", ""))] for line, x in rows]) if rows else "<p>None.</p>"
    approved = result.get("approved")
    status = lambda a: "waiting for a person" if approved is None else "approved" if a in approved else "declined"
    actions = _table(["Step", "Target", "Reason", "Status"], [[e(a["action"].replace("_", " ")), f"<code class=\"id\">{e(a['target'])}</code>", e(a.get("reason", "")), status(a)] for a in f["actions"]]) if f.get("actions") else "<p>None proposed.</p>"
    changed = result.get("draft", {}).get("verdict") != verdict
    second = "<p>The second analyst was not asked, because there was no conclusion.</p>" if not review else "<p>The second analyst gave no usable answer, so nobody has checked this conclusion.</p>" if review.get("missing") else f"<p>{'Objection without evidence, ignored.' if review.get('ignored') else 'No objection.' if review.get('accept', True) else 'Objection.'} {e(review.get('reason', ''))}</p>" + (
        f"<p>The first conclusion was “{WORDS.get(result['draft']['verdict'])}”. After the objection it was changed.</p>" if changed and result.get("draft") else "")
    queries = "".join(f"<p class=\"soft\">{e(q['by'])}: {e(q['purpose'])} ({q['rows']} rows)</p><pre>{e(q['sql'])}</pre>" for q in result["queries"])
    removed = "".join(f"<p>Removed by the evidence check: {e(p)}</p>" for p in result.get("dropped", []))
    return _html(f"{case.rule}: {WORDS[verdict]}", f"""
<h1>{e(case.rule)}</h1><p class="soft">{e(case.text)} Severity of the alert: {e(case.severity)}.</p>
<div class="verdict {verdict}"><strong>{WORDS[verdict]}</strong><span>{e(f.get('confidence', 0))} % sure</span><span>{e(f.get('technique') or 'no ATT&CK technique')}</span></div>
<p>{e(f.get('summary', 'The team did not reach a conclusion.'))}</p>
<h2>Evidence</h2>{evidence}{removed}
<h2>Second analyst</h2>{second}
<h2>Containment</h2>{actions}
<h2>How it was investigated</h2><details><summary>{len(result['queries'])} queries, {sum(result['calls'].values())} model calls, {result['tokens']:,} tokens</summary>{queries}</details>
<p class="soft">The company, its people and all log entries are generated.</p>""")


def index(rows):
    """rows = [(case, findings, file name, right or wrong)]"""
    return _html("Investigated alerts", f"<h1>Investigated alerts</h1><p class=\"soft\">{len(rows)} alerts in the logs of a generated company, with the answer of the agents and the truth.</p>" + _table(
        ["Alert", "Severity", "Answer", "Truth", "Result"], [[f'<a href="{escape(name)}">{escape(c.rule)}</a><br><span class="soft">{escape(c.text)}</span>', c.severity,
                                                                  WORDS[(f or {"verdict": "inconclusive"})["verdict"]], WORDS[c.verdict], "right" if ok else "<strong>wrong</strong>"] for c, f, name, ok in rows]))
