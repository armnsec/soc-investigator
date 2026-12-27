"""python -m soc investigate CASE | evaluate | list"""
import argparse
import json
import sys
from pathlib import Path

from . import report, score
from .cases import build
from .db import Logs
from .llm import BROKEN, Model, NoReply
from .team import build_team, investigate_case

ROOT = Path(__file__).resolve().parent.parent
RESULTS, RECORDINGS, DATABASE = ROOT / "results", ROOT / "recordings", ROOT / "world.db"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def choose(actions):
    """Ask the person at the keyboard about every step."""
    return [i for i, a in enumerate(actions) if input(f"{a['action'].replace('_', ' ')} {a['target']}? {a['reason']} [y/N] ").strip().lower() in ("y", "yes")]


def respond(action):
    return f"{action['action'].replace('_', ' ')} {action['target']}: done (simulated)"  # shortcut: no real systems here, connect your EDR or identity provider


def evaluate(args, cases, models):
    logs, out, listed, pages = Logs(DATABASE), {}, [], {}
    plain = build_team(logs, *models, rounds=0, second_opinion=False)
    team = build_team(logs, *models)
    for c in cases:
        try:
            result = investigate_case(plain if args.no_queries else team, c)
        except NoReply:
            if args.live:
                raise
            print(f"-     {c.id:24}not recorded")
            continue
        if args.no_queries:
            out[c.id] = {**score.judge(c, result.get("findings")), "verdict": (result.get("findings") or {}).get("verdict"), "tokens": result["tokens"]}
            print(f"{'right' if out[c.id]['right'] else 'WRONG':6}{c.id:24}{out[c.id]['verdict']}", flush=True)
            continue
        f, draft, said = result.get("findings"), score.judge(c, result.get("draft")), [*result["messages"], *result.get("second", [])]
        out[c.id] = {**score.judge(c, f), "truth": c.verdict, "draft_right": draft["right"], "draft_wrong_actions": draft["wrong_actions"], "objection": "not asked" if not result["review"] else "no answer" if result["review"].get("missing") else "ignored" if result["review"].get("ignored") else "yes" if result["review"].get("accept") is False else "no",
                     "calls": result["calls"], "unusable": sum(m["content"] == BROKEN for m in said), "tokens": result["tokens"], "queries": len(result["queries"]), "removed_by_check": result["dropped"], "findings": f}
        pages[c.id] = report.page(c, result)
        listed.append((c, f, f"{c.id}.html", out[c.id]["right"]))
        r = out[c.id]
        print(f"{'right' if r['right'] else 'WRONG':6}{c.id:24}{(f or {}).get('verdict', 'none'):13}{(f or {}).get('technique', ''):7}proof {r['proof_found']:.0%}  {sum(r['calls'].values())} calls {r['tokens']} tokens"
              + (f"  objection: {r['objection']}" if r["objection"] != "no" else "") + (f"  wrong actions: {r['wrong_actions']}" if r["wrong_actions"] else ""), flush=True)
    logs.db.close()
    s = score.summary(list(out.values()))
    print(json.dumps(s))
    for m in models:
        if m.changed:
            print(f"careful: {len(m.changed)} saved replies of {m.name} answer a different question than the one asked now: {m.changed[:3]}")
        if m.unmarked:
            print(f"{m.unmarked} of the replies used from {m.name} are older than the fingerprints: a changed question would go unnoticed there")
    if args.split == "test" and len(out) == len(cases) and not args.cases and not any(m.changed for m in models):  # only a complete and correct run may replace the published one
        write(RESULTS / ("no-queries.json" if args.no_queries else "evaluation.json"), json.dumps({"models": [m.name for m in models], "summary": s, "cases": out}, indent=1, ensure_ascii=False) + "\n")
        if listed:
            for name, page in {**pages, "index": report.index(listed)}.items():
                write(ROOT / "reports" / f"{name}.html", page)


def main():
    p = argparse.ArgumentParser(prog="soc", description=__doc__)
    p.add_argument("command", choices=["investigate", "evaluate", "list"])
    p.add_argument("case", nargs="?")
    p.add_argument("--split", choices=["dev", "test"], default="test")
    p.add_argument("--cases", help="comma separated ids")
    p.add_argument("--investigator", default="openai/gpt-oss-120b")
    p.add_argument("--sceptic", default="openai/gpt-oss-20b")
    p.add_argument("--no-queries", action="store_true", help="comparison: the model answers from the alert and the first look alone")
    p.add_argument("--live", action="store_true", help="ask the models (needs SOC_API_KEY), otherwise use saved replies")
    args = p.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # models use characters that an old Windows console does not know
    try:
        cases = build(DATABASE)
    except PermissionError:
        raise SystemExit(f"{DATABASE.name} is in use, finish the other soc command first")
    if args.command == "list":
        for c in cases:
            print(f"{c.id:24}{c.severity:8}{c.text}")
        return
    models = [Model(name, RECORDINGS, args.live) for name in (args.investigator, args.sceptic)]
    try:
        if args.command == "evaluate":
            chosen = set(args.cases.split(",")) if args.cases else set()
            if unknown := chosen - {c.id for c in cases}:
                raise SystemExit(f"unknown case {', '.join(sorted(unknown))}, see: python -m soc list")
            return evaluate(args, [c for c in cases if (c.id in chosen if chosen else c.split == args.split)], models)
        case = next((c for c in cases if c.id == args.case), None)
        if not case:
            raise SystemExit("unknown case, see: python -m soc list")
        result = investigate_case(build_team(Logs(DATABASE), *models, respond=respond), case, choose)
    except NoReply as e:
        raise SystemExit(f"stopped: {e}")
    f = result.get("findings") or {}
    print(f"\n{f.get('verdict', 'no conclusion').upper()} {f.get('technique', '')} ({f.get('confidence', 0)} % sure)\n{f.get('summary', '')}\n")
    for e in f.get("evidence", []):
        print(f"  {e['event_id']}  {e.get('why', '')}")
    print("\n".join(result.get("done") or []))
    write(ROOT / "reports" / f"{case.id}.html", report.page(case, result))
    print(f"\nreport: reports/{case.id}.html")


if __name__ == "__main__":
    main()
