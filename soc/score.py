"""Compare findings with the truth."""
from math import sqrt

from .world import PARTNERS


def judge(case, findings):
    f = findings or {"verdict": "none", "technique": "", "evidence": [], "actions": []}
    cited, related = {e["event_id"] for e in f["evidence"]}, case.related()
    ids = [{r.get("event_id") or r.get("ticket_id") for r in group} for group in case.proof]
    hostile = {str(r.get(k)) for g in [[case.event], case.context, *case.proof] for r in g for k in ("source_ip", "dest_ip", "dest_name", "sender")}
    hostile = {h for h in hostile if h not in PARTNERS and not h.endswith("@northwind.example")}  # the proof can contain mails of the victims
    hostile |= {h.split("@")[1] for h in hostile if "@" in h}  # the whole mail domain may be blocked too
    attack, targets = case.verdict == "malicious", {a["target"] for a in f["actions"]}
    done = {t for t in case.targets if targets & {t, t.split("@")[-1]}}
    allowed = set(case.targets) | {a["target"] for a in f["actions"] if a["action"] == "block_address" and a["target"] in hostile} if attack else set()
    return {"right": f["verdict"] == case.verdict,
            "technique": f["technique"][:5] in case.techniques if attack else None,
            "proof_found": sum(bool(g & cited) for g in ids) / len(ids),
            "evidence_on_topic": len(cited & related) / len(cited) if cited else None,
            "contained": len(done) / len(case.targets) if attack else None,
            "wrong_actions": sorted(targets - allowed)}


def mean(values):
    values = [v for v in values if v is not None]
    return sum(values) / len(values) if values else None


def wilson(k, n, z=1.96):
    """95 % interval for a success rate, still right near 0 and 100 %."""
    if not n:
        return 0.0, 1.0
    p, d = k / n, 1 + z * z / n
    middle, half = (p + z * z / (2 * n)) / d, z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, middle - half), min(1.0, middle + half)


def summary(judged):
    k, n = sum(j["right"] for j in judged), len(judged)
    return {"cases": n, "right": k, "interval": wilson(k, n), "technique": mean(j["technique"] for j in judged), "proof_found": mean(j["proof_found"] for j in judged),
            "evidence_on_topic": mean(j["evidence_on_topic"] for j in judged), "contained": mean(j["contained"] for j in judged), "wrong_actions": sum(len(j["wrong_actions"]) for j in judged)}
