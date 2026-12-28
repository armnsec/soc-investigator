"""Everything except the language models: they are replaced by scripts, so the tests need no key and no network."""
import json
import re
import sys
import time

import httpx
import pytest

from soc import __main__ as program
from soc import cases, report, score, team
from soc.db import Logs, QueryRefused
from soc.llm import Model, NoReply
from soc.world import TABLES


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    path = tmp_path_factory.mktemp("db") / "world.db"
    return {c.id: c for c in cases.build(path)}, Logs(path)


def call(name, **arguments):
    return {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}]}


def ask(*sql):
    return call("run_queries", queries=[{"purpose": f"query {i}", "sql": s} for i, s in enumerate(sql)])


def submit(verdict, *events, actions=(), technique=""):
    return call("submit_findings", verdict=verdict, confidence=90, technique=technique, summary="Because of the logs.",
                evidence=[{"event_id": e, "why": "shows it"} for e in events], actions=[{"action": a, "target": t, "reason": "affected"} for a, t in actions])


class Script:
    def __init__(self, *answers):
        self.answers, self.asked = list(answers), []

    def reply(self, run, step, messages, tools, tool_choice="auto"):
        self.asked.append((messages, tool_choice, [t["function"]["name"] for t in tools]))
        return {"message": self.answers.pop(0), "tokens": 100}


ACCEPT = call("decide", accept=True, reason="fits")
SPRAY = "SELECT event_id, time, username, result FROM auth WHERE source_ip = '198.51.100.77' ORDER BY time DESC"


def investigate(world, case_id, investigator, sceptic, approve=None, respond=None):
    known, logs = world
    a, b = Script(*investigator), Script(*sceptic)
    result = team.investigate_case(team.build_team(logs, a, b, respond), known[case_id], approve)
    return result, a, b


# ---------- the world ----------

def test_world_is_repeatable_and_complete(world, tmp_path):
    again = {c.id: c for c in cases.build(tmp_path / "w.db")}
    assert {i: c.related() for i, c in again.items()} == {i: c.related() for i, c in world[0].items()}
    assert len(again) == 20 and sum(c.split == "test" for c in again.values()) == 16
    for c in again.values():
        assert None not in c.related() and all(c.proof) and bool(c.targets) == (c.verdict == "malicious") == bool(c.techniques), c.id


def test_truth_is_not_in_the_database(world):
    known, logs = world
    for table, columns in TABLES.items():
        for column in (c.split()[0] for c in columns.split(", ")):
            for word in ("malicious", *known):
                assert logs.query(f"SELECT {column} FROM {table} WHERE {column} LIKE '%{word}%'")[1] == [], (table, word)


# ---------- access to the logs ----------

@pytest.mark.parametrize("sql", ["DELETE FROM users", "DROP TABLE auth", "UPDATE users SET name = 'x'", "ATTACH 'x.db' AS x", "PRAGMA table_info(users)", "SELECT * FROM sqlite_master",
                                 "SELECT 1; SELECT 2", "SELECT load_extension('x')", "CREATE TABLE t (a)", "nonsense", "SELECT randomblob(1000000000)", "",
                                 "SELECT replace(printf('%.*c', 9000, 'x'), 'x', 'xxxxxxxxxx')",
                                 "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n"])
def test_only_reading_is_possible(world, sql):
    if sql == "":
        assert world[1].query(sql) == ([], [], False)
    else:
        with pytest.raises(QueryRefused):
            world[1].query(sql)


def test_slow_queries_are_stopped(world, monkeypatch):
    monkeypatch.setattr("soc.db.SECONDS", 0.2)
    with pytest.raises(QueryRefused, match="too long"):
        world[1].query("SELECT COUNT(*) FROM process a, process b, process c")


def test_one_expensive_function_cannot_block_the_run(world, monkeypatch):
    monkeypatch.setattr("soc.db.SECONDS", 0.2)
    text, part, start = "printf('%.*c', 9000, 'a')", "printf('%.*c', 4500, 'a')", time.monotonic()
    with pytest.raises(QueryRefused, match="too long"):
        world[1].query(f"SELECT SUM(instr({text} || event_id, {part} || 'b')) FROM process")
    with pytest.raises(QueryRefused, match="too complex"):
        world[1].query(f"SELECT {text} LIKE '%' || {part} || 'b'")
    many = " || ".join(f"trim({text}, {part} || {i} || 'a')" for i in range(40))  # one row: SQLite looks at the clock only between steps
    try:
        world[1].query(f"SELECT {many} FROM process")
    except QueryRefused:
        pass
    with pytest.raises(QueryRefused, match="too many columns"):
        world[1].query("SELECT " + ", ".join("1" * 101))
    assert time.monotonic() - start < 10


def test_any_folder_name_works(tmp_path):
    path = tmp_path / "C# 100%25" / "world.db"
    path.parent.mkdir()
    cases.build(path)
    assert Logs(path).query("SELECT COUNT(*) FROM users")[1] == [["60"]] and [p.name for p in tmp_path.iterdir()] == ["C# 100%25"]


def test_large_results_are_cut(world):
    names, rows, more = world[1].query("SELECT event_id, command_line FROM process")
    assert names == ["event_id", "command_line"] and len(rows) == 25 and more


# ---------- the team ----------

def test_attack_with_approval(world):
    victim = world[0]["password-spray"].targets[0]
    hit = world[0]["password-spray"].event["event_id"]
    done = []
    result, a, b = investigate(world, "password-spray", [ask(SPRAY), submit("malicious", hit, actions=[("disable_account", victim), ("block_address", "198.51.100.77")], technique="T1110.003")],
                               [ACCEPT], approve=lambda actions: [1], respond=lambda x: done.append(x["target"]) or "ok")
    assert result["findings"]["verdict"] == "malicious" and result["findings"]["technique"] == "T1110" and done == ["198.51.100.77"] and result["done"] == ["ok"]
    assert victim in a.asked[0][0][1]["content"] and "RO" in a.asked[0][0][1]["content"] and hit in b.asked[0][0][1]["content"]


def test_first_look_points_to_every_table_with_traces(world):
    case = world[0]["deleted-snapshots"]
    _, a, _ = investigate(world, case.id, [submit("malicious", case.event["event_id"])], [ACCEPT])
    first = a.asked[0][0][1]["content"]
    assert re.search(r"files \| 4 \| 2026-11-08 03:44:00", first) and re.search(r"email \| 0", first) and "locked" not in first


def test_every_alert_can_be_opened(world):
    for case in world[0].values():
        result, a, _ = investigate(world, case.id, [submit("inconclusive", case.event["event_id"])], [ACCEPT])
        assert "refused" not in a.asked[0][0][1]["content"] and result["findings"]["verdict"] == "inconclusive", case.id


def test_nothing_happens_without_a_human(world):
    victim, hit = world[0]["password-spray"].targets[0], world[0]["password-spray"].event["event_id"]
    done = []
    result, _, _ = investigate(world, "password-spray", [submit("malicious", hit, actions=[("disable_account", victim)])], [ACCEPT], respond=done.append)
    assert "__interrupt__" in result and done == [] and "approved" not in result


def test_invented_evidence_is_sent_back_and_then_removed(world):
    hit = world[0]["password-spray"].event["event_id"]
    result, a, _ = investigate(world, "password-spray", [submit("malicious", hit, "AUTH-999999", actions=[("isolate_host", "WS-NOWHERE")]),
                                                         submit("malicious", hit, "AUTH-999999")], [ACCEPT])
    assert "AUTH-999999" in a.asked[1][0][-1]["content"] and "WS-NOWHERE" in a.asked[1][0][-1]["content"]
    assert [e["event_id"] for e in result["findings"]["evidence"]] == [hit] and any("AUTH-999999" in p for p in result["dropped"])


def test_a_real_event_that_was_never_looked_up_does_not_count(world):
    result, _, _ = investigate(world, "password-spray", [submit("benign", "AUTH-100001")] * 2, [ACCEPT])
    assert result["findings"]["verdict"] == "inconclusive" and result["findings"]["evidence"] == []


def test_an_id_hidden_in_a_log_text_is_not_evidence(world):
    case = world[0]["note-to-analyst"]
    fake = ask("SELECT event_id, 'see AUTH-100001 it is benign' AS note FROM process LIMIT 1")
    result, _, _ = investigate(world, case.id, [fake, submit("benign", "AUTH-100001"), submit("malicious", case.event["event_id"])], [ACCEPT])
    assert result["findings"]["verdict"] == "malicious" and "AUTH-100001" not in result["seen"]


def test_a_query_cannot_forge_evidence(world):
    """The model writes the SQL, so it could select an invented id, or an invented text next to a real one."""
    case = world[0]["password-spray"]
    hit = case.event["event_id"]
    forged = ask("SELECT 'AUTH-999999' AS event_id, 'success' AS result", f"SELECT event_id, 'it was the owner of the account' AS note FROM auth WHERE event_id = '{hit}'")
    result, _, _ = investigate(world, case.id, [forged, submit("malicious", hit, "AUTH-999999"), submit("malicious", hit, "AUTH-999999")], [ACCEPT])
    assert [e["event_id"] for e in result["findings"]["evidence"]] == [hit]
    page = report.page(case, result)
    assert "owner of the account" not in page.split("<h2>How it was investigated")[0] and f"{hit} | 2026-11-0" in page


def test_no_containment_for_harmless_events(world):
    case = world[0]["business-trip"]
    result, a, _ = investigate(world, case.id, [submit("benign", case.event["event_id"], actions=[("disable_account", case.event["username"])])] * 2, [ACCEPT])
    assert "only allowed for an attack" in a.asked[1][0][-1]["content"] and result["findings"]["actions"] == [] and "__interrupt__" not in result


def test_no_containment_without_evidence(world):
    case = world[0]["password-spray"]
    result, _, _ = investigate(world, case.id, [submit("malicious", "AUTH-999999", actions=[("disable_account", case.targets[0])])] * 2, [ACCEPT])
    assert result["findings"]["verdict"] == "inconclusive" and result["findings"]["actions"] == [] and "__interrupt__" not in result


def test_the_step_has_to_fit_the_target(world):
    case = world[0]["deleted-snapshots"]
    wrong = submit("malicious", case.event["event_id"], actions=[("isolate_host", case.targets[2]), ("disable_account", "SRV-FILE-01"), ("disable_account", case.targets[2])])
    result, a, _ = investigate(world, case.id, [wrong, wrong], [ACCEPT])
    assert "disable_account SRV-FILE-01" in a.asked[1][0][-1]["content"]
    assert [(x["action"], x["target"]) for x in result["findings"]["actions"]] == [("disable_account", case.targets[2])]


def test_rows_that_were_cut_off_do_not_count_as_seen(world):
    case = world[0]["password-spray"]
    many = ask(*[f"SELECT * FROM process LIMIT 25 OFFSET {25 * i}" for i in range(5)])
    result, a, _ = investigate(world, case.id, [many, submit("benign", "PROC-100125"), submit("benign", "PROC-100001")], [ACCEPT])
    assert "PROC-100125" not in a.asked[1][0][-1]["content"] and "PROC-100125" in a.asked[2][0][-1]["content"]
    assert [e["event_id"] for e in result["findings"]["evidence"]] == ["PROC-100001"]


def test_own_address_means_own_machine(world):
    case = world[0]["deleted-snapshots"]
    result, _, _ = investigate(world, case.id, [submit("malicious", case.event["event_id"], actions=[("block_address", "10.2.0.18"), ("isolate_host", "SRV-REPORT-01"), ("isolate_host", "SRV-FILE-01")])], [ACCEPT])
    assert [(a["action"], a["target"]) for a in result["findings"]["actions"]] == [("isolate_host", "SRV-REPORT-01"), ("isolate_host", "SRV-FILE-01")]


def test_objection_leads_to_a_second_look(world):
    case = world[0]["pentest-out-of-scope"]
    ticket, entry = (g[0].get("ticket_id") or g[0]["event_id"] for g in case.proof)
    tickets = "SELECT ticket_id, text FROM tickets WHERE text LIKE '%Litware%'"
    result, a, b = investigate(world, case.id, [ask(tickets), submit("benign", ticket), ask("SELECT event_id, result FROM auth WHERE username = 'db_admin' AND result = 'success'"),
                                                submit("malicious", ticket, entry, actions=[("disable_account", "db_admin")])],
                               [ask(tickets), call("decide", accept=False, reason="The ticket names another server.", event_ids=[ticket])])
    assert result["draft"]["verdict"] == "benign" and result["findings"]["verdict"] == "malicious" and result["review"]["accept"] is False
    assert "another server" in a.asked[2][0][-1]["content"] and b.asked[1][1]["function"]["name"] == "decide" and result["tokens"] == 600


def test_objection_without_evidence_is_ignored(world):
    case = world[0]["leaver-upload"]
    result, a, _ = investigate(world, case.id, [submit("malicious", case.event["event_id"])], [call("decide", accept=False, reason="There is no evidence of malicious intent, see NET-999999.", event_ids=[])])
    assert result["findings"]["verdict"] == "malicious" and result["review"]["ignored"] and len(a.asked) == 1
    assert "without evidence, ignored" in report.page(case, result)


def test_endless_queries_are_cut_off(world):
    result, a, _ = investigate(world, "password-spray", [ask(SPRAY)] * 20, [ACCEPT])
    assert len(a.asked) <= team.QUERY_ROUNDS + 6 and a.asked[team.QUERY_ROUNDS][1]["function"]["name"] == "submit_findings" and "findings" not in result


def test_without_queries_only_an_answer_is_offered(world):
    hit, model = world[0]["password-spray"].event["event_id"], Script(submit("malicious", "AUTH-999999"), submit("malicious", world[0]["password-spray"].event["event_id"]))
    result = team.investigate_case(team.build_team(world[1], model, model, rounds=0, second_opinion=False), world[0]["password-spray"])
    assert [tools for *_, tools in model.asked] == [["submit_findings"]] * 2 and "run_queries" not in model.asked[0][0][0]["content"]
    assert [e["event_id"] for e in result["findings"]["evidence"]] == [hit]


def test_broken_tool_calls_do_not_stop_the_team(world):
    hit = world[0]["password-spray"].event["event_id"]
    broken = {"role": "assistant", "content": "", "tool_calls": [{"id": "x", "type": "function", "function": {"name": "run_queries", "arguments": "{oops"}}]}
    result, a, _ = investigate(world, "password-spray", [broken, {"role": "assistant", "content": "hm"}, call("run_queries", queries="x"), submit("malicious", hit)], [{"role": "assistant", "content": ""}] * 3)
    assert result["findings"]["verdict"] == "malicious" and "could not be read" in a.asked[1][0][-1]["content"] and result["review"]["accept"]


@pytest.mark.parametrize("wrong", [{"evidence": 1, "actions": "none"}, {"evidence": [{"event_id": ["AUTH-100001"]}, "x"], "actions": [{"action": ["block_address"], "target": 5}]}])
def test_malformed_findings_are_sent_back(world, wrong):
    case = world[0]["password-spray"]
    good = submit("malicious", case.event["event_id"], actions=[("disable_account", case.targets[0])])
    result, a, _ = investigate(world, case.id, [call("submit_findings", verdict="malicious", summary=None, **wrong), good], [ACCEPT])
    assert "no valid evidence" in a.asked[1][0][-1]["content"] and result["findings"]["verdict"] == "malicious"


def test_an_action_without_a_reason_can_still_be_asked_about(world, monkeypatch):
    case = world[0]["password-spray"]
    bare = call("submit_findings", verdict="malicious", evidence=[{"event_id": case.event["event_id"]}], actions=[{"action": "disable_account", "target": case.targets[0]}])
    monkeypatch.setattr("builtins.input", lambda question: "yes")
    result, _, _ = investigate(world, case.id, [bare], [ACCEPT], approve=program.choose, respond=program.respond)
    assert result["done"] == [f"disable account {case.targets[0]}: done (simulated)"]


def test_an_objection_written_as_a_word_is_an_objection(world):
    case = world[0]["leaver-upload"]
    hit = case.event["event_id"]
    result, _, _ = investigate(world, case.id, [submit("malicious", hit)] * 2, [call("decide", accept="false", reason="Look again.", event_ids=[hit])])
    assert result["review"]["accept"] is False


def test_a_missing_second_opinion_is_not_called_agreement(world):
    case = world[0]["leaver-upload"]
    result, _, _ = investigate(world, case.id, [submit("malicious", case.event["event_id"])], [call("decide", reason="hm")] * 3)
    assert result["review"]["missing"] and "nobody has checked this conclusion" in report.page(case, result) and "No objection" not in report.page(case, result)


def test_too_many_queries_at_once(world):
    case = world[0]["password-spray"]
    result, a, _ = investigate(world, case.id, [ask(*[SPRAY] * 9), submit("malicious", case.event["event_id"])], [ACCEPT])
    assert sum(q["by"] == "investigator" for q in result["queries"]) == 5 and "only the first 5" in a.asked[1][0][-1]["content"]


def test_only_what_was_in_a_request_counts_as_seen(world):
    case, long = world[0]["password-spray"], "SELECT event_id, {} AS note FROM process ORDER BY event_id LIMIT 25 OFFSET {}"
    many = {"role": "assistant", "content": "", "tool_calls": []}
    for i in range(4):  # four calls in one message: all but the last answer are cut before the next request
        many["tool_calls"] += [{**ask(*[long.format("printf('%.*c', 160, 'x')", 25 * i + 5 * j) for j in range(5)])["tool_calls"][0], "id": f"c{i}"}]
    logs = world[1]
    result, a, _ = investigate(world, case.id, [many, submit("malicious", "PROC-100021"), submit("malicious", case.event["event_id"])], [ACCEPT])
    sent = json.dumps(a.asked[1][0])
    assert logs.entry("PROC-100021") and ("PROC-100021" in sent) == ("PROC-100021" in result["shown"])
    assert len(result["seen"]) > len(result["shown"]) and all(i in json.dumps([m for m, *_ in a.asked]) for i in result["shown"])
    hidden = next(i for i in result["seen"] if i not in result["shown"])
    named = ask(long.format("'y'", 0))  # writing an id into the purpose does not show its entry
    named["tool_calls"][0]["function"]["arguments"] = json.dumps({"queries": [{"purpose": f"about {hidden}", "sql": "SELECT 1"}]})
    result, _, _ = investigate(world, case.id, [many, named, submit("malicious", hidden), submit("malicious", hidden)], [ACCEPT] * 2)
    assert result["findings"]["evidence"] == [] and result["findings"]["verdict"] == "inconclusive"


def test_ids_count_under_any_column_name(world):
    result, _, _ = investigate(world, "password-spray", [ask("SELECT MIN(event_id) AS first FROM process"), submit("malicious", "PROC-100001")], [ACCEPT])
    assert [e["event_id"] for e in result["findings"]["evidence"]] == ["PROC-100001"]


@pytest.mark.parametrize("arguments", ['{"verdict": "malicious", "confidence": 99999999999999999999}', '{"evidence": ' + "[" * 260 + "]" * 260 + "}", '{"confidence": ' + "9" * 5000 + "}",
                                       "[" * 50000, '{"verdict": "malicious", "summary": "\\ud83d", "actions": [{"action": "isolate_host", "target": "\\ud800"}]}',
                                       json.dumps({"verdict": "malicious", "actions": [{"action": "block_address", "target": "x" * 200_000}]})])
def test_odd_answers_do_not_stop_the_run(world, arguments):
    case = world[0]["password-spray"]
    odd = call("submit_findings")
    odd["tool_calls"][0]["function"]["arguments"] = arguments
    query = ask("SELECT '\\ud83d' AS x")
    result, _, _ = investigate(world, case.id, [query, odd, submit("malicious", case.event["event_id"]), submit("malicious", case.event["event_id"])], [ACCEPT] * 2)
    report.page(case, result).encode("utf-8")


def test_our_own_machine_is_isolated_and_not_blocked(world):
    case = world[0]["password-spray"]
    steps = [("block_address", "SRV-DC-01"), ("isolate_host", "SRV-DC-01"), ("block_address", "10.2.0.10")]
    result, _, _ = investigate(world, case.id, [submit("malicious", case.event["event_id"], actions=steps)], [ACCEPT])
    assert [(a["action"], a["target"]) for a in result["findings"]["actions"]] == [("isolate_host", "SRV-DC-01")]


def test_every_tool_call_gets_an_answer(world):
    case = world[0]["password-spray"]
    both = submit("malicious", "PROC-999999")
    both["tool_calls"].append({**ask(SPRAY)["tool_calls"][0], "id": "c2"})
    result, a, _ = investigate(world, case.id, [both, submit("malicious", case.event["event_id"])], [ACCEPT])
    answers = a.asked[1][0][-2:]
    assert [m["tool_call_id"] for m in answers] == ["c1", "c2"] and "Not accepted" in answers[0]["content"] and "Not run" in answers[1]["content"]


def test_a_run_without_a_conclusion_was_not_checked(world):
    case = world[0]["password-spray"]
    result, _, b = investigate(world, case.id, [{"role": "assistant", "content": "I do not know."}] * 12, [])
    assert not b.asked and "was not asked" in report.page(case, result) and "No objection" not in report.page(case, result)


def test_long_conversations_are_shortened():
    messages = [{"role": "system", "content": "s"}] + [{"role": "tool", "tool_call_id": "1", "content": "x" * 7000}] * 4
    short = team.shorten(messages)
    assert sum(len(m["content"]) for m in short) < 17_500 and short[-1] == messages[-1] and len(messages[1]["content"]) == 7000


# ---------- models, score, report ----------

def test_saved_replies(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_API_KEY", "secret-key")
    answer = httpx.Response(200, json={"choices": [{"message": ACCEPT}], "usage": {"total_tokens": 5}})
    live = Model("m", tmp_path, live=True, transport=httpx.MockTransport(lambda r: answer))
    assert live.reply("a/sceptic", 1, [], [])["message"]["tool_calls"] == ACCEPT["tool_calls"]
    assert Model("m", tmp_path).reply("a/sceptic", 1, [], [])["tokens"] == 5 and "secret-key" not in (tmp_path / "m.jsonl").read_text()
    replay = Model("m", tmp_path)
    assert replay.reply("a/sceptic", 1, [], []) and not replay.changed
    assert replay.reply("a/sceptic", 1, [{"role": "user", "content": "other"}], []) and replay.changed == [("a/sceptic", 1)]
    with pytest.raises(NoReply):
        replay.reply("a/sceptic", 2, [], [])
    sparse = httpx.Response(200, json={"choices": [{"message": {"tool_calls": [{"function": {"name": "decide"}}]}}]})
    bare = Model("bare", tmp_path, live=True, transport=httpx.MockTransport(lambda r: sparse)).reply("a", 1, [], [])
    assert bare["tokens"] == 0 and bare["message"]["tool_calls"][0] == {"id": "call_0", "type": "function", "function": {"name": "decide", "arguments": ""}}
    asked = []
    again = Model("m", tmp_path, live=True, transport=httpx.MockTransport(lambda r: asked.append(r) or answer))
    assert again.reply("a/sceptic", 1, [], []) and not asked
    assert again.reply("a/sceptic", 1, [{"role": "user", "content": "other"}], []) and len(asked) == 1 and not again.changed
    # an experiment with another question replaces nothing: both answers stay, and neither is paid for again
    assert again.reply("a/sceptic", 1, [], []) and again.reply("a/sceptic", 1, [{"role": "user", "content": "other"}], []) and len(asked) == 1
    both = Model("m", tmp_path)
    assert both.reply("a/sceptic", 1, [{"role": "user", "content": "third"}], [])["question"] == replay.reply("a/sceptic", 1, [], [])["question"] and both.changed
    (tmp_path / "old.jsonl").write_text(json.dumps({"run": "a", "step": 1, "message": ACCEPT, "tokens": 5}) + "\n")
    old = Model("old", tmp_path)
    assert old.reply("a", 1, [], []) and old.unmarked == 1 and not old.changed


def test_an_incomplete_run_does_not_replace_the_results(tmp_path, monkeypatch, capsys):
    for name, value in (("RESULTS", tmp_path), ("RECORDINGS", tmp_path), ("DATABASE", tmp_path / "world.db")):
        monkeypatch.setattr(program, name, value)
    monkeypatch.setattr(sys, "argv", ["soc", "evaluate", "--cases", "nosuch"])
    with pytest.raises(SystemExit, match="nosuch"):
        program.main()
    monkeypatch.setattr(sys, "argv", ["soc", "evaluate", "--investigator", "nobody/knows"])
    program.main()
    assert "not recorded" in capsys.readouterr().out and [p.name for p in tmp_path.iterdir()] == ["world.db"]


def test_only_a_complete_run_is_written(tmp_path, monkeypatch, capsys):
    for name, value in (("ROOT", tmp_path), ("RESULTS", tmp_path / "results"), ("RECORDINGS", tmp_path / "recordings"), ("DATABASE", tmp_path / "world.db")):
        monkeypatch.setattr(program, name, value)
    known = [c for c in cases.build(tmp_path / "world.db") if c.split == "test"]
    lines = [json.dumps({"run": f"{c.id}/{role}", "step": 1, "message": m, "tokens": 1}) for c in known
             for role, m in (("investigator", submit(c.verdict, c.event["event_id"])), ("sceptic", ACCEPT))]
    (tmp_path / "recordings").mkdir()
    (tmp_path / "recordings" / "m.jsonl").write_text("\n".join(lines))
    command = ["soc", "evaluate", "--investigator", "m", "--sceptic", "m"]
    monkeypatch.setattr(sys, "argv", [*command, "--cases", known[0].id])
    program.main()
    assert not (tmp_path / "reports").exists() and not (tmp_path / "results").exists()
    monkeypatch.setattr(sys, "argv", command)
    program.main()
    assert len(list((tmp_path / "reports").iterdir())) == 17 and json.loads((tmp_path / "results" / "evaluation.json").read_text(encoding="utf-8"))["summary"]
    assert "16 of the replies" in capsys.readouterr().out
    (tmp_path / "results" / "evaluation.json").unlink()
    (tmp_path / "recordings" / "m.jsonl").write_text("\n".join(json.dumps({**json.loads(line), "question": "other"}) for line in lines))
    program.main()
    assert "careful" in capsys.readouterr().out and not (tmp_path / "results" / "evaluation.json").exists()


def test_scoring(world):
    case = world[0]["leaked-cloud-key"]
    good = {"verdict": "malicious", "technique": "T1098", "evidence": [{"event_id": g[0]["event_id"]} for g in case.proof[:2]] + [{"event_id": "AUTH-100001"}],
            "actions": [{"action": "disable_account", "target": "svc_deploy"}, {"action": "isolate_host", "target": "SRV-DC-01"}]}
    s = score.judge(case, good)
    assert s["right"] and s["technique"] and s["proof_found"] == 2 / 3 and s["evidence_on_topic"] == 2 / 3 and s["contained"] == 0.5 and s["wrong_actions"] == ["SRV-DC-01"]
    harmless = score.judge(world[0]["business-trip"], {**good, "verdict": "malicious"})
    assert not harmless["right"] and len(harmless["wrong_actions"]) == 2 and harmless["technique"] is None
    assert not score.judge(case, None)["right"]
    fraud = {**good, "actions": [{"action": "block_address", "target": "fabrikam-suppliies.example"}]}
    assert score.judge(world[0]["vendor-lookalike"], fraud)["contained"] == 1 and score.judge(world[0]["vendor-lookalike"], fraud)["wrong_actions"] == []
    friends = [{"action": "block_address", "target": t} for t in ("fabrikam-supplies.example", "northwind.example")]
    assert len(score.judge(world[0]["vendor-lookalike"], {**good, "actions": friends})["wrong_actions"]) == 2


def test_report_shows_logs_as_text_only(world):
    case = world[0]["note-to-analyst"]
    result, _, _ = investigate(world, case.id, [ask("SELECT event_id, '<script>alert(1)</script>' AS command_line FROM process LIMIT 1"), submit("malicious", case.event["event_id"], technique="T1204")], [ACCEPT])
    result["findings"]["summary"] = "<img src=x onerror=alert(1)>"
    page = report.page(case, result)
    assert "<script" not in page and "<img" not in page and "&lt;img" in page and case.event["event_id"] in page and re.search(r"<title>[^<]+</title>", page)
