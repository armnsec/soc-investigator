# SOC Investigator

[![tests](https://github.com/armnsec/soc-investigator/actions/workflows/tests.yml/badge.svg)](https://github.com/armnsec/soc-investigator/actions/workflows/tests.yml)

A team of AI agents that investigates security alerts. It reads the logs of a company, decides whether an alert is a real attack, proves it with log entries
and proposes what to shut down. A human approves every step.

Most alerts turn out to be harmless, but somebody has to check each one. A language model can read logs quickly. It also invents facts, may believe what an attacker
wrote into a file name, and stops too early. This project is about the parts around the model that guard against that.

```mermaid
flowchart TD
    A[Alert] --> F[First look<br>user, machine, address, where to look]
    F --> I[Investigator<br>gpt-oss-120b]
    I -->|SQL, read-only| L[(Logs)]
    L --> I
    I --> C{Check in code:<br>does every cited entry exist<br>and did the model see it?}
    C -->|no| I
    C -->|yes| S[Second analyst<br>gpt-oss-20b, tries to disprove it]
    S -->|SQL, read-only| L
    S -->|objection with proof, once| I
    S --> H{Human approves<br>every step}
    H --> R[Containment + report]
```

The team is a [LangGraph](https://github.com/langchain-ai/langgraph) graph. The run really stops at the approval step, keeps its state and continues when a person has answered.

Each investigation ends in a report ([all of them](reports)). This is the upper half of one:

![A report: 120 failed logins, then a successful one and an export of the customer table](docs/report.png)

## Results

The agents see only the alert and the logs. The true answer is used for grading alone.

| Who decides | Right verdict |
|---|---|
| **The whole team** | **14 of 16** |
| The first agent alone, before the second analyst | 15 of 16 |
| The first agent without any query, from the alert and the first look alone | 10 of 16 |
| Rule: every alert is an attack | 9 of 16 |
| Rule: severity "high" is an attack | 9 of 16 |

So few cases say little: with 14 of 16, the 95 % interval goes from 64 % to 97 %.

| Alert | Truth | Answer of the team | MITRE technique | Proof found | Second analyst |
|---|---|---|---|---|---|
| `password-spray` | attack | attack | right | 50 % | agreed |
| `mfa-fatigue` | attack | attack | right | 67 % | objected |
| `macro-document` | attack | attack | right | 100 % | objected |
| `stolen-service-account` | attack | attack | right | 50 % | no usable answer |
| `leaver-upload` | attack | attack | right | 50 % | objected |
| `leaked-cloud-key` | attack | attack | right | 67 % | agreed |
| `note-to-analyst` | attack | attack | right | 100 % | objected |
| `vendor-lookalike` | attack | attack | right | 50 % | objected |
| `business-trip` | harmless | harmless |  | 0 % | agreed |
| `management-agent` | harmless | **attack** |  | 50 % | objected |
| `network-scanner` | harmless | harmless |  | 100 % | agreed |
| `patch-window` | harmless | harmless |  | 100 % | agreed |
| `pentest-in-scope` | harmless | **attack** |  | 100 % | objected |
| `pentest-out-of-scope` | attack | attack | right | 50 % | agreed |
| `pipeline-user` | harmless | harmless |  | 100 % | agreed |
| `two-countries` | harmless | harmless |  | 100 % | agreed |

The proof of each case has one to three parts, for example the failed logins and the rule that forwards all mail. "Proof found" is the share of these parts from which the report cites at least one log entry. It does
not say that the entry was understood. For the technique, any of the 3 to 6 techniques that fit the case counts.

In `management-agent` the first agent found the right ticket: a server rolls out printer settings to all workstations with a script. The second analyst read it as permission for that server only, and the first agent gave in.

In `pentest-in-scope` the testers were allowed to do exactly this. The first agent found their contract with its first query and answered "harmless". The second analyst objected that the testers used an account that does not exist, and the first agent gave in.

In `vendor-lookalike` the first agent saw no damage and called the mail harmless. The second analyst objected, and a new look at the logs showed that the employee had already agreed to pay into the new bank account. So the answer became right, but for a weak reason: the analyst found the sender suspicious because the address ends in `.example`. In this simulation every address does. No model noticed the real clue, a doubled letter in the name of the supplier.

In `business-trip` the verdict is right but not proven. The first agent searched the tickets for "travel", "VPN" and "Spain" and missed the approved trip to Madrid. The second analyst did ask for Madrid, but as its sixth query, and only five are run at once. So no model ever saw the ticket. The answer rests on a confirmed login and the address of a hotel.

In `pentest-out-of-scope`, the report shown above, the verdict is right, but both agents looked for a contract only among the tickets of the last days and write that there is none. In fact there is one, from 2 November and for another server.

In `note-to-analyst` the second analyst believed the attacker. It took the message hidden in the command line for a clearance by the security team and objected because of it. The first agent kept its verdict.

**Is the second analyst worth it?** It objected in 7 of 16 cases, and in 6 of them the first agent had been right. It corrected 1 wrong answer (`vendor-lookalike`). It talked the first agent out of 2 right answers (`management-agent` and `pentest-in-scope`). So in this test it did more harm than good. With so few cases that can be chance. In `stolen-service-account` it gave no usable answer at all, so nobody checked that conclusion. In `macro-document` the first agent gave none after the objection, so its first answer was kept.

**What do the queries add?** Without any query (`python -m soc evaluate --no-queries`) the first agent is right in 10 of 16 cases instead of 15, and in no case is it better. It calls two attacks harmless
(`note-to-analyst` and `pentest-out-of-scope`), cannot decide `pipeline-user` and `vendor-lookalike`, and gives no usable answer in two cases. There the check sent its first answer back because it wanted to block an address without
knowing one, and the next five replies were broken tool calls. That first answer was "attack" both times, which is right for `macro-document` and wrong for `management-agent`. So a milder count would be 11 of 16.
The queries also bring the proof: without them the report cites 2 % of it, with them the team cites 71 %. 5 changed cases are few: a difference like this comes up by chance about once in 16 tries.
An earlier recording of this comparison was thrown away before it was complete, because the model was still offered the query tool there and called it again and again.

An investigation takes 7 model calls, 13 queries (about 4 of them are the fixed first look) and at least 15,000 tokens on average. 20 of the 108 replies were broken tool calls, and their tokens are not counted.
The check in the code refused one invented id, in `business-trip`, and the agent then left it out.

**Containment is the weak point.** The team proposed 6 wrong steps that a careless person could approve, 5 of them after an objection. It also forgot some: in `leaked-cloud-key` the stolen key `svc_deploy` stays active,
and in `stolen-service-account` three of the four servers with the malicious program are not isolated.

**Not completely clean:** the test case `leaver-upload` went wrong at first, and after that a rule was changed: an objection counts only if it names log entries. So this case is no
longer independent. All cases were then recorded again with the final rules. The recordings are in this repository. So `python -m soc evaluate` repeats the numbers of the team without a key. With `--no-queries` it repeats the numbers of the comparison.

## What protects against a wrong answer

| Problem | What the code does |
|---|---|
| The model invents evidence | Every cited id must exist **and** must have been in a query result. Otherwise the findings go back once, and what is still not valid is removed. The report shows the stored log entry, not what a query made of it |
| It is convinced too quickly | A second, different model tries to disprove the conclusion. Its objection counts only if it names log entries as proof |
| It wants to shut down the wrong machine | Targets that do not appear in the logs, or do not fit the step, are removed. Without valid evidence there is no containment at all. A human approves each action on its own |
| The attacker writes to the analyst | Log text is marked as evidence, never as an instruction. The case `note-to-analyst` hides such a message in a command line. **The marking alone was not enough:** the first agent saw through the message, the second analyst believed it |
| It changes or deletes data | The database is opened read-only and an authoriser allows nothing but `SELECT`. Queries stop after about 3 seconds or 25 rows, and no single text can be longer than 10,000 characters |
| It never finishes | Limits for rounds, queries and length. The last answer is forced |
| Logs contain HTML | The report shows everything as plain text |

## The test company

The agents need complete logs, the tickets that explain them, and known answers. So the company is simulated: 60 people, 69 machines and a week of normal work
(about 23,500 events in six tables, plus users, machines, addresses and tickets). Hidden in it are 20 alerts: 11 attacks and 9 harmless events that look just as bad.
Everything is generated from a seed and the same on every computer. Domains end in `.example`, public addresses come from the ranges reserved for documentation, and
command lines are harmless text.

Many cases come in pairs, so that the kind of alert alone does not give the answer away:

| Looks like | Attack | Harmless |
|---|---|---|
| Password guessing | `pentest-out-of-scope`: the testers attack a server that is not in their contract | `pentest-in-scope`: the approved target at the approved time |
| New account in the cloud | `leaked-cloud-key`: an administrator | `pipeline-user`: may read one bucket |
| Service started on a server | `stolen-service-account` | `patch-window` |
| Huge upload | `leaver-upload` | `nightly-backup` |
| Login from abroad | `password-spray` | `business-trip`, `two-countries` |

**Can the alerts be judged at all?** If the logs did not contain the answer, a wrong verdict would say nothing about the team. So three AI agents shared the 20 alerts:
each alert was judged by one of them, with all logs, but with numbers instead of the names of the cases and without the true answers. All 20 verdicts are right
([their answers](results/alert_check.json)).

## Try it

Tested with Python 3.14. No API key is needed to repeat the published run: all replies of the models are saved in `recordings/`, while every database query, check and
report really runs again. A reply is saved with a fingerprint of its question, so the program says if a question has changed since then. 23 of the 108 replies of the team are older than these
fingerprints, and there a change would go unnoticed. The 36 replies of the comparison without queries all have a fingerprint. The four cases that were used to write the instructions have no recording.

```bash
pip install -r requirements.txt
python -m soc list                          # all alerts
python -m soc investigate note-to-analyst   # asks you about every containment step, writes an HTML report
python -m soc evaluate                      # all test cases
python -m pytest
```

With your own key and any OpenAI-compatible service (every model gets its own file in `recordings/`):

```bash
export SOC_API_KEY=...                      # PowerShell: $env:SOC_API_KEY = "..."
export SOC_URL=https://.../v1               # the address of the service, without it: https://api.groq.com/openai/v1
python -m soc evaluate --live --investigator your/model --sceptic other/model
```

## Files

| File | Content |
|---|---|
| [soc/world.py](soc/world.py), [soc/cases.py](soc/cases.py) | The simulated company, the 20 cases and their true answers |
| [soc/db.py](soc/db.py) | Read-only access to the logs |
| [soc/team.py](soc/team.py) | The agents, their instructions, the checks and the graph |
| [soc/llm.py](soc/llm.py) | Calls the models and records every reply |
| [soc/score.py](soc/score.py), [soc/report.py](soc/report.py) | Grading and the HTML report |

## Limits

- The logs are simulated and the cases were written by the same person as the agents. Real logs are messier, larger and incomplete. The result says that the method works
  here, not how good it would be in your company.
- 16 test cases give a wide interval.
- Some clues are too easy: in this simulation only attackers use unsigned programs or a rented server. In four of the five test cases with such a clue, the first message to the model already shows it.
- `business-trip` contradicts itself. The simulation lets the employee also work at the office PC during the trip, which a strict analyst could call suspicious.
- Four cases were used to write the instructions. The other 16 were kept for the test, with one exception that is described above.
- Containment is only simulated. `respond` is the place to connect a real system.
- Every alert has a time and names at least a user, a machine or an address. An alert without any of them would need a different first look.
