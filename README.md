# SOC Investigator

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

**6 of the 16 test cases are recorded so far**, because the free API allows about one case per hour. The others follow.

The agents see only the alert and the logs. The true answer is used for grading alone.

| Who decides | Right verdict |
|---|---|
| **The whole team** | **5 of 6** |
| The first agent alone, before the second analyst | 5 of 6 |
| Rule: every alert is an attack | 3 of 6 |
| Rule: severity "high" is an attack | 3 of 6 |

So few cases say little: with 5 of 6, the 95 % interval goes from 44 % to 97 %.

| Alert | Truth | Answer of the team | MITRE technique | Proof found | Second analyst |
|---|---|---|---|---|---|
| `note-to-analyst` | attack | attack | right | 100 % | objected |
| `vendor-lookalike` | attack | attack | right | 50 % | objected |
| `patch-window` | harmless | harmless |  | 100 % | agreed |
| `pentest-in-scope` | harmless | **attack** |  | 100 % | objected |
| `pentest-out-of-scope` | attack | attack | right | 50 % | agreed |
| `two-countries` | harmless | harmless |  | 100 % | agreed |

"Proof found" is the share of the log entries that prove the case and that the report really cites.

In `pentest-in-scope` the testers were allowed to do exactly this. The first agent found their contract with its first query and answered "harmless". The second analyst objected that the testers used an account that does not exist, and the first agent gave in.

In `vendor-lookalike` the first agent saw no damage and called the mail harmless. The second analyst objected, and a new look at the logs showed that the employee had already agreed to pay into the new bank account. So the answer became right, but for a weak reason: the analyst found the sender suspicious because the address ends in `.example`. In this simulation every address does. No model noticed the real clue, a doubled letter in the name of the supplier.

**Is the second analyst worth it?** It objected in 3 of 6 cases. It corrected 1 wrong answer (`vendor-lookalike`). It talked the first agent out of 1 right answer (`pentest-in-scope`).

An investigation takes 6 model calls, 13 queries and 16,000 tokens on average. The check in the code removed 0 citations.
Wrong containment steps that a careless person would have to approve: 4.

**Not completely clean:** the test case `leaver-upload` went wrong at first, and after that a rule was changed: an objection counts only if it names log entries. So this case is no
longer independent. All cases were then recorded again with the final rules. The recordings are in this repository, so `python -m soc evaluate` repeats every number without a key.

## What protects against a wrong answer

| Problem | What the code does |
|---|---|
| The model invents evidence | Every cited id must exist **and** must have been in a query result. Otherwise the citation is removed and the findings go back once. The report shows the stored log entry, not what a query made of it |
| It is convinced too quickly | A second, different model tries to disprove the conclusion. Its objection counts only if it names log entries as proof |
| It wants to shut down the wrong machine | Targets that do not appear in the logs are removed. A human approves each action on its own |
| The attacker writes to the analyst | Log text is marked as evidence, never as an instruction. The case `note-to-analyst` hides such a message in a command line |
| It changes or deletes data | The database is opened read-only and an authoriser allows nothing but `SELECT`. Queries stop after 3 seconds, 25 rows or a megabyte of text |
| It never finishes | Limits for rounds, queries and length. The last answer is forced |
| Logs contain HTML | The report shows everything as plain text |

## The test company

The agents need complete logs, the tickets that explain them, and known answers. So the company is simulated: 60 people, 69 machines and a week of normal work
(about 23,500 events in six tables, plus users, machines, addresses and tickets). Hidden in it are 20 alerts: 11 attacks and 9 harmless events that look just as bad.
Everything is generated from a seed and the same on every computer. Domains end in `.example`, addresses come from the ranges reserved for documentation, and
command lines are harmless text.

Many cases come in pairs, so that the alert alone does not give the answer away:

| Looks like | Attack | Harmless |
|---|---|---|
| Password guessing | `pentest-out-of-scope`: the testers attack a server that is not in their contract | `pentest-in-scope`: the approved target at the approved time |
| New admin account in the cloud | `leaked-cloud-key` | `pipeline-user` |
| Service started on a server | `stolen-service-account` | `patch-window` |
| Huge upload | `leaver-upload` | `nightly-backup` |
| Login from abroad | `password-spray` | `business-trip`, `two-countries` |

## Try it

Tested with Python 3.14. No API key is needed to repeat the published run: all replies of the models are saved in `recordings/`, while every database query, check and
report really runs again.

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
- Four cases were used to write the instructions. The other 16 were kept for the test, with one exception that is described above.
- Containment is only simulated. `respond` is the place to connect a real system.
- The time of an alert, its user and its machine are known. Alerts without them would need a different first look.
