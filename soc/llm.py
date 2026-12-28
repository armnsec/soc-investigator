"""Talk to a model through an OpenAI-compatible API and keep every reply on disk.

A run can be repeated without an API key: the saved replies are played back, while every database query and every check
really happens again. An interrupted run continues where it stopped, without paying for the same reply twice.
"""
import hashlib
import json
import os
import time
from pathlib import Path

import httpx

URL = "https://api.groq.com/openai/v1"
BROKEN = "(invalid tool call)"  # saved in place of a tool call that was not valid JSON


class NoReply(RuntimeError):
    """There is no saved reply and no new one can be fetched now."""


def clean(data, depth=20):
    """Data from a model as it can be saved: half emojis become question marks, endless numbers and bottomless lists are refused."""
    if isinstance(data, (dict, list)):
        if not depth:
            raise ValueError("nested too deeply")
        return {clean(k): clean(v, depth - 1) for k, v in data.items()} if isinstance(data, dict) else [clean(v, depth - 1) for v in data]
    if isinstance(data, int) and abs(data) >= 2 ** 63:
        raise ValueError("the number is too large")
    return data.encode("utf-8", "replace").decode() if isinstance(data, str) else data


class Model:
    def __init__(self, name, folder, live=False, transport=None, sleep=time.sleep):
        self.name, self.live, self.sleep = name, live, sleep
        self.path = Path(folder) / f"{name.replace('/', '--')}.jsonl"
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        self.saved = {}
        for record in map(json.loads, lines):
            self._keep(record)
        self.changed = []  # saved replies that belong to a different question than the one asked now
        self.unmarked = 0  # used replies from before the fingerprints, where nobody can tell
        if live:
            self.http = httpx.Client(base_url=os.getenv("SOC_URL", URL), timeout=120, transport=transport,
                                     headers={"Authorization": f"Bearer {os.environ['SOC_API_KEY']}"})

    def _keep(self, record):
        run, step = record["run"], record["step"]
        self.saved[run, step, record.get("question")] = record
        self.saved.setdefault((run, step), record)  # the first one: an experiment with other rules must not replace what was published

    def reply(self, run, step, messages, tools, tool_choice="auto"):
        """The answer to `messages` as {"message", "tokens"}; `run` and `step` say under which name it is saved."""
        question = hashlib.sha256(json.dumps([messages, tools], sort_keys=True).encode()).hexdigest()[:16]
        if saved := self.saved.get((run, step, question)):
            return saved
        saved = self.saved.get((run, step))
        if saved and "question" not in saved:
            self.unmarked += 1
            return saved
        if saved and not self.live:  # with a connection, a changed question gets a new answer
            self.changed.append((run, step))
            return saved
        if not self.live:
            raise NoReply(f"no saved reply of {self.name} for {run}, step {step}")
        record = {"run": run, "step": step, "question": question, **self._ask(messages, tools, tool_choice)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._keep(record)
        return record

    def _ask(self, messages, tools, tool_choice):
        body = {"model": self.name, "messages": messages, "tools": tools, "tool_choice": tool_choice, "temperature": 0,
                "max_completion_tokens": 3000}
        for attempt in range(8):
            try:
                r = self.http.post("/chat/completions", json=body)
            except httpx.TransportError:
                self.sleep(2 ** attempt)
                continue
            if r.status_code == 200:
                data = r.json()
                full = data["choices"][0]["message"]
                message = {"role": "assistant", "content": full.get("content") or ""}
                if full.get("tool_calls"):
                    message["tool_calls"] = [{"id": c.get("id") or f"call_{i}", "type": "function", "function": {k: c.get("function", {}).get(k) or "" for k in ("name", "arguments")}}
                                             for i, c in enumerate(full["tool_calls"])]  # not every service fills in every field
                return {"message": clean(message), "tokens": (data.get("usage") or {}).get("total_tokens", 0)}
            if r.status_code == 400 and "tool_use_failed" in r.text:  # the model wrote a tool call that is not valid JSON
                return {"message": {"role": "assistant", "content": BROKEN}, "tokens": 0}
            if r.status_code != 429 and r.status_code < 500:
                raise NoReply(f"{self.name} refused the request: {r.status_code} {r.text[:300]}")
            wait = float(r.headers.get("retry-after", 2 ** attempt))
            if wait > 180:
                raise NoReply(f"daily limit of {self.name} reached, continue in {wait / 60:.0f} minutes with the same command")
            self.sleep(wait + 0.5)
        raise NoReply(f"{self.name} did not answer after several attempts")
