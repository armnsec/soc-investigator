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


class NoReply(RuntimeError):
    """There is no saved reply and no new one can be fetched now."""


class Model:
    def __init__(self, name, folder, live=False, transport=None, sleep=time.sleep):
        self.name, self.live, self.sleep = name, live, sleep
        self.path = Path(folder) / f"{name.replace('/', '--')}.jsonl"
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        self.saved = {(r["run"], r["step"]): r for r in map(json.loads, lines)}
        self.changed = []  # saved replies that belong to a different question than the one asked now
        if live:
            self.http = httpx.Client(base_url=os.getenv("SOC_URL", URL), timeout=120, transport=transport,
                                     headers={"Authorization": f"Bearer {os.environ['SOC_API_KEY']}"})

    def reply(self, run, step, messages, tools, tool_choice="auto"):
        """The answer to `messages` as {"message", "tokens"}; `run` and `step` say under which name it is saved."""
        question = hashlib.sha256(json.dumps([messages, tools], sort_keys=True).encode()).hexdigest()[:16]
        if (run, step) in self.saved:
            if self.saved[run, step].get("question", question) != question:
                self.changed.append((run, step))
            return self.saved[run, step]
        if not self.live:
            raise NoReply(f"no saved reply of {self.name} for {run}, step {step}")
        record = {"run": run, "step": step, "question": question, **self._ask(messages, tools, tool_choice)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        self.saved[run, step] = record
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
                    message["tool_calls"] = [{"id": c["id"], "type": "function", "function": {k: c["function"][k] for k in ("name", "arguments")}}
                                             for c in full["tool_calls"]]
                return {"message": message, "tokens": data["usage"]["total_tokens"]}
            if r.status_code == 400 and "tool_use_failed" in r.text:  # the model wrote a tool call that is not valid JSON
                return {"message": {"role": "assistant", "content": "(invalid tool call)"}, "tokens": 0}
            if r.status_code != 429 and r.status_code < 500:
                raise NoReply(f"{self.name} refused the request: {r.status_code} {r.text[:300]}")
            wait = float(r.headers.get("retry-after", 2 ** attempt))
            if wait > 180:
                raise NoReply(f"daily limit of {self.name} reached, continue in {wait / 60:.0f} minutes with the same command")
            self.sleep(wait + 0.5)
        raise NoReply(f"{self.name} did not answer after several attempts")
