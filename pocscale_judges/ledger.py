"""The record of paid calls: what every call cost, a stop at a money cap, and answers that a resumed run takes from the file.

A finished call is one that the endpoint answered. It is written at once (JSON lines) under a hash of the question; the question
itself and the key are not written. A run that is started again with the same file asks the same questions in the same order,
gets the kept answers without a call, and goes on where it stopped."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path


class BudgetStop(RuntimeError):
    """the cap is reached; no call was made"""


class Ledger:
    def __init__(self, path=None, cap: float | None = None, prices: dict | None = None):
        """prices: {role: (input, output)} per million tokens"""
        self.path, self.cap, self.prices = Path(path) if path else None, cap, prices or {}
        self.kept, self.entries, self.turn, self.made, self.reused = {}, [], Counter(), 0, 0
        if self.path and self.path.is_file():
            for ln in self.path.read_bytes().decode("utf-8").splitlines():
                try:
                    e = json.loads(ln)
                except ValueError:      # a line that was cut when the program was ended
                    continue
                self.kept[(e["question"], e["turn"])] = e["answer"]
                self.entries.append(e)
            raw = self.path.read_bytes()
            if raw and not raw.endswith(b"\n"):
                with self.path.open("ab") as f:
                    f.write(b"\n")

    def cost(self, mode: str = "") -> float:
        return sum((e["input_tokens"] * p[0] + e["output_tokens"] * p[1]) / 1e6 for e in self.entries
                   if (not mode or e["mode"] == mode) for p in [self.prices.get(e["role"], (0, 0))])

    def key(self, role: str, mode: str, url: str, body: dict) -> tuple:
        """the same question may be asked twice in a run (several judges with one model, a void call): the turn tells them apart"""
        q = hashlib.sha256(json.dumps([role, mode, url, body], sort_keys=True).encode("utf-8")).hexdigest()
        self.turn[q] += 1
        return q, self.turn[q]

    def look_up(self, key: tuple):
        a = self.kept.get(key)
        self.reused += a is not None
        return a

    def guard(self) -> None:
        if self.cap is not None and self.cost() >= self.cap:
            raise BudgetStop(f"stopped before a call: {self.cost():.4f} spent, cap {self.cap}")

    def add(self, key: tuple, role: str, mode: str, model: str, answer: dict, question_characters: int) -> None:
        """tokens as the endpoint counted them; if it did not, characters / 4, and the entry says so"""
        i, o = answer["input_tokens"], answer["output_tokens"]
        known = isinstance(i, int) and isinstance(o, int)
        e = {"question": key[0], "turn": key[1], "role": role, "mode": mode, "model": model,
             "input_tokens": i if isinstance(i, int) else question_characters // 4, "output_tokens": o if isinstance(o, int) else len(answer["text"]) // 4,
             "tokens_estimated": not known, "answer": answer}
        self.made += 1
        self.entries.append(e)
        self.kept[key] = answer
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
