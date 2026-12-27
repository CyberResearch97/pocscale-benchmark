"""One question to one model: the call, the strict check of the answer, at most two re-asks, the record.

Only an answer that breaks the form (or a void call) is asked again. A refusal is final."""
from __future__ import annotations

import json
from itertools import permutations

from . import guide as G
from . import schema as S
from .client import JudgeCallError, chat, refused, same_model
from .config import Endpoint, JudgeConfig

ADJUDICATE = ("Here is a packet and three answers that three readers gave to it independently. They do not all lead to the same result. The "
              "answers are in random order. Decide each field yourself by the guide, with its addendum if there is one, and from the packet: an answer is a claim to "
              "check, not evidence, and all may be wrong. Where two answers lead to the same result, start from that result, and depart from it only "
              "for a rule of the guide or its addendum, or for a fact of the PoC or of its run record that a reader took wrongly; write that "
              "reason down. Give your own quotes and reasons. Fill in the form of the guide: one "
              "JSON object and no other text.\n\n")
COUNTS = ("calls", "input_tokens", "output_tokens", "void_calls")


def total(records: list) -> dict:
    return {**{k: sum(r[k] for r in records) for k in COUNTS}, "token_counts_complete": all(r["token_counts_complete"] for r in records)}


def _re_ask(problems: list) -> str:
    return ("Your answer does not have the form that the guide asks for:\n" + "\n".join(f"- {p}" for p in problems[:20])
            + "\nAnswer again for the same packet with the complete JSON object and no other text.")


def ask_form(ep: Endpoint, system: str, user: str, packet_text: str, cfg: JudgeConfig, fields: dict) -> dict:
    """one answer to one form. status: ok; refused; or missing_invalid, missing_no_answer, missing_other_model"""
    first = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    msgs = first
    rec = {"model": ep.model, "model_reported": "", "status": "", "answer": None, "calls": 0,
           "input_tokens": 0, "output_tokens": 0, "token_counts_complete": True, "answered_by": [], "void_calls": 0, "refused": "", "quotes_not_found": [], "faults": []}
    kept = None      # an answer of the right form whose quotes were not all found
    for turn in range(cfg.re_asks + 1):
        try:
            r = chat(ep, msgs, cfg, S.json_schema(fields))
        except JudgeCallError as e:
            rec["faults"].append({"turn": turn + 1, "kind": "no_answer", "problems": [str(e)]})
            rec["status"] = "missing_no_answer"
            break
        rec["calls"] += 1
        rec["model_reported"] = r["model"]
        for k in ("input_tokens", "output_tokens"):
            if isinstance(r[k], int):
                rec[k] += r[k]
            else:
                rec["token_counts_complete"] = False
        if r["settings_dropped"]:
            rec["settings_dropped"] = r["settings_dropped"]
        rec["answered_by"].append({"model": r["model"], "provider": r["provider"]})      # an empty model name: the endpoint named none
        why = refused(r)
        if why:
            rec["refused"] = why
            rec["faults"].append({"turn": turn + 1, "kind": "refused", "problems": [f"finish reason: {r['finish_reason'] or 'none'}"],
                                  "text": (r["refusal"] or r["text"])[:1000]})
            rec["status"] = "refused"
            break
        if r["model"] and not same_model(ep.model, r["model"], ep.accept):      # void: not read, asked again
            rec["void_calls"] += 1
            rec["faults"].append({"turn": turn + 1, "kind": "other_model", "problems": [f"asked {ep.model}, answered by {r['model']}"]})
            rec["status"] = "missing_other_model"
            continue
        a = S.parse(r["text"])
        problems, kind = S.validate(a, fields), "form"
        if a is None:
            kind = "cut" if r["finish_reason"] == "length" else "form"
        if not problems:
            lost = S.quotes_not_found(a, packet_text, fields)
            kept = (a, lost)
            if not lost:
                break
            problems, kind = [f"{f}: the quote is not in the packet; copy one line exactly" for f in lost], "quote"
        rec["faults"].append({"turn": turn + 1, "kind": kind, "problems": problems,
                              **({"text": r["text"][:1000]} if kind != "quote" else {})})
        rec["status"] = "missing_invalid"
        msgs = first + [{"role": "assistant", "content": r["text"] or "(empty)"}, {"role": "user", "content": _re_ask(problems)}]
    if kept:      # the form is right; a quote that is still not found is recorded and does not make the answer missing
        rec.update(status="ok", answer=kept[0], quotes_not_found=kept[1])
    return rec


def ask_all(ask_one, judges) -> list:
    """judge A, then B, then C, None for a judge that was not asked: after a refusal the others are not asked, because the packet gets
    no level any more"""
    out = []
    for ep in judges:
        out.append(None if any(r is None or r["status"] == "refused" for r in out) else ask_one(ep))
    return out


def usable(records: list) -> bool:
    return all(r and r["status"] == "ok" for r in records)


def reading(answer: dict | None) -> dict:
    """what follows from one complete form"""
    if answer is None:
        return {"level": None}
    return {"level": S.level_of(answer), "level_if_only_advisory_weakness_counts": S.level_of(answer, False), **S.requirements(answer),
            "consequence_of_other_weakness": S.of_other_weakness(answer), "notes": S.notes(answer)}


def ask(ep: Endpoint, user: str, packet_text: str, cfg: JudgeConfig, system: str = "") -> dict:
    """one reading with the whole guide and the whole form"""
    rec = ask_form(ep, system or G.text(), user, packet_text, cfg, S.FIELDS)
    return {**rec, **reading(rec["answer"])}


def adjudicate(cfg: JudgeConfig, text: str, answers: dict, sha: str, step: str = "") -> tuple:
    """-> (the adjudicator's record, the order in which it saw the answers). step: a step of the mode "steps", else the whole form"""
    # a random order that anyone can repeat: it follows from the packet
    orders = list(permutations(sorted(answers)))
    order = list(orders[int(sha, 16) % len(orders)])
    user = ADJUDICATE + text + "".join(f"\n\nAnswer {i}:\n{json.dumps(answers[k], indent=1, ensure_ascii=False)}" for i, k in enumerate(order, 1))
    if step:
        return ask_form(cfg.adjudicator, G.step_text(step), user, text, cfg, S.STEP_FIELDS[step]), order
    return ask(cfg.adjudicator, user, text, cfg, G.adjudicator_text()), order
