"""The check before use: the configured judges read packets whose levels are known, and the agreement is printed.
The set is a folder with levels.csv (columns packet, level; optional: flags, names separated by blanks, for the mode "steps"; subset, names
separated by blanks; sha256 of the packet file) and the packet files it names."""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import replace
from pathlib import Path

from .config import JudgeConfig
from .judge import judge_packet
from .ledger import BudgetStop

LEVELS = (4, 5, 6)
FINAL = (3, *LEVELS)      # level 3 only from the mode "steps"
JUDGES = ("judge_a", "judge_b", "judge_c")
ROLES = (*JUDGES, "adjudicator")
PAIRS = (("judge_a", "judge_b"), ("judge_a", "judge_c"), ("judge_b", "judge_c"))


def kappa(pairs: list):
    """Cohen's kappa; None if it is not defined (no pair, or only one value on both sides)"""
    n = len(pairs)
    if not n:
        return None
    a, b = [x for x, _ in pairs], [y for _, y in pairs]
    pe = sum(a.count(v) * b.count(v) for v in set(a) | set(b)) / n ** 2
    return None if pe == 1 else (sum(x == y for x, y in pairs) / n - pe) / (1 - pe)


def _own(record: dict, judge: str):
    """a judge that was not asked (no consequence class) has no level"""
    return (record[judge] or {}).get("level")


def measure(rows: list) -> dict:
    """rows: {"packet", "known", "record"}"""
    def pairs(get):
        return [(r["known"], get(r["record"])) for r in rows if get(r["record"]) is not None]

    def stat(p):
        return {"n": len(p), "equal": sum(x == y for x, y in p), "kappa": kappa(p)}
    final = pairs(lambda c: c["level"])
    own = [[_own(r["record"], j) for j in JUDGES] for r in rows]
    whole = [x for x in own if None not in x]      # packets on which all three judges have a level

    def two(j, k):
        p = [(x[JUDGES.index(j)], x[JUDGES.index(k)]) for x in own]
        return stat([x for x in p if None not in x])
    # a class answer that is taken over from another PoC of the CVE is counted once
    asked = [(j, x) for r in rows for j, s, x in _answers(r["record"]) if not (s == "class" and r["record"]["class_step"]["reused"])]
    return {"refused_packets": sum(bool(_refusals(r["record"])) for r in rows),
            "refused": {j: sum(x["status"] == "refused" for i, x in asked if i == j) for j in ROLES},
            "missing": {j: sum(x["status"].startswith("missing") for i, x in asked if i == j) for j in ROLES},
            "packets": len(rows), "without_level": len(rows) - len(final), "final": stat(final),
            **{j: stat(pairs(lambda c, j=j: _own(c, j))) for j in JUDGES}, **{f"{j}_with_{k}": two(j, k) for j, k in PAIRS},
            "all_judges_equal": {"n": len(whole), "equal": sum(len(set(x)) == 1 for x in whole)},
            "at_least_lv5": stat([(k >= 5, j >= 5) for k, j in final]),
            "lv6": stat([(k == 6, j == 6) for k, j in final]), "too_high": sum(j > k for k, j in final), "too_low": sum(j < k for k, j in final),
            "table": {k: {j: final.count((k, j)) for j in FINAL} for k in LEVELS},
            "adjudicated": sum(r["record"]["status"] == "adjudicated" for r in rows),
            "calls": sum(r["record"]["calls"] for r in rows), "input_tokens": sum(r["record"]["input_tokens"] for r in rows),
            "output_tokens": sum(r["record"]["output_tokens"] for r in rows), "void_calls": sum(r["record"]["void_calls"] for r in rows)}


def _share(s: dict) -> str:
    return f"{s['equal']} of {s['n']} ({100 * s['equal'] / s['n'] if s['n'] else 0:.1f} %)"


def _percent(s: dict) -> str:
    k = "-" if s["kappa"] is None else f"{s['kappa']:.2f}"
    return f"{_share(s)}, kappa {k}"


def report(runs: dict, ledger=None) -> str:
    """runs: {mode: rows}, one column per mode"""
    ms = {k: measure(rows) for k, rows in runs.items()}

    def line(name, get):
        return f"{name:36}" + "".join(f"{str(get(k, m)):36}" for k, m in ms.items()).rstrip()
    first = next(r["record"] for rows in runs.values() for r in rows)
    names = [next((r["record"][j]["model"] for rows in runs.values() for r in rows if r["record"][j]), "(not asked)") for j in ROLES]
    out = [f"judges {names[0]}, {names[1]} and {names[2]}, adjudicator {names[3]}; guide {first['guide']['version']} {first['guide']['sha256'][:12]}, "
           f"addendum {first['guide']['addendum_version']}", line("mode", lambda k, m: k)]
    out += [line(n, lambda k, m, f=f: m[f]) for n, f in (("packets", "packets"), ("without a level", "without_level"), ("adjudicated", "adjudicated"))]
    out += [line("packets with a refused answer", lambda k, m: f"{m['refused_packets']} of {m['packets']} ({100 * m['refused_packets'] / max(m['packets'], 1):.1f} %)"),
            line("refused: A / B / C / adjudicator", lambda k, m: " / ".join(map(str, m["refused"].values()))),
            line("otherwise missing: A / B / C / adj.", lambda k, m: " / ".join(map(str, m["missing"].values())))]
    out += [line(n, lambda k, m, f=f: _percent(m[f])) for n, f in (
        ("final level = known level", "final"), ("  at least Lv5 (yes / no)", "at_least_lv5"), ("  Lv6 (yes / no)", "lv6"),
        ("judge A = known level", "judge_a"), ("judge B = known level", "judge_b"), ("judge C = known level", "judge_c"),
        ("judge A = judge B", "judge_a_with_judge_b"), ("judge A = judge C", "judge_a_with_judge_c"), ("judge B = judge C", "judge_b_with_judge_c"))]
    out += [line("all three judges equal", lambda k, m: _share(m["all_judges_equal"]))]
    out += [line("final level too high / too low", lambda k, m: f"{m['too_high']} / {m['too_low']}"),
            line("known level to final level", lambda k, m: "Lv3  Lv4  Lv5  Lv6")]
    out += [line(f"  Lv{lv}", lambda k, m, lv=lv: "".join(f"{m['table'][lv][j]:3}  " for j in FINAL)) for lv in LEVELS]
    out += [line(n, lambda k, m, f=f: m[f]) for n, f in (("calls", "calls"), ("  void (other model)", "void_calls"), ("input tokens", "input_tokens"),
                                                         ("output tokens", "output_tokens"))]
    if ledger and any(any(p) for p in ledger.prices.values()):
        out += [line("money, all kept calls of the mode", lambda k, m: f"{ledger.cost(k):.4f}")]
    out += [f"differs in {k}: {r['packet']}: known {r['known']}, final {r['record']['level']} ({r['record']['status']})"
            for k, rows in runs.items() for r in rows if r["record"]["level"] != r["known"]]
    for k, rows in runs.items():
        for r in rows:
            out += [f"refused in {k}: {r['packet']}: {j}{' ' + s if s else ''}: {why}" for j, s, why in _refusals(r["record"])]
            out += [f"void in {k}: {r['packet']}: {j}{' ' + s if s else ''}: {f['problems'][0]}" for j, s, x in _answers(r["record"])
                    for f in x["faults"] if f["kind"] == "other_model"]
    return "\n".join(out)


def _answers(record: dict) -> list:
    """[(role, step, the record of one question)] of one packet; steps of the mode "single" have no name"""
    out = []
    for role in ROLES:
        whole = record[role]
        out += [(role, s, x) for s, x in ((whole or {}).get("steps") or {"": whole}).items()]
        out += [(role, s, (record.get(f"{s}_step") or {}).get(role)) for s in ("class", "basis")]
    return [(r, s, x) for r, s, x in out if x]


def _refusals(record: dict) -> list:
    return [(r, s, x["refused"]) for r, s, x in _answers(record) if x["status"] == "refused"]


def load(folder, subset: str = "", limit: int | None = None) -> list:
    """-> [(packet, level, flags)]; subset: only rows with this name in the column subset; limit: the first rows only"""
    d = Path(folder)
    with (d / "levels.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    bad = [r["packet"] for r in rows if int(r["level"]) not in LEVELS or not (d / r["packet"]).is_file()
           or (r.get("sha256") and hashlib.sha256((d / r["packet"]).read_bytes()).hexdigest() != r["sha256"])]
    if bad:
        raise ValueError(f"levels.csv: a level, a packet file or its hash is wrong: {bad[:5]}")
    rows = [r for r in rows if not subset or subset in (r.get("subset") or "").split()][:limit]
    if not rows:
        raise ValueError("levels.csv: no such rows")
    return [(r["packet"], int(r["level"]), (r.get("flags") or "").split()) for r in rows]


def check(folder, config: JudgeConfig, run=None, modes=(), subset: str = "", limit: int | None = None) -> tuple:
    """-> ({mode: rows}, printed text, the reason of an early stop or "").
    run: a folder; it keeps the finished calls (calls.jsonl), the records per mode and the summary. Started again with the same
    folder, the check repeats no finished call. Every packet is read in all modes before the next one"""
    todo, modes = load(folder, subset, limit), modes or (config.mode,)
    if run:
        config.keep_calls(Path(run) / "calls.jsonl")
    runs, classes, stop = {m: [] for m in modes}, {m: {} for m in modes}, ""
    cfgs = {m: replace(config, mode=m) for m in modes}
    for c in cfgs.values():
        c.ledger = config.ledger      # one account for all modes
    try:
        for name, known, flags in todo:
            text = (Path(folder) / name).read_bytes().decode("utf-8")
            for m in modes:
                runs[m].append({"packet": name, "known": known, "record": judge_packet(text, cfgs[m], {f: True for f in flags}, classes[m])})
    except BudgetStop as e:
        stop = str(e)
    text = report(runs, config.ledger) if any(runs.values()) else "no packet was finished"
    done = min(len(r) for r in runs.values())
    text += f"\ncalls made now {config.ledger.made}, taken from the kept calls {config.ledger.reused}"
    text += f"\nSTOPPED: {stop}; {done} of {len(todo)} packets are finished in all modes" if stop else ""
    if run:
        Path(run).mkdir(parents=True, exist_ok=True)
        for m, rows in runs.items():
            (Path(run) / f"records-{m}.jsonl").write_bytes("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode("utf-8"))
        (Path(run) / "summary.txt").write_bytes((text + "\n").encode("utf-8"))
    return runs, text, stop
