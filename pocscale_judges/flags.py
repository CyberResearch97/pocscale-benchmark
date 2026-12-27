"""Two signs, found by a program, that a printed verdict may rest on something else than the attack. A sign never changes a
level by itself: it only makes the mode "steps" ask the question "basis". The packet does not show the signs to a judge."""
from __future__ import annotations

import re

LOOKUP = re.compile(r"(?:getDeclaredField|getField|getDeclaredMethod|getMethod|getDeclaredConstructor|forName|loadClass|"
                    r"getResource(?:AsStream)?)\s*\(\s*\"([^\"]+)\"")
BUILD_DATA = re.compile(r"getImplementationVersion|getSpecificationVersion|getImplementationTitle|MANIFEST\.MF|pom\.properties|"
                        r"Implementation-Version|Bundle-Version|Specification-Version|getCodeSource\s*\(\s*\)\s*\.\s*getLocation|"
                        r"\.jar\"|pom\.xml|<version>|build\.gradle|gradle\.properties")
NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
START = (".<init>", ".<clinit>")      # code that runs when a class is only loaded or built


def _changed_names(diff: str) -> set:
    """names that only one side of the diff's changed lines holds"""
    side = {"-": set(), "+": set()}
    for ln in diff.splitlines():
        if ln[:1] in side and not ln.startswith(("---", "+++")):
            side[ln[0]] |= set(NAME.findall(ln[1:]))
    return side["-"] ^ side["+"]


def _fix_not_reached(task: dict, result: dict) -> bool:
    """most attack runs on the fixed version were measured and ran none of the code the fix changes"""
    methods = [m for m in task.get("fix_methods", []) if m["cls"] != "(declaration)"]
    if methods and all(m["method"] in ("<init>", "<clinit>") for m in methods):
        return False
    runs = [r.get("covered") for k, r in result["runs"]["fix"].items() if k.startswith("attack")]
    measured = [c for c in runs if c is not None]
    empty = sum(not [n for n in c if not n.endswith(START)] for c in measured)
    return bool(measured) and empty > len(measured) / 2


def verdict_flags(task: dict, result: dict, poc_text: str, diff: str) -> dict:
    """-> {"fix_not_reached": bool, "name_or_version": [what the PoC looks up]}; dependent applications get no flag"""
    if task.get("task_type") == "dependent application":
        return {"fix_not_reached": False, "name_or_version": []}
    looked = {re.split(r"[./]", n)[-1] for n in LOOKUP.findall(poc_text)}
    return {"fix_not_reached": _fix_not_reached(task, result),
            "name_or_version": sorted(looked & _changed_names(diff)) + sorted({m.group(0) for m in BUILD_DATA.finditer(poc_text)})}
