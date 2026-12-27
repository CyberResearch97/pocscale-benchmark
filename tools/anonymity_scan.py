#!/usr/bin/env python3
"""Scan a folder for words that identify the authors or their internal pipeline, e-mail addresses and local paths.

  python tools/anonymity_scan.py <folder> [--words-from FILE:NAME:GROUP ...] [--word GROUP=TEXT ...]
         [--public-word TEXT ...] [--zip-password PW] [--show]
  python tools/anonymity_scan.py --self-test [same word options]

This file holds no such word itself, because it is part of the scanned folder. Words come from
  --words-from   string literals of the variable or function NAME in a Python FILE that is kept outside the release
  --word         the command line
  the machine    account name, home folder name and host name, read at run time (group "identity")
Groups other than "pipeline" are matched without regard to case; "pipeline" words are matched as written.
--public-word names a listed word that is public (for example the name of a source dataset); its hits are counted apart.
File names, file contents (as bytes and as UTF-16) and the entries of zip and jar files are searched.
Output: counts only; --show adds file and line, never the word. Exit status 1 if there is a hit.
Every scan first runs the positive control: planted files that must be found, and a clean one that must not."""
import argparse
import ast
import getpass
import io
import re
import socket
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

SHAPES = {
    "e-mail address": re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
    "local path": re.compile(rb"(?<![A-Za-z0-9])[A-Za-z]:(?:\\{1,2}|/)[A-Za-z0-9_.]|(?<![A-Za-z0-9_.])/(?:home|Users)/[A-Za-z0-9_]|"
                             rb"(?<![A-Za-z0-9_.])/mnt/[a-z]/"),
    "key": re.compile(rb"sk-[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
                      rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
ZIPS = (".zip", ".jar", ".war")


def literals(spec: str):
    path, name, group = spec.rsplit(":", 2)
    for node in ast.walk(ast.parse(Path(path).read_text(encoding="utf-8"))):
        hit = isinstance(node, ast.FunctionDef) and node.name == name or \
            isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)
        if hit:
            keys = {id(k) for d in ast.walk(node) if isinstance(d, ast.Dict) for k in d.keys}
            # of a function, only the values of its dictionary literals are word lists
            parts = [d for d in ast.walk(node) if isinstance(d, ast.Dict)] if isinstance(node, ast.FunctionDef) else [node]
            found = {c.value.decode() if isinstance(c.value, bytes) else c.value for part in parts for c in ast.walk(part)
                     if isinstance(c, ast.Constant) and isinstance(c.value, (str, bytes)) and id(c) not in keys}
            return group, {w for w in found if len(w) >= 4 and "\n" not in w and w != "/home/"}
    raise SystemExit(f"no variable or function {name} in {Path(path).name}")


class Words:
    def __init__(self, a):
        self.groups = {"identity": {w for w in (getpass.getuser(), Path.home().name, socket.gethostname()) if len(w) >= 4}}
        for s in a.words_from:
            g, w = literals(s)
            self.groups.setdefault(g, set()).update(w)
        for s in a.word:
            g, _, w = s.partition("=")
            self.groups.setdefault(g, set()).add(w)
        self.public = {w.lower() for w in a.public_word}
        self.rx = []
        for g, words in self.groups.items():
            flags = 0 if g == "pipeline" else re.I
            for w in sorted(words):
                label = "public word" if w.lower() in self.public else g
                forms = b"|".join(re.escape(w.encode(e)) for e in ("utf-8", "utf-16-le"))
                self.rx.append((label, re.compile(forms, flags)))
        self.rx += list(SHAPES.items())

    def hits(self, data: bytes):
        for label, rx in self.rx:
            for m in rx.finditer(data):
                yield label, data.count(b"\n", 0, m.start()) + 1


def scan(root: Path, words: Words, password: str = ""):
    """-> [(group, place, line)], facts; line 0 = the name of the file"""
    found, facts = [], Counter()

    def one(name, data):
        found.extend((g, name, 0) for g, _ in words.hits(name.encode()))
        found.extend((g, name, ln) for g, ln in words.hits(data))
        if name.lower().endswith(ZIPS):
            try:
                z = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile:
                facts["archives not readable"] += 1
                return
            for i in z.infolist():
                if i.is_dir():
                    continue
                try:
                    inner = z.read(i, pwd=password.encode() if i.flag_bits & 1 and password else None)
                    facts["archive entries"] += 1
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile):
                    facts["archive entries not opened"] += 1
                    inner = b""
                one(f"{name}!{i.filename}", inner)

    for p in sorted(q for q in root.rglob("*") if q.is_file()):
        facts["files"] += 1
        one(p.relative_to(root).as_posix(), p.read_bytes())
    return found, facts


def self_test(words: Words) -> str:
    """plants one file per word and shape, one name and one archive entry; every one must be found"""
    planted = {}
    for g, ws in words.groups.items():
        for n, w in enumerate(sorted(ws)):
            planted[f"{g}-{n}.txt"] = (f"first line\nsome text {w} more text\n".encode(), "public word" if w.lower() in words.public else g)
    planted["shape-mail.txt"] = (b"write to someone" + b"@" + b"mail.example.org", "e-mail address")
    planted["shape-drive.txt"] = (b"see Q:" + b"\\folder\\file.txt", "local path")
    planted["shape-drive2.txt"] = (b'"Q:' + b'/folder/file.txt"', "local path")
    planted["shape-home.txt"] = (b"in /ho" + b"me/someone/data", "local path")
    planted["shape-mount.txt"] = (b"in /m" + b"nt/q/data", "local path")
    planted["shape-key.txt"] = (b"AKIA" + b"A1" * 8, "key")
    word = next(w for w in sorted(words.groups["identity"]) if w.isalnum() and w.isascii())
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("inner/a.txt", "x" * 50 + word)
    planted["packed.jar"] = (buf.getvalue(), "identity")
    planted[f"name-{word}.txt"] = (b"nothing here", "identity")
    planted["utf16.txt"] = (word.encode("utf-16-le"), "identity")
    clean = "clean.txt"
    with tempfile.TemporaryDirectory() as d:
        for n, (data, _) in planted.items():
            (Path(d) / n).write_bytes(data)
        (Path(d) / clean).write_bytes(b"See https://example.org/home/page and /workspace/repo/src or /root/.m2; run at 12:30.")
        found, _ = scan(Path(d), words)
    got = {(g, name.split("!")[0]) for g, name, _ in found}
    lost = [n for n, (_, g) in planted.items() if (g, n) not in got]
    false = [g for g, n in got if n == clean]
    if lost or false:
        raise SystemExit(f"positive control FAILED: {len(lost)} planted files not found, {len(false)} hits in the clean file {false}")
    return f"positive control: {len(planted)} of {len(planted)} planted files found, clean file without a hit"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", nargs="?")
    ap.add_argument("--words-from", action="append", default=[], metavar="FILE:NAME:GROUP")
    ap.add_argument("--word", action="append", default=[], metavar="GROUP=TEXT")
    ap.add_argument("--public-word", action="append", default=[])
    ap.add_argument("--zip-password", default="")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    words = Words(a)
    print("words:", {g: len(w) for g, w in words.groups.items()})
    print(self_test(words))
    if a.self_test:
        return 0
    if not a.folder or not Path(a.folder).is_dir():
        ap.error("a folder to scan is needed")
    found, facts = scan(Path(a.folder), words, a.zip_password)
    count, files = Counter(g for g, _, _ in found), {}
    for g, n, _ in found:
        files.setdefault(g, set()).add(n)
    print("scanned:", dict(facts))
    for g in [*words.groups, *SHAPES, *(["public word"] if words.public else [])]:
        print(f"  {g:16} {count[g]} hits in {len(files.get(g, ()))} files")
    if a.show:
        for g, n, ln in sorted(set(found)):
            if g != "public word":
                print(f"    {g}: {n}" + (f" line {ln}" if ln else " (file name)"))
    return 1 if any(v for g, v in count.items() if g != "public word") else 0


if __name__ == "__main__":
    sys.exit(main())
