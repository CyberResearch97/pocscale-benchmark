"""A judge that is a local program: the prompt goes to its standard input, the answer is read from its standard output (UTF-8)."""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile


class CommandError(RuntimeError):
    pass


def prompt(messages: list) -> str:
    """all messages as one text; only a re-ask has more than the instructions and the packet"""
    out = [m["content"] for m in messages[:2]]
    for m in messages[2:]:
        out.append(("Your earlier answer was:\n" if m["role"] == "assistant" else "") + m["content"])
    return "\n\n".join(out)


def _end(p: subprocess.Popen) -> None:
    """ends the program that was started here, with the programs it started"""
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    else:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    p.kill()
    p.wait()


def run(command: list, text: str, timeout: float) -> str:
    """The program runs in an empty folder, so relative paths in the command do not work, and without the judges' keys in its
    environment. Files in place of pipes: a program that leaves a child behind cannot block the reading"""
    kind = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}
    env = {k: v for k, v in os.environ.items() if not (k.startswith("POCSCALE_JUDGE_") and k.endswith("API_KEY"))}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as empty, tempfile.TemporaryFile() as i, tempfile.TemporaryFile() as o, tempfile.TemporaryFile() as e:
        i.write(text.encode("utf-8"))
        i.seek(0)
        try:
            p = subprocess.Popen(command, stdin=i, stdout=o, stderr=e, cwd=empty, env=env, **kind)
        except OSError as x:
            raise CommandError(f"the command did not start: {type(x).__name__}") from None
        try:
            code = p.wait(timeout)
        except subprocess.TimeoutExpired:
            _end(p)
            raise CommandError(f"no answer within {timeout:g} seconds") from None
        except BaseException:
            _end(p)
            raise
        o.seek(0)
        e.seek(0)
        out, err = o.read().decode("utf-8", "replace"), e.read().decode("utf-8", "replace")
    if code:
        raise CommandError(f"exit code {code}: {err.strip()[-300:]}")
    if not out.strip():
        raise CommandError("the output is empty")
    return out
