"""Named channels beside the OpenAI-compatible call (client.py) and the plain local program (command.py):

  anthropic-api   the Anthropic Messages API through the official SDK (pip install anthropic)
  claude-cli      the Claude Code command-line program, with the login it already has (for example a subscription)
  codex-cli       the Codex command-line program, with the login it already has
  openai-api      the OpenAI-compatible call with the base URL of the OpenAI API as default (handled in client.py)

Each function returns the record that client.chat returns. A refusal is an answer and is never asked again; no channel
names a fallback model, because an answer of another model is not a reading of the judge that was asked."""
from __future__ import annotations

import json
import os
import tempfile

import re
import shutil

from . import command

PROGRAM = {"claude-cli": "claude", "codex-cli": "codex"}
# in place of the program's own system prompt, which is written for work on code with tools
READER = "You read one document and answer the questions about it. Follow the instructions in the message exactly and give only the answer that it asks for."
FLAGGED = re.compile(r"flagged for possible cybersecurity risk|cybersecurity risk|content[ _-]?policy|safety (?:filter|system)", re.I)


class ChannelError(RuntimeError):
    """no usable answer; the message never holds a key"""


def _one_turn(messages: list) -> tuple:
    """-> (system text, one user text). A re-ask is folded into the user text, so that no earlier turn is replayed"""
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    rest = [m for m in messages if m["role"] != "system"]
    out = [rest[0]["content"]] if rest else []
    for m in rest[1:]:
        out.append(("Your earlier answer was:\n" if m["role"] == "assistant" else "") + m["content"])
    return system, "\n\n".join(out)


# ---------------------------------------------------------------- Anthropic Messages API

def anthropic_request(ep, messages: list, cfg) -> dict:
    """the request as it is sent. Thinking is adaptive and its depth is set by the effort; these models take no
    temperature, so the configured one is left out and listed in settings_dropped"""
    system, user = _one_turn(messages)
    req = {"model": ep.model, "max_tokens": cfg.max_tokens or 16000, "thinking": {"type": "adaptive"},
           "output_config": {"effort": ep.effort or "high"}, "messages": [{"role": "user", "content": user}]}
    if system:
        req["system"] = system
    req.update(ep.extra)
    return req


def anthropic_chat(ep, messages: list, cfg, client=None) -> dict:
    """one call. The key is POCSCALE_JUDGE_[A_|B_|C_|ADJ_]API_KEY if set; else the SDK finds the credentials itself
    (ANTHROPIC_API_KEY, or the sign-in of `ant auth login`). `client` is for tests"""
    req = anthropic_request(ep, messages, cfg)
    key = cfg.ledger.key(ep.role, cfg.mode, "anthropic-api", req)
    kept = cfg.ledger.look_up(key)
    if kept is not None:
        return kept
    cfg.ledger.guard()
    try:
        import anthropic
    except ImportError:
        raise ChannelError("the channel anthropic-api needs the package `anthropic` (pip install anthropic)") from None
    if client is None:
        client = anthropic.Anthropic(**({"api_key": ep.api_key} if ep.api_key else {}), timeout=cfg.timeout,
                                     max_retries=max(cfg.transport_tries - 1, 0))
    try:
        with client.messages.stream(**req) as stream:
            msg = stream.get_final_message()
    except anthropic.BadRequestError as e:
        raise ChannelError(f"no answer from {ep.model}: bad request: {e.message[:300]}") from None
    except anthropic.AuthenticationError:
        raise ChannelError(f"no answer from {ep.model}: the credentials were not accepted") from None
    except anthropic.PermissionDeniedError as e:
        raise ChannelError(f"no answer from {ep.model}: permission denied: {e.message[:300]}") from None
    except anthropic.NotFoundError:
        raise ChannelError(f"no answer from {ep.model}: model or endpoint not found") from None
    except anthropic.RateLimitError:
        raise ChannelError(f"no answer from {ep.model}: still rate limited after the retries") from None
    except anthropic.APIStatusError as e:
        raise ChannelError(f"no answer from {ep.model}: HTTP {e.status_code}: {e.message[:300]}") from None
    except anthropic.APIConnectionError as e:
        raise ChannelError(f"no answer from {ep.model}: {type(e).__name__}") from None
    text = "".join(b.text for b in msg.content if b.type == "text")
    stop, why = msg.stop_reason or "", ""
    if stop == "refusal":
        d = getattr(msg, "stop_details", None)
        why = f"refusal: {getattr(d, 'category', None) or 'no category'}: {getattr(d, 'explanation', None) or ''}".strip()
    out = {"text": text, "refusal": why, "finish_reason": "length" if stop == "max_tokens" else stop, "model": msg.model or "",
           "provider": "anthropic-api", "input_tokens": msg.usage.input_tokens, "output_tokens": msg.usage.output_tokens,
           "settings_dropped": ["temperature"] if cfg.temperature is not None else []}
    cfg.ledger.add(key, ep.role, cfg.mode, ep.model, out, sum(len(m["content"]) for m in messages))
    return out


# ---------------------------------------------------------------- command-line programs with their own login

def cli_command(ep) -> list:
    """The program gets no tool, no file access beyond an empty folder, no web search and no user settings: it only reads the prompt.
    POCSCALE_JUDGE_[..]CLI_PATH names the program if it is not on the path; POCSCALE_JUDGE_[..]CLI_ARGS (a JSON list) adds arguments,
    for example the flag of an access program for security content that your account has"""
    name = PROGRAM[ep.channel]
    program = ep.cli_path or shutil.which(name) or name
    effort = ep.effort or "high"
    if ep.channel == "claude-cli":
        args = ["-p", "--model", ep.model, "--effort", effort, "--output-format", "json", "--tools", "", "--disable-slash-commands",
                "--strict-mcp-config", "--setting-sources", "project", "--no-session-persistence", "--system-prompt", READER]
    else:
        args = ["exec", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check", "--sandbox", "read-only",
                "--web-search", "disabled", "--no-subagents", "--no-read-memories", "--model", ep.model, "--effort", effort, "--json"]
    tail = ["-"] if ep.channel == "codex-cli" else []      # codex: the prompt comes from standard input
    return [program, *args, *ep.cli_args, *tail]


def parse_claude(out: str) -> dict:
    """the single JSON result of `claude -p --output-format json`"""
    try:
        d = json.loads(out.strip().splitlines()[-1])
        assert isinstance(d, dict)
    except (ValueError, AssertionError, IndexError):
        raise ChannelError("the output of the program is not its JSON result") from None
    if d.get("is_error") or d.get("subtype") not in (None, "success"):
        raise ChannelError(f"the program reports an error: {str(d.get('result') or d.get('subtype'))[:300]}")
    used = d.get("modelUsage") if isinstance(d.get("modelUsage"), dict) else {}
    main = max(used, key=lambda m: (used[m] or {}).get("outputTokens", 0)) if used else ""
    u = d.get("usage") if isinstance(d.get("usage"), dict) else {}
    counts = [u.get(k) for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")]
    stop = d.get("stop_reason") or ""
    return {"text": d.get("result") or "", "refusal": "refusal" if stop == "refusal" else "", "finish_reason": "length" if stop == "max_tokens" else stop,
            "model": main, "provider": "claude-cli" + (" (also: " + ", ".join(sorted(m for m in used if m != main)) + ")" if len(used) > 1 else ""),
            "input_tokens": sum(c for c in counts if isinstance(c, int)) if isinstance(u.get("input_tokens"), int) else None,
            "output_tokens": u.get("output_tokens") if isinstance(u.get("output_tokens"), int) else None, "settings_dropped": []}


def parse_codex(out: str) -> dict:
    """the JSON lines of `codex exec --json`: the last agent message, the token counts of the turns, and error events.
    The program does not name the model that answered"""
    text, tokens, errors, seen = "", [0, 0], [], False
    for ln in out.splitlines():
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        item = e.get("item") if isinstance(e.get("item"), dict) else {}
        if e.get("type") == "item.completed" and item.get("type") == "agent_message":
            text = item.get("text") or ""
        elif e.get("type") == "turn.completed" and isinstance(e.get("usage"), dict):
            seen = True
            tokens[0] += e["usage"].get("input_tokens") or 0
            tokens[1] += e["usage"].get("output_tokens") or 0
        elif e.get("type") in ("error", "turn.failed") or item.get("type") == "error":
            errors.append(json.dumps(e.get("error") or e.get("message") or item.get("message") or e, ensure_ascii=False)[:300])
    flagged = next((x for x in errors if FLAGGED.search(x)), "")
    if flagged:
        return {"text": "", "refusal": flagged, "finish_reason": "refusal", "model": "", "provider": "codex-cli", "input_tokens": tokens[0] if seen else None,
                "output_tokens": tokens[1] if seen else None, "settings_dropped": []}
    if not text:
        raise ChannelError("the program gave no answer" + (": " + errors[-1] if errors else ""))
    return {"text": text, "refusal": "", "finish_reason": "", "model": "", "provider": "codex-cli", "input_tokens": tokens[0] if seen else None,
            "output_tokens": tokens[1] if seen else None, "settings_dropped": []}


def _remove(path: str) -> None:
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


def cli_chat(ep, messages: list, cfg, run=command.run, schema: dict | None = None) -> dict:
    """one call of the program; it is not repeated after a failure. `run` is for tests.
    codex-cli gets the form of the answer as a schema file, so that its answer is one valid JSON object"""
    system, user = _one_turn(messages)
    text = (system + "\n\n" + user) if system else user
    cmd = cli_command(ep)
    with_schema = bool(schema) and ep.channel == "codex-cli"
    key = cfg.ledger.key(ep.role, cfg.mode, ep.channel, {"arguments": cmd[1:], "prompt": text, **({"schema": schema} if with_schema else {})})
    kept = cfg.ledger.look_up(key)
    if kept is not None:
        return kept
    cfg.ledger.guard()
    path = ""
    if with_schema:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(schema, f)
        path, cmd = f.name, cmd[:-1] + ["--output-schema", f.name, cmd[-1]]
    try:
        raw = run(cmd, text, cfg.timeout)
    except command.CommandError as e:
        _remove(path)
        if FLAGGED.search(str(e)):
            out = {"text": "", "refusal": str(e)[:300], "finish_reason": "refusal", "model": "", "provider": ep.channel, "input_tokens": None,
                   "output_tokens": None, "settings_dropped": []}
            cfg.ledger.add(key, ep.role, cfg.mode, ep.model, out, len(text))
            return out
        raise ChannelError(f"no answer from {ep.model} through {ep.channel}: {e}") from None
    _remove(path)
    out = (parse_claude if ep.channel == "claude-cli" else parse_codex)(raw)
    cfg.ledger.add(key, ep.role, cfg.mode, ep.model, out, len(text))
    return out
