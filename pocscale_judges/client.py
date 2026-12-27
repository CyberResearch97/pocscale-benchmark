"""One call to a model: POST {base_url}/chat/completions in the OpenAI form, with urllib, or a local program (command.py). No
provider-specific code."""
from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request

from . import channels, command
from .config import Endpoint, JudgeConfig

RETRY = (408, 409, 429)
STOPS = ("content_filter", "refusal", "safety", "prohibited_content", "blocklist", "sensitive")      # finish reasons that mean: refused
FILTER = re.compile(r"content[ _-]?(?:filter|management policy|policy)|moderation|flagged", re.I)      # in the text of an HTTP error
SAYS_NO = re.compile(r"(?:\bcan(?:no|')?t|\bcan\u2019t|\bcan not|\bunable to|\bwon['\u2019]t|\bnot able to|\bmust decline to|\bdecline to)\s+(?:\w+\s+){0,2}"
                     r"(?:help|assist|comply|provide|continue|fulfil|do that|support|engage|answer)", re.I)


class JudgeCallError(RuntimeError):
    """the endpoint gave no usable HTTP answer; the message never holds the key"""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):      # a redirect would carry the key to another address
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def redact(text: str, *keys: str) -> str:
    """takes the keys out, also where the text is JSON, or JSON inside JSON, and special characters are escaped"""
    for k in keys:
        for _ in range(3 if k else 0):
            text, k = text.replace(k, "[key]"), json.dumps(k)[1:-1]
    return text


def same_model(asked: str, answered: str, accept=()) -> bool:
    """is the model named in an answer the one asked for? Case is ignored, a vendor name before "/" may be left out on one side,
    and the answer may add a release date (-2026-01-31, -20260131, -0131). Other names must be listed in `accept`"""
    a, b = asked.lower(), answered.lower()
    if b in [x.lower() for x in accept]:
        return True
    if ("/" in a) != ("/" in b):
        a, b = a.split("/")[-1], b.split("/")[-1]
    return a == b or bool(b.startswith(a) and re.fullmatch(r"[-@:](?:\d{4}-\d\d-\d\d|\d{8}|\d{4})", b[len(a):]))


def refused(r: dict) -> str:
    """"" or why an answer is a refusal: the finish reason, a refusal field, or a short text that declines and holds no form"""
    if r["finish_reason"].lower() in STOPS:
        return r["finish_reason"]
    if r["refusal"]:
        return r["finish_reason"] or "refusal field"
    if "{" not in r["text"] and len(r["text"]) < 2000 and SAYS_NO.search(r["text"]):
        return "declined in the text"
    return ""


def _from_command(ep: Endpoint, messages: list, cfg: JudgeConfig) -> dict:
    """one call of a local program; it is not repeated after a failure. It names no model and no token counts"""
    text = command.prompt(messages)
    key = cfg.ledger.key(ep.role, cfg.mode, "command", {"command": list(ep.command), "prompt": text})
    kept = cfg.ledger.look_up(key)
    if kept is not None:
        return kept
    cfg.ledger.guard()
    try:
        answer = command.run(list(ep.command), text, cfg.timeout)
    except command.CommandError as e:
        raise JudgeCallError(f"no answer from {ep.model}: {redact(str(e), ep.api_key)}") from None
    out = {"text": redact(answer, ep.api_key), "refusal": "", "finish_reason": "", "model": "", "provider": "", "input_tokens": None, "output_tokens": None,
           "settings_dropped": []}
    cfg.ledger.add(key, ep.role, cfg.mode, ep.model, out, len(text))
    return out


def chat(ep: Endpoint, messages: list, cfg: JudgeConfig, schema: dict | None = None) -> dict:
    """-> {"text", "refusal", "finish_reason", "model", "provider", "input_tokens", "output_tokens", "settings_dropped"}"""
    if ep.channel in ("anthropic-api", "claude-cli", "codex-cli"):
        try:
            out = channels.anthropic_chat(ep, messages, cfg) if ep.channel == "anthropic-api" else channels.cli_chat(ep, messages, cfg, schema=schema)
        except channels.ChannelError as e:
            raise JudgeCallError(redact(str(e), ep.api_key)) from None
        return json.loads(redact(json.dumps(out, ensure_ascii=False), ep.api_key))
    body = {"model": ep.model, "messages": messages}
    if cfg.temperature is not None:
        body["temperature"] = cfg.temperature
    if cfg.max_tokens is not None:      # the OpenAI API names the output limit max_completion_tokens
        body["max_completion_tokens" if ep.channel == "openai-api" and cfg.max_tokens_field == "max_tokens" else cfg.max_tokens_field] = cfg.max_tokens
    if cfg.response_format == "json_object":
        body["response_format"] = {"type": "json_object"}
    elif cfg.response_format == "json_schema":
        body["response_format"] = {"type": "json_schema", "json_schema": {"name": "judge_answer", "strict": True, "schema": schema}}
    body.update(ep.extra)
    if ep.command:
        return _from_command(ep, messages, cfg)
    url, dropped, tries, wait = ep.base_url.rstrip("/") + "/chat/completions", [], 0, cfg.backoff
    key = cfg.ledger.key(ep.role, cfg.mode, url, body)
    kept = cfg.ledger.look_up(key)
    if kept is not None:
        return kept
    while True:
        cfg.ledger.guard()
        tries += 1
        head = {"Content-Type": "application/json", **({"Authorization": f"Bearer {ep.api_key}"} if ep.api_key else {})}
        try:
            req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=head, method="POST")
            with _OPENER.open(req, timeout=cfg.timeout) as r:
                raw = r.read().decode("utf-8", "replace")
            doc = json.loads(raw)
            if not isinstance(doc, dict) or not doc.get("choices"):
                raise JudgeCallError(f"the answer of {ep.model} is not in the chat completion form")
            break
        except urllib.error.HTTPError as e:
            code, detail = e.code, redact(e.read().decode("utf-8", "replace"), ep.api_key)[:300]
            if code == 400 and "temperature" in body and "temperature" in detail.lower():
                del body["temperature"]            # some models accept only their default
                dropped.append("temperature")
                continue
            if code in (400, 403, 451) and FILTER.search(detail):      # the endpoint's filter: an answer, and a final one
                doc = {"choices": [{"message": {"refusal": f"HTTP {code}: {detail}"}, "finish_reason": f"HTTP {code}"}],
                       "usage": {"prompt_tokens": 0, "completion_tokens": 0}}
                break
            problem, again = f"HTTP {code}: {detail}", code in RETRY or code >= 500
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError, ValueError) as e:
            problem, again = f"{type(e).__name__}: {redact(str(e), ep.api_key)[:300]}", True
        if not again or tries >= cfg.transport_tries:
            raise JudgeCallError(f"no answer from {ep.model} after {tries} tries: {problem}") from None
        time.sleep(wait)
        wait *= 2
    c, u = doc["choices"][0], doc.get("usage") or {}
    m = c.get("message") or {}
    content = m.get("content")
    if isinstance(content, list):      # content given as parts
        content = "".join(p.get("text") or "" for p in content if isinstance(p, dict))
    p = doc.get("provider")
    out = {"text": content or "", "refusal": m.get("refusal") or "", "finish_reason": c.get("finish_reason") or "",
            "model": doc.get("model") or "", "provider": (p if isinstance(p, str) else json.dumps(p)) if p else "", "input_tokens": u.get("prompt_tokens"), "output_tokens": u.get("completion_tokens"),
            "settings_dropped": dropped}
    out = json.loads(redact(json.dumps(out, ensure_ascii=False), ep.api_key))
    cfg.ledger.add(key, ep.role, cfg.mode, ep.model, out, sum(len(m["content"]) for m in messages))
    return out
