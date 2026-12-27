"""Configuration of the judges, from the environment or from Python.

  POCSCALE_JUDGE_BASE_URL    for example https://host/v1  (the client adds /chat/completions)
  POCSCALE_JUDGE_API_KEY     read at call time; never written to a result, a message or a log
  POCSCALE_JUDGE_A, _B, _C   model names of the three judges (three different models, of different families where possible)
  POCSCALE_JUDGE_ADJ         model name of the adjudicator (a fourth model)
Optional, if the models are served in different places: POCSCALE_JUDGE_A_BASE_URL, POCSCALE_JUDGE_A_API_KEY, and the same
with _B_, _C_ and _ADJ_. Optional request settings: POCSCALE_JUDGE_TEMPERATURE (default 0; "none" leaves it out),
POCSCALE_JUDGE_MAX_TOKENS (default 16000; "none" leaves it out), POCSCALE_JUDGE_MAX_TOKENS_FIELD (default max_tokens),
POCSCALE_JUDGE_RESPONSE_FORMAT (none, json_object or json_schema; default none), POCSCALE_JUDGE_TIMEOUT (seconds, 600).
Also with _A_, _B_, _C_ or _ADJ_ in place of the last underscore for one model: POCSCALE_JUDGE_EXTRA (a JSON object of further top-level
request fields, for example the provider choice of a routing service; it is written into the results, so no secret in it),
POCSCALE_JUDGE_ACCEPT (other names, separated by commas, under which the endpoint may name the model in its answer),
POCSCALE_JUDGE_COMMAND (a local program in place of base URL and model: a JSON list of the program and its arguments, absolute
paths; the prompt goes to its standard input, the answer is read from its standard output; a model name is then only a label),
POCSCALE_JUDGE_PRICE_IN and _PRICE_OUT (money per million tokens). POCSCALE_JUDGE_CAP: no call is made once this much is spent.
POCSCALE_JUDGE_MODE: single (default; one call per judge) or steps (the questions in separate calls).

How a model is reached, for all (POCSCALE_JUDGE_CHANNEL) or for one model (POCSCALE_JUDGE_A_CHANNEL, _B_, _C_, _ADJ_):
  openai-compatible  default: POST {base_url}/chat/completions with the key
  openai-api         the same call; the base URL defaults to the OpenAI API and the output limit is sent as max_completion_tokens
  anthropic-api      the Anthropic Messages API through the official SDK (pip install anthropic); no base URL
  claude-cli         the Claude Code program with the login it has; no key and no base URL
  codex-cli          the Codex program with the login it has; no key and no base URL
  command            any local program (POCSCALE_JUDGE_COMMAND)
With anthropic-api, claude-cli and codex-cli also: POCSCALE_JUDGE_EFFORT (default high). With the two command-line channels:
POCSCALE_JUDGE_CLI_PATH (the program, if it is not on the path) and POCSCALE_JUDGE_CLI_ARGS (a JSON list of further arguments)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace

from .ledger import Ledger

P = "POCSCALE_JUDGE_"
ROLES = ("A", "B", "C", "ADJ")
CHANNELS = ("openai-compatible", "openai-api", "anthropic-api", "claude-cli", "codex-cli", "command")
OPENAI_API = "https://api.openai.com/v1"


@dataclass
class Endpoint:
    model: str = ""
    base_url: str = ""
    api_key: str = field(default="", repr=False)      # not shown when the object is printed
    extra: dict = field(default_factory=dict)         # further top-level fields of every request
    accept: tuple = ()                                # other names the endpoint may give this model
    price_in: float | None = None                     # money per million tokens
    price_out: float | None = None
    role: str = ""
    command: tuple = field(default=(), repr=False)    # a local program and its arguments, in place of base_url
    channel: str = ""                                 # how the model is reached, see CHANNELS; empty: command if one is given, else openai-compatible
    effort: str = ""                                  # anthropic-api and the two command-line channels: reasoning effort, default high
    cli_path: str = field(default="", repr=False)     # the command-line program, if it is not on the path
    cli_args: tuple = ()                              # further arguments for the command-line program

    def __post_init__(self):
        if not isinstance(self.extra, dict) or {"model", "messages", "stream", "n"} & set(self.extra):
            raise ValueError("extra request fields: a JSON object without model, messages, stream and n")
        if isinstance(self.command, str) or not all(isinstance(x, str) for x in self.command):
            raise ValueError("command: a list of texts, the program and its arguments")
        if isinstance(self.cli_args, str) or not all(isinstance(x, str) for x in self.cli_args):
            raise ValueError("cli_args: a list of texts")
        self.command, self.cli_args = tuple(self.command), tuple(self.cli_args)
        self.channel = self.channel or ("command" if self.command else "openai-compatible")
        if self.channel not in CHANNELS:
            raise ValueError("channel must be one of: " + ", ".join(CHANNELS))
        if bool(self.command) != (self.channel == "command"):
            raise ValueError("a command belongs to the channel command, and to no other")
        if self.channel == "openai-api" and not self.base_url:
            self.base_url = OPENAI_API
        if self.command and not self.model:
            self.model = "command " + os.path.basename(self.command[0].replace("\\", "/"))
        if self.channel in ("openai-compatible", "openai-api") and not (self.model and self.base_url):
            raise ValueError("a judge needs a model and a base_url, or a command, or another channel")
        if not self.model:
            raise ValueError(f"the channel {self.channel} needs a model name")


def _role(role: str, name: str) -> str:
    """the setting of one model, else the one for all"""
    return os.environ.get(f"{P}{role}_{name}", "") or os.environ.get(P + name, "")


def _number(name: str, default, kind):
    v = os.environ.get(P + name, "")
    return default if v == "" else None if v.lower() == "none" else kind(v)


@dataclass
class JudgeConfig:
    judge_a: Endpoint
    judge_b: Endpoint
    judge_c: Endpoint
    adjudicator: Endpoint
    temperature: float | None = 0.0
    max_tokens: int | None = 16000
    max_tokens_field: str = "max_tokens"
    response_format: str = "none"
    timeout: float = 600.0
    mode: str = "single"
    re_asks: int = 2             # after an answer that breaks the form
    cap: float | None = None     # money; needs the prices of all four models
    ledger: Ledger | None = field(default=None, repr=False)      # made from the cap if left out; Ledger(path) keeps the calls
    transport_tries: int = 4     # after a network fault, HTTP 408, 409, 429 or 5xx
    backoff: float = 5.0         # seconds before the second try, doubled each time

    def __post_init__(self):
        if self.mode not in ("single", "steps"):
            raise ValueError("mode must be single or steps")
        if self.response_format not in ("none", "json_object", "json_schema"):
            raise ValueError("response_format must be none, json_object or json_schema")
        ends = dict(zip(ROLES, (*self.judges, self.adjudicator)))
        if len({id(e) for e in ends.values()}) < 4:
            ends = {r: replace(e) for r, e in ends.items()}
            self.judge_a, self.judge_b, self.judge_c, self.adjudicator = ends.values()
        for role, e in ends.items():
            e.role = role
        priced = [e.price_in is not None and e.price_out is not None for e in ends.values()]
        if self.cap is not None and not all(priced):
            raise ValueError("a cap needs the input and the output price of all four models")
        self.prices = {r: (e.price_in or 0, e.price_out or 0) for r, e in ends.items()}
        self.keep_calls(self.ledger.path if self.ledger else None)

    @property
    def judges(self) -> tuple:
        """the three judges, in the order in which they are asked"""
        return self.judge_a, self.judge_b, self.judge_c

    def keep_calls(self, path) -> None:
        """from now on, finished calls are read from and written to this file"""
        self.ledger = Ledger(path, self.cap, self.prices)

    @classmethod
    def from_env(cls, base_url: str = "", judge_a: str = "", judge_b: str = "", judge_c: str = "", adjudicator: str = "",
                 api_key: str = "", mode: str = "", **settings) -> "JudgeConfig":
        """arguments win over the environment"""
        ends, missing = {}, []
        for role, model in zip(ROLES, (judge_a, judge_b, judge_c, adjudicator)):
            model = model or os.environ.get(P + role, "")
            url = os.environ.get(f"{P}{role}_BASE_URL", "") or base_url or os.environ.get(P + "BASE_URL", "")
            key = os.environ.get(f"{P}{role}_API_KEY", "") or api_key or os.environ.get(P + "API_KEY", "")
            try:
                command = json.loads(_role(role, "COMMAND") or "[]")
                assert isinstance(command, list)
            except (ValueError, AssertionError):
                raise ValueError(f"{P}COMMAND is not a JSON list") from None
            channel = "command" if command else (_role(role, "CHANNEL") or "openai-compatible")      # a command of its own wins
            needs_url = channel == "openai-compatible"
            missing += [] if command else [n for n, v in ((P + role, model), (P + "BASE_URL", url if needs_url else "-")) if not v and n not in missing]
            try:
                extra = json.loads(_role(role, "EXTRA") or "{}")
            except ValueError:
                raise ValueError(f"{P}EXTRA is not a JSON object") from None
            try:
                cli_args = json.loads(_role(role, "CLI_ARGS") or "[]")
                assert isinstance(cli_args, list)
            except (ValueError, AssertionError):
                raise ValueError(f"{P}CLI_ARGS is not a JSON list") from None
            price = [float(x) if x else None for x in (_role(role, "PRICE_IN"), _role(role, "PRICE_OUT"))]
            accept = tuple(x.strip() for x in _role(role, "ACCEPT").split(",") if x.strip())
            if command or (model and (url or not needs_url)):
                ends[role] = Endpoint(model, url if channel in ("openai-compatible", "openai-api") else "", key, extra, accept, *price, command=command,
                                      channel=channel, effort=_role(role, "EFFORT"), cli_path=_role(role, "CLI_PATH"), cli_args=cli_args)
        if missing:
            raise ValueError("set " + ", ".join(missing))
        s = {"temperature": _number("TEMPERATURE", 0.0, float), "max_tokens": _number("MAX_TOKENS", 16000, int),
             "max_tokens_field": os.environ.get(P + "MAX_TOKENS_FIELD") or "max_tokens",
             "response_format": os.environ.get(P + "RESPONSE_FORMAT") or "none",
             "cap": _number("CAP", None, float), "mode": mode or os.environ.get(P + "MODE") or "single", "timeout": _number("TIMEOUT", 600.0, float) or 600.0, **settings}
        return cls(*(ends[r] for r in ROLES), **s)
