"""Ask a model whether each finding is a real secret. One code path for every provider.

A provider only turns (system prompt, user prompt) into a reply. Everything else,
concurrency, batches of findings, retries, parsing and accounting, is the same
whoever answers.

The providers, chosen by whoever sets the tool up:
- local: a server speaking the OpenAI chat API on this machine (LM Studio, Ollama,
  llama.cpp), no key.
- openai-compatible: any API speaking it, with a key: OpenAI, Mistral, Gemini,
  OpenRouter, Groq, a company gateway (LiteLLM...).
- anthropic: Anthropic's own API, with a key.
- claude-code, codex: those subscriptions' CLIs, on their own login.
What the model is shown of a finding is a separate choice (prompts.EXPOSURES): by
default everything for a local model, nothing that could be a secret for the others.
"""

import json
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from . import config, prompts
from .models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate, Verdict

# a call that failed this many times is a failure on that candidate
ATTEMPTS = 3
# this many failures in a row and the provider is down or out of quota: the run stops
MAX_FAILURES_IN_A_ROW = 5
_TIMEOUT = 300  # seconds. a local model can be slow, a stuck one must not hang the run
_ANTHROPIC_VERSION = "2023-06-01"  # the Messages API's version header


@dataclass(frozen=True)
class Reply:
    text: str
    tokens_in: int | None = None
    tokens_out: int | None = None
    cost_usd: float | None = None


@dataclass(frozen=True)
class Provider:
    name: str
    model: str
    hosted: bool  # the prompt leaves this machine: off to an API or a subscription
    # (system, user), and for several findings at once: schema=, max_tokens=
    ask: Callable[..., Reply]


# who can be asked, and whether what they're sent leaves the machine
PROVIDERS = {"local": False, "openai-compatible": True, "anthropic": True,
             "claude-code": True, "codex": True}


def default_base_url(name: str) -> str:
    """Where a provider answers unless told otherwise. An openai-compatible API has no default."""
    return {"local": config.LOCAL_BASE_URL, "anthropic": config.ANTHROPIC_BASE_URL}.get(name, "")


def default_exposure(name: str) -> str:
    """Everything for a model on this machine; for one elsewhere, nothing that could be a secret."""
    return prompts.ALL if PROVIDERS[name] else prompts.CLEAR


# findings a call to a model elsewhere: a third of the tokens of one by one, same
# answers (prompts.V3). On this machine, where tokens cost nothing, one at a time
# is faster: 324 s against 409 s for 80 findings with Gemma 4 12B
HOSTED_BATCH = 20


def default_batch(provider: "Provider") -> int:
    return HOSTED_BATCH if provider.hosted else 1


class ProviderError(RuntimeError):
    """A call that got no reply: network, server, CLI. `status`: the HTTP one, if any."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class RunAborted(RuntimeError):
    """The provider kept failing: the run stopped rather than fail every candidate."""


def provider(
    name: str, model: str | None = None, base_url: str | None = None, key: str | None = None
) -> Provider:
    """The provider called `name`, on `model` or on that provider's default one.

    `base_url` is where an API or a local server answers, `key` the API key if it needs one.
    """
    if name not in PROVIDERS:
        raise ValueError(f"no provider called {name!r}: {', '.join(PROVIDERS)}")
    model = model or config.DEFAULT_MODELS[name]
    if name in ("local", "openai-compatible"):
        if not model:
            raise ValueError(f"{name}: which model? none given and no default")
        if name == "openai-compatible" and not base_url:
            raise ValueError("openai-compatible: the API's address is needed")
        return openai_chat(name, model, base_url or default_base_url(name), key)
    if name == "anthropic":
        if not key:
            raise ValueError("anthropic: an API key is needed")
        return anthropic(model, key, base_url or default_base_url(name))
    if name == "claude-code":
        return claude_code(model)
    return codex(model)


def _post(url: str, body: dict, headers: dict[str, str]) -> dict:
    """POST `body` as JSON, the answer as JSON. Any failure is a ProviderError."""
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers}
    )
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")[:300]
        raise ProviderError(f"HTTP {error.code} from {url}: {detail}", error.code) from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ProviderError(f"no answer from {url}: {error}") from error


def openai_chat(name: str, model: str, base_url: str, key: str | None) -> Provider:
    """The OpenAI chat API, on this machine (local) or anywhere else (openai-compatible)."""
    # the most precise request first. An API that refuses one of its options gets the
    # next one from then on: no thinking asked (an API that doesn't know the option),
    # then the bare request (a model that takes no temperature, a server without JSON
    # schemas): the prompt asks for JSON anyway, and parse() reads it out of prose
    level = [0]

    def ask(system: str, user: str, schema: dict = prompts.SCHEMA, max_tokens: int = 400) -> Reply:
        body = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        tuned = {
            "temperature": 0,
            "max_tokens": max_tokens,
            # constrained decoding: the server can only produce JSON of this shape
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "verdict", "strict": True, "schema": schema},
            },
        }
        # no thinking before the verdict: a classification gains nothing from it. Gemma
        # 4 spends some 300 tokens a finding on it by default, 30 s a call on this
        # machine; paid for, as tokens out, everywhere else
        requests = [{**body, **tuned, "reasoning_effort": "none"}, {**body, **tuned}, body]
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        url = base_url.rstrip("/") + "/chat/completions"
        while True:
            try:
                data = _post(url, requests[level[0]], headers)
                break
            except ProviderError as error:
                if level[0] == len(requests) - 1 or error.status not in (400, 422):
                    raise
                level[0] += 1
        usage = data.get("usage") or {}
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as error:
            raise ProviderError(f"no answer in the reply from {url}: {str(data)[:300]}") from error
        return Reply(
            text=text,
            tokens_in=usage.get("prompt_tokens"),
            tokens_out=usage.get("completion_tokens"),
        )

    return Provider(name, model, hosted=PROVIDERS[name], ask=ask)


def anthropic(model: str, key: str, base_url: str) -> Provider:
    """Anthropic's Messages API."""

    def ask(system: str, user: str, schema: dict = prompts.SCHEMA, max_tokens: int = 400) -> Reply:
        data = _post(
            base_url.rstrip("/") + "/v1/messages",
            {
                "model": model,
                "max_tokens": max_tokens,
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
            {"x-api-key": key, "anthropic-version": _ANTHROPIC_VERSION},
        )
        usage = data.get("usage") or {}
        blocks = data.get("content") or []
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        return Reply(
            text=text, tokens_in=usage.get("input_tokens"), tokens_out=usage.get("output_tokens")
        )

    return Provider("anthropic", model, hosted=True, ask=ask)


def list_models(name: str, base_url: str | None, key: str | None) -> list[str]:
    """The models an API offers to this key, as its /models lists them."""
    if name == "anthropic":
        url = (base_url or config.ANTHROPIC_BASE_URL).rstrip("/") + "/v1/models"
        headers = {"x-api-key": key or "", "anthropic-version": _ANTHROPIC_VERSION}
    else:
        url = (base_url or config.LOCAL_BASE_URL).rstrip("/") + "/models"
        headers = {"Authorization": f"Bearer {key}"} if key else {}
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return sorted(entry["id"] for entry in json.load(response).get("data", []))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")[:300]
        raise ProviderError(f"HTTP {error.code} from {url}: {detail}", error.code) from error
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as error:
        raise ProviderError(f"no model list from {url}: {error}") from error


_CLAUDE_INPUT_TOKENS = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")


def claude_code(model: str) -> Provider:
    def ask(system: str, user: str, schema: dict = prompts.SCHEMA, max_tokens: int = 400) -> Reply:
        # an empty folder to run in: no CLAUDE.md or project settings slip into the prompt
        with tempfile.TemporaryDirectory(prefix="secret-triage-") as folder:
            system_file = Path(folder) / "system.txt"
            system_file.write_text(system, encoding="utf-8")
            output = _run_cli(
                [
                    "claude", "-p",
                    "--model", model,
                    "--output-format", "json",
                    "--json-schema", json.dumps(schema),
                    "--system-prompt-file", str(system_file),
                    "--tools", "",  # a verdict, not an agent: nothing to read, run or fetch
                    "--strict-mcp-config",
                    "--setting-sources", "",
                    "--no-session-persistence",
                ],
                folder,
                user,
            )
        try:
            data = json.loads(output)
        except json.JSONDecodeError as error:
            raise ProviderError(f"claude printed no JSON: {output[:300]}") from error
        if data.get("is_error") or data.get("subtype") != "success":
            raise ProviderError(f"claude: {data.get('result') or data.get('subtype')}")
        usage = data.get("usage") or {}
        structured = data.get("structured_output")
        return Reply(
            text=json.dumps(structured) if structured is not None else data.get("result") or "",
            # cached or not, every input token was read by the model
            tokens_in=sum(usage.get(key) or 0 for key in _CLAUDE_INPUT_TOKENS),
            tokens_out=usage.get("output_tokens"),
            # what the same tokens would cost on the API. the subscription bills nothing per call
            cost_usd=data.get("total_cost_usd"),
        )

    return Provider("claude-code", model, hosted=True, ask=ask)


def codex(model: str | None) -> Provider:
    def ask(system: str, user: str, schema: dict = prompts.SCHEMA, max_tokens: int = 400) -> Reply:
        with tempfile.TemporaryDirectory(prefix="secret-triage-") as folder:
            schema_file = Path(folder) / "schema.json"
            schema_file.write_text(json.dumps(schema), encoding="utf-8")
            answer = Path(folder) / "answer.json"
            command = [
                "codex", "exec",
                "--skip-git-repo-check",
                "--ephemeral",
                "--sandbox", "read-only",
                "--cd", folder,
                "--output-schema", str(schema_file),
                "--output-last-message", str(answer),
                "--json",
            ]
            if model:
                command += ["--model", model]
            # codex takes one prompt, no separate system message. "-": read it from stdin
            output = _run_cli([*command, "-"], folder, f"{system}\n\n{user}")
            events = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
            failure = next(
                (event.get("message") for event in events if event.get("type") == "error"), None
            )
            if failure or not answer.is_file():
                raise ProviderError(f"codex: {failure or 'no answer'}")
            text = answer.read_text(encoding="utf-8")
        usage = next((e.get("usage") for e in events if e.get("type") == "turn.completed"), None)
        usage = usage or {}
        return Reply(
            text=text,
            tokens_in=usage.get("input_tokens"),
            tokens_out=usage.get("output_tokens"),
        )

    return Provider("codex", model or "default", hosted=True, ask=ask)


def _run_cli(command: list[str], folder: str, prompt: str) -> str:
    """Run an agent CLI with `prompt` on its stdin. Return what it printed.

    The prompt holds text copied from the scanned files, which anyone with write
    access to the share chose. It goes through stdin, never the command line: on
    Windows an npm-installed CLI is a .cmd script, and cmd.exe would read & and |
    in an argument as commands.
    """
    # found the way the shell would: claude.exe, codex.cmd... on Windows
    binary = shutil.which(command[0])
    if binary is None:
        raise ProviderError(f"{command[0]} not found on PATH")
    try:
        result = subprocess.run(
            [binary, *command[1:]],
            cwd=folder,
            capture_output=True,
            encoding="utf-8",
            input=prompt,
            timeout=_TIMEOUT,
        )
    except OSError as error:
        raise ProviderError(f"{command[0]} could not start: {error}") from error
    except subprocess.TimeoutExpired as error:
        raise ProviderError(f"{command[0]} took over {_TIMEOUT}s") from error
    if result.returncode != 0 and not result.stdout.strip():
        raise ProviderError(f"{command[0]}: {result.stderr.strip()[:300]}")
    return result.stdout


def parse(text: str) -> tuple[str, float, str]:
    """(verdict, confidence, reason) from a reply, or ValueError saying what's wrong with it.

    JSON wrapped in prose, or after a reasoning block, is taken out of it. Anything
    else that isn't exactly the expected object is an error, never a guess.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        found = re.findall(r"\{[^{}]*\}", text)
        if not found:
            raise ValueError("no JSON object in the reply") from None
        data = json.loads(found[-1])  # the answer comes last, after any thinking aloud
    return _checked(data)


def parse_batch(text: str, count: int) -> dict[int, tuple[str, float, str]]:
    """Each numbered finding's (verdict, confidence, reason), from 1 to `count`.

    A reply that isn't the expected object at all is a ValueError. An entry that
    doesn't parse, or a number answered twice or outside the batch, is left out:
    that finding gets no verdict, never another one's.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        try:
            data = json.loads(text[start : end + 1]) if 0 <= start < end else None
        except json.JSONDecodeError:
            data = None
        if data is None:
            raise ValueError("no JSON object in the reply") from None
    entries = data.get("verdicts") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError("the reply has no list of verdicts")
    answers: dict[int, tuple[str, float, str]] = {}
    twice: set[int] = set()
    for entry in entries:
        number = entry.get("id") if isinstance(entry, dict) else None
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= count:
            continue
        try:
            checked = _checked(entry)
        except ValueError:
            continue
        if number in answers:
            twice.add(number)
        answers[number] = checked
    return {number: answer for number, answer in answers.items() if number not in twice}


def _checked(data) -> tuple[str, float, str]:
    """(verdict, confidence, reason) from one answer's object, or ValueError."""
    if not isinstance(data, dict):
        raise ValueError("the reply is not a JSON object")
    verdict, confidence, reason = data.get("verdict"), data.get("confidence"), data.get("reason")
    if verdict not in (LABEL_SECRET, LABEL_NOT_SECRET):
        raise ValueError(f"verdict is {verdict!r}")
    if isinstance(confidence, bool) or not isinstance(confidence, int | float):
        raise ValueError(f"confidence is {confidence!r}")
    if not 0 <= confidence <= 1:
        raise ValueError(f"confidence {confidence} is outside 0..1")
    return verdict, float(confidence), reason if isinstance(reason, str) else ""


def judge(
    provider: Provider,
    prompt: prompts.Prompt,
    candidate: Candidate,
    started: float,
    *,
    exposure: str,
    others: Sequence[str] = (),
) -> Verdict:
    """One candidate, retried on a failed call. A reply that doesn't parse is not retried."""
    user = prompts.render(prompt, candidate, exposure=exposure, others=others)
    error = ""
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(2**attempt)  # 2 s, then 4 s
        sent = time.monotonic()
        try:
            reply = provider.ask(prompt.system, user)
        except ProviderError as failure:
            error = str(failure)
            continue
        latency = time.monotonic() - sent
        try:
            verdict, confidence, reason = parse(reply.text)
        except (ValueError, json.JSONDecodeError) as failure:
            verdict, confidence, reason, error = None, None, reply.text[:500], str(failure)
        else:
            error = None
        return Verdict(
            candidate_id=candidate.id,
            verdict=verdict,
            confidence=confidence,
            reason=reason,
            error=error,
            replied=True,
            tokens_in=reply.tokens_in,
            tokens_out=reply.tokens_out,
            cost_usd=reply.cost_usd,
            latency=latency,
            at=time.monotonic() - started,
        )
    return Verdict(
        candidate_id=candidate.id,
        verdict=None,
        confidence=None,
        reason="",
        error=error,
        replied=False,
        tokens_in=None,
        tokens_out=None,
        cost_usd=None,
        latency=0.0,
        at=time.monotonic() - started,
    )


def judge_batch(
    provider: Provider,
    prompt: prompts.Prompt,
    candidates: Sequence[Candidate],
    started: float,
    *,
    exposure: str,
    others: Mapping[str, Sequence[str]],
) -> list[Verdict]:
    """Several candidates in one call, retried on a failed call. Each gets its own answer.

    The call's tokens and cost are shared out between them, and each keeps the
    call's latency: what a finding cost, on average, in its batch.
    """
    user = prompts.render_batch(prompt, candidates, exposure=exposure, others=others)
    # the same room a finding has on its own. A verdict takes some 50 tokens, but a
    # model that thinks first spends hundreds: cut short, it would answer nothing.
    # only what is written is paid for, never the room
    budget = 400 * len(candidates)
    count, error = len(candidates), ""
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(2**attempt)  # 2 s, then 4 s
        sent = time.monotonic()
        try:
            reply = provider.ask(
                prompt.system, user, schema=prompts.BATCH_SCHEMA, max_tokens=budget
            )
        except ProviderError as failure:
            error = str(failure)
            continue
        latency = time.monotonic() - sent
        try:
            answers, unusable = parse_batch(reply.text, count), None
        except ValueError as failure:
            answers, unusable = {}, str(failure)
        verdicts = []
        for number, candidate in enumerate(candidates, start=1):
            answer = answers.get(number)
            verdicts.append(
                Verdict(
                    candidate_id=candidate.id,
                    verdict=answer[0] if answer else None,
                    confidence=answer[1] if answer else None,
                    # an unusable reply is kept once, as it came, not once per finding
                    reason=answer[2] if answer else reply.text[:500] if number == 1 else "",
                    error=None if answer else unusable or "no answer for it in the batch",
                    replied=True,
                    tokens_in=_share(reply.tokens_in, count, number),
                    tokens_out=_share(reply.tokens_out, count, number),
                    cost_usd=reply.cost_usd / count if reply.cost_usd is not None else None,
                    latency=latency,
                    at=time.monotonic() - started,
                )
            )
        return verdicts
    return [
        Verdict(
            candidate_id=candidate.id,
            verdict=None,
            confidence=None,
            reason="",
            error=error,
            replied=False,
            tokens_in=None,
            tokens_out=None,
            cost_usd=None,
            latency=0.0,
            at=time.monotonic() - started,
        )
        for candidate in candidates
    ]


def _share(total: int | None, count: int, number: int) -> int | None:
    """Finding `number`'s part (from 1) of a batch's `total`: the first takes the remainder."""
    if total is None:
        return None
    return total // count + (total % count if number == 1 else 0)


def probe(provider: Provider, exposure: str | None = None) -> Verdict:
    """Ask the provider about one made-up finding: does it answer, how, and how fast."""
    made_up = Candidate(
        id="probe",
        detector="probe",
        source="probe",
        path="share/it/deploy.ps1",
        line=3,
        rule="password-assignment",
        match="Welcome1!",
        context='$server = "srv-app01"\n$user = "svc_backup"\n$password = "Welcome1!"\n',
    )
    chosen = exposure or default_exposure(provider.name)
    return judge(provider, prompts.CURRENT, made_up, time.monotonic(), exposure=chosen)


def run(
    candidates: Sequence[Candidate],
    provider: Provider,
    prompt: prompts.Prompt,
    *,
    exposure: str,
    found: Sequence[Candidate] = (),
    concurrency: int = 1,
    batch: int = 1,
    on_verdict: Callable[[Verdict], None] = lambda verdict: None,
) -> list[Verdict]:
    """Every candidate through the provider, `batch` a call, `concurrency` calls at a time,
    in no fixed order.

    `found` is everything found where the candidates come from, sent or not: what
    else was found in a candidate's file is masked in its context too, when the
    exposure asks for it.
    """
    if batch < 1 or (batch > 1) != prompt.batched:
        raise ValueError(f"prompt {prompt.version} can't take {batch} findings a call")
    started = time.monotonic()
    verdicts: list[Verdict] = []
    failed_calls_in_a_row = 0
    by_file: dict[str, list[str]] = {}
    for c in [*found, *candidates]:
        by_file.setdefault(c.path, []).append(c.match)

    def one(candidate: Candidate) -> list[Verdict]:
        others = by_file[candidate.path]
        return [judge(provider, prompt, candidate, started, exposure=exposure, others=others)]

    def several(chunk: Sequence[Candidate]) -> list[Verdict]:
        return judge_batch(provider, prompt, chunk, started, exposure=exposure, others=by_file)

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        if batch == 1:
            futures = [pool.submit(one, c) for c in candidates]
        else:
            chunks = [candidates[i : i + batch] for i in range(0, len(candidates), batch)]
            futures = [pool.submit(several, chunk) for chunk in chunks]
        try:
            for future in as_completed(futures):
                answered = future.result()
                for verdict in answered:
                    verdicts.append(verdict)
                    on_verdict(verdict)
                replied = any(verdict.replied for verdict in answered)
                failed_calls_in_a_row = 0 if replied else failed_calls_in_a_row + 1
                if failed_calls_in_a_row >= MAX_FAILURES_IN_A_ROW:
                    raise RunAborted(
                        f"{failed_calls_in_a_row} calls in a row got no reply, "
                        f"last: {answered[-1].error}"
                    )
        except BaseException:  # Ctrl-C too: what's still queued is dropped, not awaited
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    return verdicts
