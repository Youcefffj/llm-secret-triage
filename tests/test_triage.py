import json
import subprocess
from pathlib import Path

import pytest

from secret_triage import prompts, triage
from secret_triage.models import Candidate


def candidate(number: int, match: str = "Welcome1!") -> Candidate:
    return Candidate(
        id=f"{number:016d}",
        detector="betterleaks",
        source="filesystem",
        path=f"share/{number}.txt",
        line=1,
        rule="password-assignment",
        match=match,
        context=f"password = {match}",
    )


def answer(verdict="secret", confidence=0.9, reason="a password in a script") -> str:
    return json.dumps({"verdict": verdict, "confidence": confidence, "reason": reason})


def provider(ask, hosted=False) -> triage.Provider:
    return triage.Provider("fake", "fake-model", hosted=hosted, ask=ask)


CLEAR = prompts.CLEAR


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(triage.time, "sleep", lambda seconds: None)


# parse: strict, but not fussy about prose around the JSON


def test_a_plain_answer_parses():
    assert triage.parse(answer()) == ("secret", 0.9, "a password in a script")


def test_json_wrapped_in_prose_or_after_thinking_is_taken_out():
    text = "<think>it says password = {x}</think>Here you go: " + answer("not_secret", 1)
    assert triage.parse(text) == ("not_secret", 1.0, "a password in a script")


@pytest.mark.parametrize(
    "text, problem",
    [
        ("I think it's a secret", "no JSON"),
        (answer(verdict="maybe"), "verdict"),
        (answer(confidence="high"), "confidence"),
        (answer(confidence=True), "confidence"),
        (answer(confidence=1.5), "outside"),
        ("[1, 2]", "not a JSON object"),
    ],
)
def test_anything_else_is_an_error_not_a_guess(text, problem):
    with pytest.raises(ValueError, match=problem):
        triage.parse(text)


# judge: one candidate


def test_a_verdict_carries_what_it_cost():
    reply = triage.Reply(answer(), tokens_in=400, tokens_out=40, cost_usd=0.001)
    ask = provider(lambda s, u: reply)
    verdict = triage.judge(ask, prompts.V1, candidate(1), 0.0, exposure=CLEAR)

    assert (verdict.candidate_id, verdict.verdict, verdict.confidence) == (
        "0000000000000001",
        "secret",
        0.9,
    )
    assert (verdict.error, verdict.replied) == (None, True)
    assert (verdict.tokens_in, verdict.tokens_out, verdict.cost_usd) == (400, 40, 0.001)
    assert verdict.latency >= 0


def test_a_failed_call_is_retried():
    calls = []

    def ask(system, user):
        calls.append(user)
        if len(calls) < 3:
            raise triage.ProviderError("connection refused")
        return triage.Reply(answer())

    verdict = triage.judge(provider(ask), prompts.V1, candidate(1), 0.0, exposure=CLEAR)
    assert len(calls) == 3
    assert verdict.verdict == "secret"


def test_a_call_failing_every_time_is_recorded_as_such():
    def ask(system, user):
        raise triage.ProviderError("connection refused")

    verdict = triage.judge(provider(ask), prompts.V1, candidate(1), 0.0, exposure=CLEAR)
    assert (verdict.verdict, verdict.replied, verdict.error) == (None, False, "connection refused")


def test_an_answer_that_does_not_parse_is_kept_as_it_came_and_not_retried():
    calls = []

    def ask(system, user):
        calls.append(user)
        return triage.Reply("It's probably a password.", tokens_out=7)

    verdict = triage.judge(provider(ask), prompts.V1, candidate(1), 0.0, exposure=CLEAR)
    assert len(calls) == 1
    assert (verdict.verdict, verdict.replied) == (None, True)
    assert verdict.reason == "It's probably a password."
    assert "no JSON" in verdict.error


@pytest.mark.parametrize("exposure", [prompts.VALUE, prompts.ALL])
def test_masked_the_raw_value_is_never_sent(exposure):
    seen = []

    def ask(system, user):
        seen.append(user)
        return triage.Reply(answer())

    triage.judge(provider(ask, hosted=True), prompts.V2, candidate(1), 0.0, exposure=exposure)
    assert "Welcome1!" not in seen[0]


# all masked: what else the file holds is hidden too, found by a rule or not
def test_all_masked_the_file_s_other_values_are_hidden_as_well():
    seen = []

    def ask(system, user):
        seen.append(user)
        return triage.Reply(answer())

    listing = "jean@corp.fr Soleil2024\nadmin  password = Welcome1!\nbackup: Hiver-2023x"
    first = Candidate(**{**candidate(1).__dict__, "context": listing})
    second = Candidate(**{**candidate(2).__dict__, "path": first.path, "match": "Hiver-2023x",
                          "context": listing})
    triage.run([first, second], provider(ask, hosted=True), prompts.V2, exposure=prompts.ALL)
    for user in seen:
        for secret in ("Welcome1!", "Hiver-2023x", "Soleil2024", "jean@corp.fr"):
            assert secret not in user
        assert "password = *********" in user


# run: the whole batch


def test_every_candidate_gets_a_verdict_whatever_the_concurrency():
    seen = []
    verdicts = triage.run(
        [candidate(n) for n in range(20)],
        provider(lambda s, u: triage.Reply(answer())),
        prompts.V1,
        exposure=CLEAR,
        concurrency=4,
        on_verdict=seen.append,
    )
    assert sorted(v.candidate_id for v in verdicts) == [f"{n:016d}" for n in range(20)]
    assert seen == verdicts


def test_a_provider_that_keeps_failing_stops_the_run():
    def ask(system, user):
        raise triage.ProviderError("usage limit reached")

    seen = []
    with pytest.raises(triage.RunAborted, match="usage limit"):
        candidates = [candidate(n) for n in range(50)]
        triage.run(candidates, provider(ask), prompts.V1, exposure=CLEAR, on_verdict=seen.append)
    assert len(seen) == triage.MAX_FAILURES_IN_A_ROW


# local: an OpenAI-compatible server, here a fake one on a free port


def test_local_asks_for_json_of_the_schema_without_thinking(openai_server):
    base_url, received, _ = openai_server
    reply = triage.provider("local", "gemma", base_url).ask("system text", "user text")

    assert (reply.tokens_in, reply.tokens_out) == (420, 38)
    assert triage.parse(reply.text)[0] == "secret"
    path, body, headers = received[0]
    assert path == "/v1/chat/completions"
    assert body["model"] == "gemma"
    assert body["messages"] == [
        {"role": "system", "content": "system text"},
        {"role": "user", "content": "user text"},
    ]
    assert body["temperature"] == 0
    assert body["reasoning_effort"] == "none"
    assert body["response_format"]["json_schema"]["schema"] == prompts.SCHEMA
    assert "Authorization" not in headers


def test_a_local_model_sees_everything_by_default_any_other_nothing_that_could_be_a_secret():
    assert triage.provider("local", "gemma").hosted is False
    assert triage.default_exposure("local") == prompts.CLEAR
    for name in ("openai-compatible", "anthropic", "claude-code", "codex"):
        assert triage.PROVIDERS[name] is True
        assert triage.default_exposure(name) == prompts.ALL


def test_local_turns_an_http_error_into_a_provider_error(openai_server):
    base_url, _, replies = openai_server
    replies.append((503, {"error": "model loading"}))
    with pytest.raises(triage.ProviderError, match="HTTP 503"):
        triage.provider("local", "gemma", base_url).ask("s", "u")


def test_local_with_nothing_listening_is_a_provider_error():
    with pytest.raises(triage.ProviderError, match="no answer"):
        triage.provider("local", "gemma", "http://127.0.0.1:9/v1").ask("s", "u")


# APIs with a key: OpenAI's chat API anywhere, Anthropic's own


def test_an_openai_compatible_api_gets_its_key_a_schema_and_no_thinking(openai_server):
    base_url, received, _ = openai_server
    api = triage.provider("openai-compatible", "mistral-small-latest", base_url, "sk-test")
    assert api.hosted is True
    assert triage.parse(api.ask("s", "u").text)[0] == "secret"
    _, body, headers = received[0]
    assert headers["Authorization"] == "Bearer sk-test"
    assert body["reasoning_effort"] == "none"  # tokens out are paid for
    assert body["response_format"]["type"] == "json_schema"


# an API refusing an option: without the thinking option first, then the bare request,
# and from then on the one that worked
def test_an_api_refusing_an_option_gets_a_plainer_request_from_then_on(openai_server):
    base_url, received, replies = openai_server
    replies.append((400, {"error": {"message": "unknown parameter reasoning_effort"}}))
    replies.append((400, {"error": {"message": "response_format is not supported"}}))
    api = triage.provider("openai-compatible", "some-model", base_url, "sk-test")
    api.ask("s", "u")
    api.ask("s", "u")
    sent = [body for _, body, _ in received]
    assert "reasoning_effort" in sent[0]
    assert "response_format" in sent[1] and "reasoning_effort" not in sent[1]
    assert all(set(body) == {"model", "messages"} for body in sent[2:])
    assert len(sent) == 4


def test_an_api_needs_an_address_and_anthropic_a_key():
    with pytest.raises(ValueError, match="address"):
        triage.provider("openai-compatible", "gpt", None, "sk-test")
    with pytest.raises(ValueError, match="key"):
        triage.provider("anthropic", "claude-haiku-5-5", None, None)
    with pytest.raises(ValueError, match="no provider"):
        triage.provider("gemini")


def test_anthropic_is_asked_through_its_messages_api(openai_server):
    base_url, received, replies = openai_server
    replies.append((200, {
        "content": [{"type": "text", "text": answer("not_secret", 0.8)}],
        "usage": {"input_tokens": 500, "output_tokens": 30},
    }))
    api = triage.provider("anthropic", None, base_url.removesuffix("/v1"), "sk-ant-test")
    reply = api.ask("the system prompt", "the finding")

    assert (api.model, api.hosted) == ("claude-haiku-5-5", True)
    assert triage.parse(reply.text)[:2] == ("not_secret", 0.8)
    assert (reply.tokens_in, reply.tokens_out) == (500, 30)
    path, body, headers = received[0]
    assert path == "/v1/messages"
    assert (body["system"], body["messages"]) == (
        "the system prompt", [{"role": "user", "content": "the finding"}]
    )
    assert headers["x-api-key"] == "sk-ant-test"
    assert headers["anthropic-version"]


def test_an_api_lists_its_models(openai_server):
    base_url, _, _ = openai_server
    listed = triage.list_models("openai-compatible", base_url, "sk-test")
    assert listed == ["google/gemma-4-12b-qat"]
    with pytest.raises(triage.ProviderError):
        triage.list_models("openai-compatible", "http://127.0.0.1:9/v1", "sk-test")


# the CLIs: subprocess.run replaced by what they print


def fake_cli(monkeypatch, stdout, returncode=0, write_answer=None):
    calls = []

    def run(command, **kwargs):
        system = None
        if "--system-prompt-file" in command:  # read now: the folder goes with the call
            system = Path(command[command.index("--system-prompt-file") + 1]).read_text()
        calls.append((command, kwargs, system))
        if write_answer is not None:
            Path(command[command.index("--output-last-message") + 1]).write_text(write_answer)
        return subprocess.CompletedProcess(command, returncode, stdout=stdout, stderr="")

    monkeypatch.setattr(triage.subprocess, "run", run)
    monkeypatch.setattr(triage.shutil, "which", lambda name: f"/usr/local/bin/{name}")
    return calls


def test_claude_code_runs_without_tools_in_an_empty_folder(monkeypatch):
    printed = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": "done",
        "structured_output": {"verdict": "not_secret", "confidence": 0.8, "reason": "a hash"},
        "usage": {"input_tokens": 2, "cache_creation_input_tokens": 1200, "output_tokens": 50},
        "total_cost_usd": 0.0004,
    }
    calls = fake_cli(monkeypatch, json.dumps(printed))

    reply = triage.claude_code("haiku").ask("the system prompt", "the finding")

    assert triage.parse(reply.text) == ("not_secret", 0.8, "a hash")
    assert (reply.tokens_in, reply.tokens_out, reply.cost_usd) == (1202, 50, 0.0004)
    command, options, system = calls[0]
    assert command[:2] == ["/usr/local/bin/claude", "-p"]
    assert command[command.index("--tools") + 1] == ""
    assert system == "the system prompt"
    assert json.loads(command[command.index("--json-schema") + 1]) == prompts.SCHEMA
    # what came from the scanned files goes through stdin, never the command line
    assert options["input"] == "the finding"
    assert "the finding" not in command
    assert "secret-triage-" in options["cwd"]  # not the repository, no CLAUDE.md read
    assert triage.claude_code("haiku").hosted is True


def test_claude_code_reporting_an_error_is_a_provider_error(monkeypatch):
    fake_cli(monkeypatch, json.dumps({"subtype": "error_during_execution", "is_error": True}))
    with pytest.raises(triage.ProviderError, match="claude"):
        triage.claude_code("haiku").ask("s", "u")


def test_codex_reads_the_answer_it_left_in_its_file(monkeypatch):
    events = [
        {"type": "thread.started"},
        {"type": "turn.completed", "usage": {"input_tokens": 900, "output_tokens": 60}},
    ]
    calls = fake_cli(
        monkeypatch,
        "\n".join(json.dumps(event) for event in events),
        write_answer=answer("secret", 0.7),
    )

    reply = triage.codex(None).ask("the system prompt", "the finding")

    assert triage.parse(reply.text)[:2] == ("secret", 0.7)
    assert (reply.tokens_in, reply.tokens_out) == (900, 60)
    command, options, _ = calls[0]
    assert command[:2] == ["/usr/local/bin/codex", "exec"]
    assert "--model" not in command  # the account's own default
    assert command[-1] == "-"
    assert options["input"] == "the system prompt\n\nthe finding"


def test_codex_out_of_quota_is_a_provider_error(monkeypatch):
    message = "You've hit your usage limit."
    fake_cli(monkeypatch, json.dumps({"type": "error", "message": message}), returncode=1)
    with pytest.raises(triage.ProviderError, match="usage limit"):
        triage.codex("gpt-5").ask("s", "u")


def test_a_missing_cli_is_a_provider_error(monkeypatch):
    monkeypatch.setattr(triage.shutil, "which", lambda name: None)
    with pytest.raises(triage.ProviderError, match="not found"):
        triage.claude_code("haiku").ask("s", "u")


# several findings a call (prompts.V3)


def batch_answer(*entries) -> str:
    return json.dumps({"verdicts": [
        {"id": n, "verdict": v, "confidence": 0.9, "reason": f"reason {n}"} for n, v in entries
    ]})


def test_a_batch_reply_gives_each_finding_its_own_answer_and_nothing_it_did_not_get():
    text = batch_answer((1, "secret"), (3, "not_secret"), (2, "secret"), (2, "secret"), (9, "x"))
    assert triage.parse_batch(text, 3) == {
        1: ("secret", 0.9, "reason 1"),
        3: ("not_secret", 0.9, "reason 3"),
    }  # 2 answered twice: neither is taken; 9 is outside the batch
    assert triage.parse_batch("here you go: " + batch_answer((1, "secret")) + " done", 1)
    with pytest.raises(ValueError):
        triage.parse_batch('{"verdict": "secret"}', 1)
    with pytest.raises(ValueError):
        triage.parse_batch("no idea", 1)


def test_a_batch_is_one_call_its_tokens_shared_out():
    calls = []

    def ask(system, user, schema=None, max_tokens=None):
        calls.append((user, schema, max_tokens))
        return triage.Reply(batch_answer((1, "secret"), (2, "not_secret")), 101, 40, 0.3)

    verdicts = triage.judge_batch(
        provider(ask, hosted=True), prompts.V3, [candidate(1), candidate(2), candidate(3)], 0.0,
        exposure=CLEAR, others={},
    )
    (user, schema, max_tokens), = calls
    assert "Finding 3" in user and schema is prompts.BATCH_SCHEMA and max_tokens == 1200
    assert [v.verdict for v in verdicts] == ["secret", "not_secret", None]
    assert verdicts[2].error == "no answer for it in the batch" and verdicts[2].replied
    assert [v.tokens_in for v in verdicts] == [35, 33, 33]  # 101, the first takes the rest
    assert sum(v.tokens_out for v in verdicts) == 40
    assert verdicts[0].cost_usd == pytest.approx(0.1)


def test_a_batch_that_never_gets_a_reply_leaves_each_finding_without_one():
    def ask(system, user, **_):
        raise triage.ProviderError("down")

    verdicts = triage.judge_batch(
        provider(ask, hosted=True), prompts.V3, [candidate(1), candidate(2)], 0.0,
        exposure=CLEAR, others={},
    )
    assert [(v.verdict, v.replied, v.error) for v in verdicts] == [(None, False, "down")] * 2


def test_a_run_sends_its_findings_by_batches_and_counts_failed_calls_not_findings():
    sizes = []

    def ask(system, user, **_):
        count = user.count("Finding ")
        sizes.append(count)
        return triage.Reply(batch_answer(*((n, "secret") for n in range(1, count + 1))))

    verdicts = triage.run(
        [candidate(n) for n in range(45)], provider(ask, hosted=True), prompts.V3,
        exposure=CLEAR, batch=20,
    )
    assert sorted(sizes) == [5, 20, 20] and len(verdicts) == 45
    with pytest.raises(ValueError, match="can't take"):
        triage.run([candidate(1)], provider(ask), prompts.V2, exposure=CLEAR, batch=20)
    with pytest.raises(ValueError, match="can't take"):
        triage.run([candidate(1)], provider(ask), prompts.V3, exposure=CLEAR, batch=1)


def test_a_model_elsewhere_gets_findings_by_twenty_one_on_this_machine_one_at_a_time():
    assert triage.default_batch(provider(None, hosted=True)) == 20
    assert triage.default_batch(provider(None, hosted=False)) == 1
