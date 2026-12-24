import hashlib

import pytest

from secret_triage import prompts
from secret_triage.models import Candidate


def candidate(match: str) -> Candidate:
    return Candidate(
        id="0123456789abcdef",
        detector="betterleaks",
        source="filesystem",
        path="share/it/deploy.ps1",
        line=3,
        rule="password-assignment",
        match=match,
        context=f'$user = "svc_backup"\n$password = "{match}"\nInvoke-Backup',
    )


# a published prompt never changes (invariant 5). editing v1 breaks this on purpose:
# the edit belongs in a v2, and every run made with v1 keeps meaning what it meant
def test_v1_is_frozen():
    text = prompts.V1.system + "\n" + prompts.V1.user
    assert hashlib.sha256(text.encode()).hexdigest() == (
        "adbd5dba6d5f47c20eb0e54f2f4769ff991b1ce16927118625f776e1c8fbe233"
    )


def test_every_version_is_listed_under_its_own_name():
    assert all(name == prompt.version for name, prompt in prompts.VERSIONS.items())
    assert prompts.VERSIONS[prompts.CURRENT.version] is prompts.CURRENT


def test_v2_only_says_more_about_what_may_be_masked():
    assert prompts.CURRENT is prompts.V2
    assert prompts.V2.user == prompts.V1.user
    assert "e-mail addresses" in prompts.V2.system


def test_the_finding_is_given_in_full_when_everything_may_be_shown():
    text = prompts.render(prompts.V2, candidate("Welcome1!"), exposure=prompts.CLEAR)
    assert "File: share/it/deploy.ps1" in text
    assert "Rule: password-assignment" in text
    assert "Value: Welcome1!" in text
    assert '$password = "Welcome1!"' in text


# masked, the model gets the shape of the value, never the value
def test_value_masked_the_raw_value_appears_nowhere():
    text = prompts.render(prompts.V2, candidate("Welcome1!"), exposure=prompts.VALUE)
    assert "Welcome1!" not in text
    assert "Value: *********" in text
    assert '$password = "*********"' in text


# all masked: no letter of the value, nor of anything else that could be a secret,
# but the names and words that tell the model what the value is
def test_all_masked_hides_whatever_could_be_a_secret_and_keeps_the_words():
    key = "Bu8IkJ9GtnAsutfahETpNzi2WZlzxUBhFmLOKPLf"
    context = (
        "user: jean.dupont@corp.fr  Soleil2024  Meroux100!\n"
        f'$password = "{key}"\n'
        "DB_PASSWORD=${DB_PASS}  sha256: 3f2a9c81d0e4b7a6  srv-app01"
    )
    finding = Candidate(**{**candidate(key).__dict__, "context": context})
    text = prompts.render(prompts.V2, finding, exposure=prompts.ALL, others=["srv-app01"])
    for hidden in ("Bu8", "jean.dupont", "corp", "Soleil2024", "Meroux100!", "3f2a9c81",
                   "srv-app01"):
        assert hidden not in text
    for kept in ("$password", "DB_PASSWORD=${DB_PASS}", "sha256:", "user:"):
        assert kept in text
    assert f"Value: {'*' * 40}" in text
    assert "****.******@****.**" in text  # an address still reads as one


def test_an_unknown_exposure_is_an_error():
    with pytest.raises(ValueError, match="exposure"):
        prompts.render(prompts.V2, candidate("Welcome1!"), exposure="some")


def test_the_schema_allows_exactly_the_two_labels():
    assert prompts.SCHEMA["properties"]["verdict"]["enum"] == ["secret", "not_secret"]
    assert set(prompts.SCHEMA["required"]) == {"verdict", "confidence", "reason"}
