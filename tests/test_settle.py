import pytest

from secret_triage import registry, settle
from secret_triage.models import Candidate


def found(rule: str, match: str = "Soleil2024", detector: str = "betterleaks") -> Candidate:
    return Candidate("1", detector, "filesystem", "share/a.txt", 1, rule, match, f"x {match}")


@pytest.mark.parametrize(
    "rule, by",
    [
        ("password-assignment", settle.LABEL),
        ("password-sentence", settle.LABEL),
        ("url-credentials", settle.LABEL),
        ("aws-access-token", settle.FORMAT),
        ("private-key", settle.FORMAT),
        ("random-string", settle.RANDOM),
    ],
)
def test_a_label_a_key_format_or_a_random_string_is_confirmed_without_a_model(rule, by):
    assert settle.settle(found(rule)) == settle.Settled("secret", by)


@pytest.mark.parametrize("rule", ["password-shaped", "generic-api-key", "generic-password"])
def test_a_generic_rule_or_the_wide_net_leaves_it_to_the_model(rule):
    assert settle.settle(found(rule)) is None


def test_a_synthetic_corpus_named_after_the_rules_is_never_settled():
    assert settle.settle(found("github-pat", detector="synthetic")) is None


def test_a_house_format_sets_aside_or_confirms_whatever_found_it():
    staff = settle.HouseFormat("Matricules", r"[A-Z]\d{2} ?\d{3}", settle.IGNORE)
    token = settle.HouseFormat("Jeton interne", r"CORP_[A-Z0-9]{8}", settle.CONFIRM)
    assert settle.settle(found("password-assignment", "F63 371"), [staff, token]) == (
        settle.Settled("not_secret", settle.HOUSE, "Matricules")
    )
    assert settle.settle(found("password-shaped", "CORP_7K2M9QX4"), [staff, token]) == (
        settle.Settled("secret", settle.HOUSE, "Jeton interne")
    )
    # the whole value must have the shape, not a part of it
    assert settle.settle(found("password-shaped", "xF63 371"), [staff]) is None


@pytest.mark.parametrize(
    "entry, message",
    [
        ({"name": "", "pattern": "x", "action": "ignore"}, "name"),
        ({"name": "a", "pattern": "(", "action": "ignore"}, "regular expression"),
        ({"name": "a", "pattern": "x", "action": "drop"}, "action"),
    ],
)
def test_a_wrong_house_format_is_refused_and_nothing_is_saved(data_folder, entry, message):
    with pytest.raises(ValueError, match=message):
        registry.save_house_formats([{"name": "ok", "pattern": "y", "action": "confirm"}, entry])
    assert registry.house_formats() == []


def test_house_formats_are_kept_in_the_data_folder(data_folder):
    staff = {"name": "Matricules", "pattern": r"[A-Z]\d{5}", "action": "ignore"}
    registry.save_house_formats([staff])
    assert registry.house_formats() == [settle.HouseFormat("Matricules", r"[A-Z]\d{5}", "ignore")]
    assert (data_folder / "formats.json").is_file()
    with pytest.raises(ValueError, match="same name"):
        registry.save_house_formats([{"name": "a", "pattern": "x", "action": "ignore"}] * 2)
