"""What is settled without a model: a finding confirmed or set aside from its rule and its value.

The scanner's rule says how a value was found. A key in its provider's own format
(AWS, GitHub, a private key...), a password written next to its label or inside a
URL, a very random string: those are confirmed as they are. A value of a format
the company declared is confirmed or set aside, as it said. What a generic rule
or the wide net found is left to the model.

Like the prefilter, this reads the value and never the text around it
(invariant 3): the label it trusts is the one the rule already saw.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from .models import LABEL_NOT_SECRET, LABEL_SECRET, Candidate
from .scanners.betterleaks import OWN_RULES, PASSWORD_SHAPED, RANDOM_STRING

FORMAT = "format"   # a key in its provider's own format
LABEL = "label"     # a password next to its label, or inside a URL
RANDOM = "random"   # a very random string
HOUSE = "house"     # a format the company declared

# what a house format does with a value of its shape
CONFIRM, IGNORE = "confirm", "ignore"
ACTIONS = (CONFIRM, IGNORE)

# what the scanner rules apply to: a synthetic corpus names its values after them too
_SCANNERS = frozenset({"betterleaks", "gitleaks"})


@dataclass(frozen=True)
class HouseFormat:
    """A shape of value the company knows: its staff ids to set aside, its own tokens to confirm."""

    name: str
    pattern: str    # a regular expression the whole value must match
    action: str     # CONFIRM or IGNORE

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("a house format needs a name")
        if self.action not in ACTIONS:
            raise ValueError(f"no action called {self.action!r}: {', '.join(ACTIONS)}")
        try:
            re.compile(self.pattern)
        except re.error as error:
            raise ValueError(f"{self.name}: not a regular expression ({error})") from error

    def matches(self, value: str) -> bool:
        return re.fullmatch(self.pattern, value) is not None


@dataclass(frozen=True)
class Settled:
    verdict: str    # secret / not_secret, the same words as a label
    by: str         # FORMAT, LABEL, RANDOM or HOUSE
    name: str = ""  # the house format's


def settle(candidate: Candidate, house: Sequence[HouseFormat] = ()) -> Settled | None:
    """What `candidate` is without asking a model, or None: the model's to decide."""
    for known in house:
        if known.matches(candidate.match):
            verdict = LABEL_SECRET if known.action == CONFIRM else LABEL_NOT_SECRET
            return Settled(verdict, HOUSE, known.name)
    rule = candidate.rule
    if candidate.detector not in _SCANNERS or rule == PASSWORD_SHAPED:
        return None
    if rule == RANDOM_STRING:
        return Settled(LABEL_SECRET, RANDOM)
    if rule in OWN_RULES:  # each a password beside its label, or in a URL
        return Settled(LABEL_SECRET, LABEL)
    if rule.startswith("generic-"):
        return None
    return Settled(LABEL_SECRET, FORMAT)
