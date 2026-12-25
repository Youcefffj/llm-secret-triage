"""Where files come from. A source hands them over one at a time, as SourceFiles."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import BinaryIO

# what a source may know about a file besides its content, kept with each finding
# in it: who made it, who changed it last, when. Best effort: what a source can't
# tell is left out and nothing waits on it. Any other key a source puts in `about`
# (a commit, a department...) becomes a column of the CSV, with no other change
CREATED_BY = "created_by"     # "Name <email>", or whichever of the two is known
MODIFIED_BY = "modified_by"
MODIFIED_AT = "modified_at"   # ISO 8601, as the source gives it


@dataclass(frozen=True)
class SourceFile:
    """One file of a source, not read yet: the scan decides whether to open it."""

    path: str                       # what a finding points at, e.g. share/it/acces.txt
    size: int                       # bytes, known before opening
    open: Callable[[], BinaryIO]    # the content. raises OSError when it can't be read
    about: Mapping[str, str] = field(default_factory=dict)  # CREATED_BY... see above


def person(name: object, email: object) -> str:
    """"Name <email>", or whichever of the two is a non-empty string, or ""."""
    name = name.strip() if isinstance(name, str) else ""
    email = email.strip() if isinstance(email, str) else ""
    if name and email and email.lower() != name.lower():
        return f"{name} <{email}>"
    return name or email


def known(**facts: object) -> dict[str, str]:
    """The facts that are non-empty strings: what a source could tell, nothing else."""
    return {
        key: value.strip()
        for key, value in facts.items()
        if isinstance(value, str) and value.strip()
    }
