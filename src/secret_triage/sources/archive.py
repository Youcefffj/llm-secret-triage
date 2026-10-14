"""One archive as a source: an export downloaded from OneDrive, SharePoint, Google Drive..."""

from collections.abc import Iterator
from functools import partial
from pathlib import Path

from . import SourceFile


def walk(archive: Path) -> Iterator[SourceFile]:
    """The archive itself: the scan opens it like a folder, archives inside it included."""
    if not archive.is_file():
        raise ValueError(f"not a file: {archive}")
    return iter([SourceFile(str(archive), archive.stat().st_size, partial(open, archive, "rb"))])
