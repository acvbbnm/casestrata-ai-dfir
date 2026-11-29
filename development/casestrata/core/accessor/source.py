"""The spooled copy of one stream (docs/spec/05_DESIGN_SPEC.md 5.3).

Kept apart from ``spool.py``, which makes these: a worker process is handed one and must be able to
import this module without importing the connection factory along with it.
"""
from __future__ import annotations

import contextlib
import io
import os
from dataclasses import dataclass, field
from typing import BinaryIO

MEMORY_MAX = 64 * 2**20  # a larger stream is spooled to disk


@dataclass(frozen=True)
class SpooledSource:
    """The bytes of one stream as they were read, and their hash. The only thing a parser opens."""
    sha256: bytes
    size: int
    data: bytes | None = field(default=None, repr=False, compare=False)  # the content, when it stayed in memory
    path: str | None = None  # the spool file, when it did not
    sha1: bytes | None = field(default=None, compare=False)  # computed with sha256 (F17: what KAPE's CopyLog names)

    def open(self) -> BinaryIO:
        """A new seekable, read-only file over the content."""
        return io.BytesIO(self.data) if self.path is None else open(self.path, "rb")

    def head(self, size: int = 512) -> bytes:
        """The first bytes, for telling what kind of file this is."""
        with self.open() as handle:
            return handle.read(size)

    def discard(self) -> None:
        """Remove the spool file. Called when the stream is sealed or given up."""
        if self.path is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.path)
