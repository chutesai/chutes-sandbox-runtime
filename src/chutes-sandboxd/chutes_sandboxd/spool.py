"""A shared slot's upload bodies, spooled to the slot's own disk as they arrive.

An isolated sandbox holds an upload body in one buffer (``app.read_upload_body``). A shared slot's
sandboxd has a memory budget of its own, which sixteen 64 MiB bodies would pass, so there each body
is written, as it arrives, to an unnamed file (``O_TMPFILE``) in a directory of the slot's store on
the encrypted scratch, under the slot's project quota, and hashed as it is written. In memory are
the request's read in hand and, when it is fed to a copier or the upload helper, one
``FEED_WRITE_BYTES`` read of the file at a time (``SpooledBody.chunks``). The file has no name, so
nothing is left behind: its blocks are freed when the body is closed, explicitly or when its last
reference goes.
"""

from __future__ import annotations

import errno
import hashlib
import os
import tempfile
import weakref
from typing import Iterator


class SpooledBody:
    """An upload body in an unnamed file of ``directory``: ``len()`` is its size, ``sha256``
    its digest, ``chunks(size)`` reads it back from the start."""

    def __init__(self, directory: str):
        try:
            self.fd = os.open(directory, os.O_TMPFILE | os.O_RDWR, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EOPNOTSUPP, errno.EISDIR, errno.EINVAL):
                raise
            # A filesystem without O_TMPFILE: a named file, unlinked at once.
            self.fd, name = tempfile.mkstemp(prefix=".upload-", dir=directory)
            os.unlink(name)
        self.size = 0
        self._hash = hashlib.sha256()
        self._close = weakref.finalize(self, os.close, self.fd)

    def append(self, chunk) -> None:
        view = memoryview(chunk).cast("B")
        written = 0
        while written < len(view):
            written += os.pwrite(self.fd, view[written:], self.size + written)
        self._hash.update(view)
        self.size += len(view)

    def __len__(self) -> int:
        return self.size

    @property
    def sha256(self) -> str:
        return self._hash.hexdigest()

    def chunks(self, size: int) -> Iterator[bytes]:
        offset = 0
        while offset < self.size:
            chunk = os.pread(self.fd, min(size, self.size - offset), offset)
            if not chunk:
                raise OSError(errno.EIO, "the spooled body is shorter than it was")
            offset += len(chunk)
            yield chunk

    def close(self) -> None:
        self._close()

    @property
    def closed(self) -> bool:
        return not self._close.alive


def body_sha256(body) -> str:
    """The sha256 of an upload body: a ``SpooledBody``'s, as it was spooled, or the buffer's."""
    if isinstance(body, SpooledBody):
        return body.sha256
    return hashlib.sha256(body).hexdigest()
