"""Publish complete, owner-only files without replacing existing data."""

import os
from pathlib import Path
from tempfile import NamedTemporaryFile


def write_new(path: Path, text: str):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8",
                            prefix=".sec-ops-", delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
            # Same-directory hard link gives atomic creation and fails on EEXIST.
            os.link(temp, path)
        finally:
            temp.unlink(missing_ok=True)
