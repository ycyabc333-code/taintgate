"""Atomic persistence and physical-path guards (symlink/reparse-point refusal)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
from typing import Any

from .errors import SecurityRefusal

TMP_SUFFIX = ".tmp"
_REPARSE_ATTR = 0x0400  # FILE_ATTRIBUTE_REPARSE_POINT on Windows


def _is_reparse_point(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    attrs = getattr(info, "st_file_attributes", 0)
    return bool(attrs & _REPARSE_ATTR)


def physical(path: Path, *, must_exist: bool = True) -> Path:
    """Verify that neither the path nor any existing ancestor is a symlink or junction."""
    target = Path(os.path.abspath(path))
    if must_exist and not os.path.lexists(target):
        raise SecurityRefusal("path_missing")
    # Walk every existing component up to the filesystem root.
    ancestors = [target, *target.parents]
    for candidate in ancestors:
        if not os.path.lexists(candidate):
            continue
        if _is_reparse_point(candidate):
            raise SecurityRefusal("symlink_or_junction_denied")
    return target


def write_bytes_atomic(path: Path, payload: bytes) -> None:
    """Write bytes to a sibling temporary file, fsync, and atomically replace target."""
    target = physical(path, must_exist=False)
    if target.parent:
        physical(target.parent, must_exist=False).mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + TMP_SUFFIX)
    if os.path.lexists(tmp):
        physical(tmp)
    try:
        with open(tmp, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            if os.path.lexists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def write_json_atomic(path: Path, data: Any, *, indent: int | None = 2) -> None:
    """Serialize strict JSON (no NaN/Infinity) and persist atomically."""
    encoded = json.dumps(
        data,
        indent=indent,
        ensure_ascii=False,
        allow_nan=False,
        separators=None if indent is not None else (",", ":"),
    ).encode("utf-8")
    write_bytes_atomic(path, encoded)
