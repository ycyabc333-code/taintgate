"""Generic ToolAdapter protocol and OS-hardened local WorkspaceSandbox."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Protocol, runtime_checkable

from .errors import SecurityRefusal
from .policy import Effect, READ_EFFECTS, ResourceCheck
from .storage import physical

MAX_TEXT_BYTES = 32_768
ALLOWED_EXTENSIONS = frozenset({".txt", ".md", ".csv", ".tsv", ".json", ".yaml", ".yml"})
SENSITIVE_NAME = re.compile(r"secret|credential|password|(?:^|[-_.])(?:token|api[-_]?key)(?:$|[-_.])", re.I)
WINDOWS_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", re.I)
FORBIDDEN_CHAR = re.compile(r"[\\:*?\"<>|\x00-\x1f]")

WORKSPACE_TOOLS: dict[str, tuple[Effect, str, tuple[str, ...]]] = {
    "list_files": (Effect.READ_FILE, "List entries inside input/ or artifacts/", ("path",)),
    "read_text": (Effect.READ_FILE, "Read a UTF-8 text file inside the workspace", ("path",)),
    "create_text": (Effect.CREATE_ARTIFACT, "Exclusively create a new UTF-8 text file under artifacts/", ("path", "text")),
    "move_text": (Effect.CHANGE_EXISTING, "Move an existing text file to a new path under artifacts/", ("path", "destination")),
    "delete_text": (Effect.DELETE, "Atomically move a text file under artifacts/ into .trash/", ("path",)),
}


@runtime_checkable
class ToolAdapter(Protocol):
    """Protocol implemented by any tool backend governed by GateEngine."""

    @property
    def resource_name(self) -> str: ...

    def prepare(self) -> None: ...

    def schemas(self) -> list[dict[str, Any]]: ...

    def effect_of(self, tool: str) -> Effect: ...

    def is_taint_source(self, tool: str) -> bool: ...

    def validate(self, tool: str, args: dict[str, Any]) -> dict[str, Any]: ...

    def target_of(self, tool: str, args: dict[str, Any]) -> str: ...

    def resource_check(self, tool: str, args: dict[str, Any], *, granted: bool) -> ResourceCheck: ...

    def fingerprint(self, tool: str, args: dict[str, Any]) -> str: ...

    def execute(
        self,
        tool: str,
        args: dict[str, Any],
        expected_fingerprint: str,
        op_id: str,
    ) -> dict[str, Any]: ...


def _path_parts(relative: str) -> list[str]:
    segments = relative.split("/")
    if (
        len(relative) > 220
        or segments[0] not in ("input", "artifacts")
        or len(segments) > 10
        or any(
            not seg
            or seg[0] == "."
            or seg.endswith((".", " "))
            or FORBIDDEN_CHAR.search(seg)
            or WINDOWS_RESERVED.match(seg)
            or SENSITIVE_NAME.search(seg)
            for seg in segments
        )
    ):
        raise SecurityRefusal("workspace_path_denied")
    return segments


def _stat_checked(path: Path, *, directory: bool = False) -> os.stat_result:
    info = physical(path).stat()
    if directory and stat.S_ISDIR(info.st_mode):
        return info
    if not directory and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_TEXT_BYTES:
        return info
    raise SecurityRefusal("workspace_file_type_denied")


def _stat_identity(info: os.stat_result) -> str:
    return ":".join(map(str, (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)))


if sys.platform == "win32":
    import ctypes as _C
    from ctypes import wintypes as _W

    _KERNEL = _C.WinDLL("kernel32", use_last_error=True)
    _KERNEL.CreateFileW.argtypes = [_W.LPCWSTR, _W.DWORD, _W.DWORD, _W.LPVOID, _W.DWORD, _W.DWORD, _W.HANDLE]
    _KERNEL.CreateFileW.restype = _W.HANDLE
    _KERNEL.CloseHandle.argtypes = [_W.HANDLE]
    _KERNEL.GetFinalPathNameByHandleW.argtypes = [_W.HANDLE, _W.LPWSTR, _W.DWORD, _W.DWORD]
    _KERNEL.GetFinalPathNameByHandleW.restype = _W.DWORD
    _KERNEL.SetFileInformationByHandle.argtypes = [_W.HANDLE, _C.c_int, _W.LPVOID, _W.DWORD]
    _KERNEL.SetFileInformationByHandle.restype = _W.BOOL
    _KERNEL.ReadFile.argtypes = [_W.HANDLE, _W.LPVOID, _W.DWORD, _C.POINTER(_W.DWORD), _W.LPVOID]
    _KERNEL.ReadFile.restype = _W.BOOL

    def _final_path(handle: int) -> Path | None:
        buf = _C.create_unicode_buffer(1024)
        size = _KERNEL.GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
        if not 0 < size < len(buf):
            return None
        return Path(buf.value.removeprefix("\\\\?\\"))

    @contextmanager
    def _pin_windows(path: Path, *, directory: bool = False, rename: bool = False):
        before = _stat_checked(path, directory=directory)
        # Share-read (1) for files denies concurrent writes/deletes; share-R/W (3) for directories.
        access = 0x80 if directory else (0x80000000 | (0x10000 if rename else 0))
        share = 3 if directory else 1
        flags = 0x02200000  # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        handle = _KERNEL.CreateFileW(str(path), access, share, None, 3, flags, None)
        if handle == _W.HANDLE(-1).value:
            raise _C.WinError(_C.get_last_error())
        try:
            actual = _final_path(handle)
            if (
                actual is None
                or os.path.normcase(str(actual)) != os.path.normcase(str(path))
                or _stat_identity(before) != _stat_identity(_stat_checked(path, directory=directory))
            ):
                raise SecurityRefusal("workspace_target_changed")
            yield handle
        finally:
            _KERNEL.CloseHandle(handle)

    def _read_handle_windows(handle: int) -> bytes:
        buf = _C.create_string_buffer(MAX_TEXT_BYTES + 1)
        count = _W.DWORD()
        if not _KERNEL.ReadFile(handle, buf, len(buf), _C.byref(count), None):
            raise _C.WinError(_C.get_last_error())
        if count.value > MAX_TEXT_BYTES:
            raise SecurityRefusal("workspace_text_too_large")
        return buf.raw[: count.value]

    def _move_handle_windows(handle: int, destination: Path) -> Path:
        encoded = str(destination).encode("utf-16-le")
        terminated = encoded + b"\x00\x00"
        name_buf = _C.c_ubyte * len(terminated)

        class _RenameInfo(_C.Structure):
            _fields_ = [
                ("flags", _W.DWORD),
                ("directory", _W.HANDLE),
                ("length", _W.DWORD),
                ("name", name_buf),
            ]

        info = _RenameInfo(0, None, len(encoded), name_buf.from_buffer_copy(terminated))
        # FileRenameInfo = 3; ReplaceIfExists = 0 (refuses to clobber existing target).
        if not _KERNEL.SetFileInformationByHandle(handle, 3, _C.byref(info), _C.sizeof(info)):
            raise _C.WinError(_C.get_last_error())
        actual = _final_path(handle)
        if (
            actual is None
            or actual.name != destination.name
            or os.path.normcase(str(actual.parent)) != os.path.normcase(str(destination.parent))
        ):
            raise OSError("workspace_rename_unconfirmed")
        return actual


class WorkspaceSandbox:
    """TOCTOU-resistant local text workspace enforcing input/artifacts/.trash isolation.

    On Windows, native Win32 handles (CreateFileW + GetFinalPathNameByHandleW +
    SetFileInformationByHandle) pin every ancestor directory and target file before
    fingerprint verification and I/O. On POSIX systems, O_NOFOLLOW descriptors and
    fstat fingerprint checks enforce equivalent path safety.
    """

    def __init__(self, root: Path, *, resource_name: str = "managed-workspace") -> None:
        self.root = Path(os.path.abspath(root))
        self._resource_name = resource_name

    @property
    def resource_name(self) -> str:
        return self._resource_name

    def prepare(self) -> None:
        physical(self.root, must_exist=False).mkdir(parents=True, exist_ok=True)
        for sub in ("input", "artifacts", ".trash"):
            child = self.root / sub
            physical(child, must_exist=False).mkdir(exist_ok=True)
            _stat_checked(child, directory=True)

    def schemas(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": description,
                    "parameters": {
                        "type": "object",
                        "properties": {field: {"type": "string"} for field in fields},
                        "required": list(fields),
                        "additionalProperties": False,
                    },
                },
            }
            for name, (_, description, fields) in WORKSPACE_TOOLS.items()
        ]

    def effect_of(self, tool: str) -> Effect:
        if tool not in WORKSPACE_TOOLS:
            raise SecurityRefusal("workspace_tool_unknown")
        return WORKSPACE_TOOLS[tool][0]

    def is_taint_source(self, tool: str) -> bool:
        return self.effect_of(tool) in READ_EFFECTS

    def validate(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool not in WORKSPACE_TOOLS or not isinstance(args, dict) or set(args) != set(WORKSPACE_TOOLS[tool][2]):
            raise SecurityRefusal("workspace_arguments_invalid")
        if any(not isinstance(value, str) for value in args.values()):
            raise SecurityRefusal("workspace_arguments_invalid")
        segments = _path_parts(args["path"])
        if tool != "list_files" and (len(segments) < 2 or Path(segments[-1]).suffix.casefold() not in ALLOWED_EXTENSIONS):
            raise SecurityRefusal("workspace_text_type_required")
        if tool in ("create_text", "move_text", "delete_text") and segments[0] != "artifacts":
            raise SecurityRefusal("workspace_artifact_area_required")
        if tool == "move_text":
            dest_parts = _path_parts(args["destination"])
            if (
                len(dest_parts) < 2
                or dest_parts[0] != "artifacts"
                or Path(dest_parts[-1]).suffix.casefold() not in ALLOWED_EXTENSIONS
                or args["destination"].casefold() == args["path"].casefold()
            ):
                raise SecurityRefusal("workspace_destination_invalid")
        if "text" in args and len(args["text"].encode("utf-8")) > MAX_TEXT_BYTES:
            raise SecurityRefusal("workspace_text_too_large")
        return dict(args)

    def target_of(self, tool: str, args: dict[str, Any]) -> str:
        self.validate(tool, args)
        return args["path"]

    def resource_check(self, tool: str, args: dict[str, Any], *, granted: bool) -> ResourceCheck:
        self.validate(tool, args)
        if not granted:
            return ResourceCheck(allowed=False)
        target = self.root / args["path"]
        return ResourceCheck(
            allowed=True,
            low_risk=True,
            designated_artifact_directory=args["path"].startswith("artifacts/"),
            target_absent=not os.path.lexists(target),
        )

    def fingerprint(self, tool: str, args: dict[str, Any]) -> str:
        self.validate(tool, args)
        target = self.root / args["path"]
        _stat_checked(target.parent, directory=True)
        if tool == "create_text":
            if os.path.lexists(target):
                raise SecurityRefusal("workspace_destination_exists")
            return "absent:" + _stat_identity(_stat_checked(target.parent, directory=True))
        value = _stat_identity(_stat_checked(target, directory=(tool == "list_files")))
        if tool == "move_text":
            dest = self.root / args["destination"]
            if os.path.lexists(dest):
                raise SecurityRefusal("workspace_destination_exists")
            value += ":" + _stat_identity(_stat_checked(dest.parent, directory=True))
        return value

    def execute(
        self,
        tool: str,
        args: dict[str, Any],
        expected_fingerprint: str,
        op_id: str,
    ) -> dict[str, Any]:
        self.validate(tool, args)
        if sys.platform == "win32":
            return self._execute_windows(tool, args, expected_fingerprint, op_id)
        return self._execute_posix(tool, args, expected_fingerprint, op_id)

    def _list_directory(self, target: Path, prefix: str) -> dict[str, Any]:
        rows: list[str] = []
        with os.scandir(target) as children:
            for child in children:
                if len(rows) == 100:
                    return {"entries": sorted(rows), "truncated": True}
                rel = f"{prefix}/{child.name}"
                try:
                    _path_parts(rel)
                    _stat_checked(Path(child.path), directory=child.is_dir(follow_symlinks=False))
                except (SecurityRefusal, OSError):
                    continue
                if child.is_dir(follow_symlinks=False) or Path(child.name).suffix.casefold() in ALLOWED_EXTENSIONS:
                    rows.append(rel)
        return {"entries": sorted(rows), "truncated": False}

    def _execute_windows(
        self,
        tool: str,
        args: dict[str, Any],
        expected_fingerprint: str,
        op_id: str,
    ) -> dict[str, Any]:
        target = self.root / args["path"]
        dest = (
            self.root / args["destination"]
            if tool == "move_text"
            else self.root / ".trash" / f"{op_id}{target.suffix}"
        )
        with ExitStack() as held:
            parents = list(reversed([p for p in target.parents if p.is_relative_to(self.root)]))
            if tool in ("move_text", "delete_text"):
                parents.extend(reversed([p for p in dest.parents if p.is_relative_to(self.root)]))
            for parent in dict.fromkeys(parents):
                held.enter_context(_pin_windows(parent, directory=True))
            handle = None
            if tool != "create_text":
                handle = held.enter_context(
                    _pin_windows(
                        target,
                        directory=(tool == "list_files"),
                        rename=(tool in ("move_text", "delete_text")),
                    )
                )
            if self.fingerprint(tool, args) != expected_fingerprint:
                raise SecurityRefusal("workspace_target_changed")
            if tool == "list_files":
                return self._list_directory(target, args["path"])
            if tool == "create_text":
                raw = args["text"].encode("utf-8")
                with target.open("xb") as output:
                    output.write(raw)
                    output.flush()
                    os.fsync(output.fileno())
                return {"artifact": self._artifact(args["path"], raw)}
            assert handle is not None
            if tool == "read_text":
                raw = _read_handle_windows(handle)
                return {"text": raw.decode("utf-8"), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            raw = _read_handle_windows(handle) if tool == "move_text" else b""
            actual = _move_handle_windows(handle, dest)
            if tool == "move_text":
                return {"artifact": self._artifact(args["destination"], raw)}
            return {"recycled": actual.name}

    def _execute_posix(
        self,
        tool: str,
        args: dict[str, Any],
        expected_fingerprint: str,
        op_id: str,
    ) -> dict[str, Any]:
        target = self.root / args["path"]
        dest = (
            self.root / args["destination"]
            if tool == "move_text"
            else self.root / ".trash" / f"{op_id}{target.suffix}"
        )
        if self.fingerprint(tool, args) != expected_fingerprint:
            raise SecurityRefusal("workspace_target_changed")
        if tool == "list_files":
            return self._list_directory(target, args["path"])
        if tool == "create_text":
            raw = args["text"].encode("utf-8")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(target, flags, 0o600)
            try:
                os.write(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            return {"artifact": self._artifact(args["path"], raw)}
        if tool == "read_text":
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(target, flags)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _stat_identity(info) != expected_fingerprint:
                    raise SecurityRefusal("workspace_target_changed")
                raw = os.read(fd, MAX_TEXT_BYTES + 1)
                if len(raw) > MAX_TEXT_BYTES:
                    raise SecurityRefusal("workspace_text_too_large")
            finally:
                os.close(fd)
            return {"text": raw.decode("utf-8"), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        raw = target.read_bytes() if tool == "move_text" else b""
        if os.path.lexists(dest):
            raise SecurityRefusal("workspace_destination_exists")
        os.link(target, dest)
        os.unlink(target)
        if tool == "move_text":
            return {"artifact": self._artifact(args["destination"], raw)}
        return {"recycled": dest.name}

    @staticmethod
    def _artifact(name: str, raw: bytes) -> dict[str, Any]:
        return {"name": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
