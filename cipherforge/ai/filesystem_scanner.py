"""Filesystem discovery layer for the AI analysis pipeline.

Architecture notes:
- This scanner is isolated from the wipe engine so discovery remains safe and
  easy to reason about.
- The public scan_directory() helper returns lightweight metadata records that
  later pipeline stages can consume directly.
- System-directory blocking and permission handling are enforced here so the
  AI pipeline does not wander into OS-managed areas.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence


TEXT_EXTENSIONS = {".txt", ".log", ".json", ".csv", ".pdf", ".docx", ".xlsx"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp"}
SUPPORTED_EXTENSIONS = TEXT_EXTENSIONS | IMAGE_EXTENSIONS

WINDOWS_PROTECTED_NAMES = {
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "recovery",
    "system volume information",
    "$recycle.bin",
}
LINUX_PROTECTED_PATHS = {
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/usr",
    "/var",
}


@dataclass(frozen=True)
class ScanTarget:
    """Normalized representation of a file discovered during traversal."""

    path: str
    extension: str
    size_bytes: int
    media_type: str

    def to_record(self) -> dict[str, str]:
        return {
            "path": _normalize_display_path(self.path),
            "type": self.extension.lstrip("."),
            "size": _format_bytes(self.size_bytes),
        }


@dataclass
class DirectoryScanResult:
    """Container returned by the discovery stage."""

    root_path: str
    targets: list[ScanTarget] = field(default_factory=list)
    skipped_paths: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def file_paths(self) -> list[str]:
        return [target.path for target in self.targets]

    @property
    def records(self) -> list[dict[str, str]]:
        return [target.to_record() for target in self.targets]


class FileSystemScanner:
    """Recursively finds files for the AI pipeline with safety guardrails."""

    def __init__(
        self,
        *,
        allowed_extensions: Sequence[str] | None = None,
        include_hidden: bool = False,
        follow_symlinks: bool = False,
        max_files: int | None = None,
        protect_system_dirs: bool = True,
    ) -> None:
        normalized_extensions = allowed_extensions
        self.allowed_extensions = _normalize_extensions(normalized_extensions) if normalized_extensions else set()
        self.include_hidden = include_hidden
        self.follow_symlinks = follow_symlinks
        self.max_files = max_files
        self.protect_system_dirs = protect_system_dirs
        self.protected_paths = _get_protected_paths() if protect_system_dirs else tuple()

    def scan(self, path: str) -> DirectoryScanResult:
        """Scan a path recursively and return normalized targets."""

        candidate = Path(path).expanduser()
        if not candidate.exists():
            raise FileNotFoundError(f"Path does not exist: {path}")

        if self.protect_system_dirs and self._is_protected_path(candidate):
            raise PermissionError(f"Scanning protected system directories is blocked: {candidate}")

        result = DirectoryScanResult(root_path=_normalize_display_path(candidate))

        if candidate.is_file():
            self._append_file(candidate, result)
            return result

        def handle_walk_error(error: OSError) -> None:
            blocked = getattr(error, "filename", None)
            if blocked:
                result.skipped_paths.append(_normalize_display_path(blocked))
            result.errors.append(str(error))

        for root, dirs, files in os.walk(candidate, followlinks=self.follow_symlinks, onerror=handle_walk_error):
            root_path = Path(root)

            # Prune directories in-place so os.walk never descends into hidden or
            # OS-managed locations.
            filtered_dirs: list[str] = []
            for directory_name in list(dirs):
                directory_path = root_path / directory_name
                if self._should_skip_directory(directory_path):
                    result.skipped_paths.append(_normalize_display_path(directory_path))
                    continue
                filtered_dirs.append(directory_name)
            dirs[:] = filtered_dirs

            for filename in sorted(files):
                if self.max_files is not None and len(result.targets) >= self.max_files:
                    return result
                self._append_file(root_path / filename, result)

        return result

    def collect_paths(self, path: str) -> list[str]:
        """Convenience wrapper when callers only need normalized file paths."""

        return self.scan(path).file_paths

    def collect_records(self, path: str) -> list[dict[str, str]]:
        """Return the metadata structure expected by the pipeline entrypoint."""

        return self.scan(path).records

    def _append_file(self, file_path: Path, result: DirectoryScanResult) -> None:
        if not self.include_hidden and self._is_hidden(file_path.name):
            result.skipped_paths.append(_normalize_display_path(file_path))
            return

        try:
            target = self._build_target(file_path)
        except PermissionError as exc:
            result.skipped_paths.append(_normalize_display_path(file_path))
            result.errors.append(str(exc))
            return
        except OSError as exc:
            result.skipped_paths.append(_normalize_display_path(file_path))
            result.errors.append(str(exc))
            return

        if target is None:
            result.skipped_paths.append(_normalize_display_path(file_path))
            return

        result.targets.append(target)

    def _build_target(self, file_path: Path) -> ScanTarget | None:
        extension = file_path.suffix.lower()
        if self.allowed_extensions and extension not in self.allowed_extensions:
            return None

        size_bytes = file_path.stat().st_size
        media_type = "image" if extension in IMAGE_EXTENSIONS else "text"
        return ScanTarget(
            path=str(_safe_resolve(file_path)),
            extension=extension,
            size_bytes=size_bytes,
            media_type=media_type,
        )

    def _should_skip_directory(self, directory_path: Path) -> bool:
        if not self.include_hidden and self._is_hidden(directory_path.name):
            return True
        if self.protect_system_dirs and self._is_protected_path(directory_path):
            return True
        return False

    def _is_protected_path(self, candidate: Path) -> bool:
        candidate_value = os.path.normcase(str(_safe_resolve(candidate)))
        for protected_path in self.protected_paths:
            protected_value = os.path.normcase(str(protected_path))
            if candidate_value == protected_value:
                return True
            if candidate_value.startswith(protected_value + os.sep):
                return True
        return False

    @staticmethod
    def _is_hidden(name: str) -> bool:
        return name.startswith(".")


def scan_directory(path: str, extensions: Iterable[str] | None = None) -> list[dict[str, str]]:
    """Recursively scan a directory and return file metadata records.

    Args:
        path: Directory or file path to scan.
        extensions: Optional extension filter such as ["pdf", ".docx"].

    Returns:
        A list of dictionaries with path, type, and human-readable size.
    """

    scanner = FileSystemScanner(allowed_extensions=list(extensions) if extensions else None)
    return scanner.collect_records(path)


def _normalize_extensions(extensions: Iterable[str]) -> set[str]:
    normalized: set[str] = set()
    for extension in extensions:
        value = extension.strip().lower()
        if not value:
            continue
        normalized.add(value if value.startswith(".") else f".{value}")
    return normalized


def _get_protected_paths() -> tuple[Path, ...]:
    if os.name == "nt":
        protected: set[Path] = set()
        for env_name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            env_value = os.environ.get(env_name)
            if env_value:
                protected.add(_safe_resolve(Path(env_value)))

        system_drive = os.environ.get("SystemDrive", "C:")
        for directory_name in WINDOWS_PROTECTED_NAMES:
            protected.add(_safe_resolve(Path(system_drive) / directory_name))
        return tuple(sorted(protected, key=lambda item: os.path.normcase(str(item))))

    return tuple(_safe_resolve(Path(path)) for path in sorted(LINUX_PROTECTED_PATHS))


def _safe_resolve(path: Path) -> Path:
    try:
        return path.resolve(strict=False)
    except OSError:
        return path.absolute()


def _normalize_display_path(path: str | Path) -> str:
    return _safe_resolve(Path(path)).as_posix()


def _format_bytes(size_bytes: int) -> str:
    if size_bytes <= 0:
        return "0B"

    units = ("B", "KB", "MB", "GB", "TB")
    value = float(size_bytes)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)}B"
            display = f"{value:.1f}".rstrip("0").rstrip(".")
            return f"{display}{unit}"
        value /= 1024
    return f"{size_bytes}B"
