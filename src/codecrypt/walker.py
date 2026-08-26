"""walks a cloned repo and pulls out the source files we actually want to scan."""

import os
from dataclasses import dataclass, field
from pathlib import Path

# folders that are never useful to scan - deps, build output, vcs internals
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__"}

# stuff that's obviously not source code, no point trying to read it as text
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pyc", ".pyo", ".exe", ".dll", ".so", ".dylib",
    ".zip", ".tar", ".gz", ".rar", ".7z",
    ".pdf", ".mp4", ".mp3", ".mov", ".avi",
    ".class", ".jar", ".o", ".a", ".bin",
    ".db", ".sqlite", ".lock",
}

# language support is python + js/ts for now, per the project plan
LANGUAGE_BY_EXT = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}

DEPENDENCY_FILENAMES = {"requirements.txt", "package.json"}

# skip anything bigger than this - minified bundles and generated files
# aren't worth sending to an llm anyway
MAX_FILE_SIZE_BYTES = 500 * 1024

# hard cap on how many files actually get scanned - single source of truth,
# bump this if you've got time for a longer demo. each file is at least one
# llm call (more for big files), so this is the main lever on total scan time
MAX_FILES_TO_SCAN = 15


@dataclass
class ScannedFile:
    path: str  # relative to repo root
    language: str
    lines: list  # list of (line_number, line_content)


@dataclass
class WalkResult:
    files: list = field(default_factory=list)  # list[ScannedFile]
    dependency_files: list = field(default_factory=list)  # relative paths
    language_counts: dict = field(default_factory=dict)
    skipped: list = field(default_factory=list)  # (path, reason) for files we couldn't read
    total_matching_files: int = 0  # how many source files existed, capped or not
    capped: bool = False  # true if total_matching_files > MAX_FILES_TO_SCAN


def _read_lines(full_path: Path):
    """reads a file as text and returns [(line_no, content), ...], or None if it can't be read."""
    for encoding in ("utf-8", "latin-1"):
        try:
            with open(full_path, "r", encoding=encoding) as f:
                return [(i, line.rstrip("\n")) for i, line in enumerate(f, start=1)]
        except UnicodeDecodeError:
            continue
        except OSError:
            return None
    return None


def walk_repo(root_path: str) -> WalkResult:
    result = WalkResult()
    root = Path(root_path)

    for dirpath, dirnames, filenames in os.walk(root):
        # mutate dirnames in place so os.walk doesn't even descend into these
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for filename in filenames:
            full_path = Path(dirpath) / filename
            rel_path = str(full_path.relative_to(root))
            ext = full_path.suffix.lower()

            if filename in DEPENDENCY_FILENAMES:
                result.dependency_files.append(rel_path)
                continue

            if ext in BINARY_EXTS or ext not in LANGUAGE_BY_EXT:
                continue

            try:
                if full_path.stat().st_size > MAX_FILE_SIZE_BYTES:
                    result.skipped.append((rel_path, "too large"))
                    continue
            except OSError:
                result.skipped.append((rel_path, "stat failed"))
                continue

            result.total_matching_files += 1
            if len(result.files) >= MAX_FILES_TO_SCAN:
                # over the cap - don't bother reading it, just count it so the
                # ui can say how many files got left out
                continue

            lines = _read_lines(full_path)
            if lines is None:
                result.skipped.append((rel_path, "unreadable / bad encoding"))
                result.total_matching_files -= 1  # wasn't actually scannable
                continue

            language = LANGUAGE_BY_EXT[ext]
            result.files.append(ScannedFile(path=rel_path, language=language, lines=lines))
            result.language_counts[language] = result.language_counts.get(language, 0) + 1

    result.capped = result.total_matching_files > MAX_FILES_TO_SCAN
    return result
