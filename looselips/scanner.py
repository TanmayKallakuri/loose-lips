"""Walk a directory tree and run every enabled detector over every text file."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .config import CONFIG_FILENAME, Config
from .detectors import (
    BUILTIN_DETECTORS,
    DEFAULT_ALLOW,
    NAMED_SECRET_IDS,
    Detector,
    PersonalContext,
    build_personal_detectors,
    redact,
)
from .findings import Finding

# Directories that are build output, caches, or dependency trees — never
# what someone is about to publish.
DEFAULT_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        ".gradle",
        ".idea",
        "coverage",
        ".eggs",
    }
)

MAX_FILE_BYTES = 1_000_000
_BINARY_SNIFF_BYTES = 8192


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]
    files_scanned: int
    files_skipped: int


_BOMS = (
    (b"\xef\xbb\xbf", "utf-8-sig"),
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
)


def _decode(data: bytes) -> str | None:
    """Decode text, honouring BOMs (Windows tools love UTF-16); None if binary."""
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            return data[len(bom):].decode(encoding, errors="replace")
    if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
        return None
    return data.decode("utf-8", errors="replace")


def _excluded(rel_posix: str, globs: tuple[str, ...]) -> bool:
    for g in globs:
        g = g.replace("\\", "/").rstrip("/")
        # "dir/**" means dir itself too, so the walker can prune it early
        base = g[:-3] if g.endswith("/**") else g
        if rel_posix == base or rel_posix.startswith(base + "/"):
            return True
        if fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(rel_posix, g + "/*"):
            return True
    return False


def _allowed(text: str, allow: tuple[re.Pattern, ...]) -> bool:
    return any(p.search(text) for p in allow)


def _dedup_line(raw: list[tuple[Detector, re.Match]]) -> list[tuple[Detector, re.Match]]:
    """One leak, one finding.

    A home path that is *your* home path fires both path detectors and the
    username detector at once; keep the most specific one:
      * drop generic ``home-path`` where it overlaps ``my-home-path``
      * drop ``my-username`` nested inside any other match
    """
    spans = [(d, m, m.start(), m.end()) for d, m in raw]
    kept = []
    for d, m, start, end in spans:
        if d.id == "home-path" and any(
            od.id == "my-home-path" and os_ < end and start < oe
            for od, _, os_, oe in spans
        ):
            continue
        if d.id == "my-username" and any(
            (od.id != "my-username") and os_ <= start and end <= oe
            for od, _, os_, oe in spans
        ):
            continue
        if d.id == "assigned-secret" and any(
            od.id in NAMED_SECRET_IDS and start <= os_ and oe <= end
            for od, _, os_, oe in spans
        ):
            continue  # the value is a recognised token; report it as that
        kept.append((d, m))
    return kept


class Scanner:
    def __init__(
        self,
        root: Path,
        config: Config | None = None,
        personal: PersonalContext | None = None,
    ):
        self.root = root.resolve()
        self.config = config or Config()
        if personal is None:
            personal = PersonalContext.detect(extra_terms=self.config.watch)
        elif self.config.watch:
            personal = PersonalContext(
                username=personal.username,
                home=personal.home,
                hostname=personal.hostname,
                extra_terms=personal.extra_terms + self.config.watch,
            )
        detectors = BUILTIN_DETECTORS + build_personal_detectors(personal)
        self.detectors = tuple(
            d for d in detectors if d.id not in self.config.disable
        )
        self.allow = tuple(re.compile(p) for p in DEFAULT_ALLOW) + self.config.allow

    def scan(self) -> ScanResult:
        findings: list[Finding] = []
        scanned = skipped = 0
        if self.root.is_file():
            n = self._scan_file(self.root, self.root.name, findings)
            return ScanResult(tuple(findings), n, 1 - n)
        walk_errors = 0

        def _on_walk_error(_err: OSError) -> None:
            nonlocal walk_errors
            walk_errors += 1  # unreadable dir: count it so coverage is honest

        for dirpath, dirnames, filenames in os.walk(
            self.root, onerror=_on_walk_error
        ):
            rel_dir = Path(dirpath).relative_to(self.root).as_posix()
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in DEFAULT_EXCLUDE_DIRS
                and not d.endswith(".egg-info")
                and not _excluded(
                    f"{rel_dir}/{d}" if rel_dir != "." else d, self.config.exclude
                )
            )
            for name in sorted(filenames):
                rel = f"{rel_dir}/{name}" if rel_dir != "." else name
                if rel == CONFIG_FILENAME or _excluded(rel, self.config.exclude):
                    skipped += 1
                    continue
                n = self._scan_file(Path(dirpath) / name, rel, findings)
                scanned += n
                skipped += 1 - n
        return ScanResult(tuple(findings), scanned, skipped + walk_errors)

    def _scan_file(self, path: Path, rel: str, findings: list[Finding]) -> int:
        """Scan one file; returns 1 if it was scanned, 0 if skipped."""
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return 0
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return 0
        text = _decode(data)
        if text is None:
            return 0
        for lineno, line in enumerate(text.splitlines(), start=1):
            raw = [
                (d, m) for d in self.detectors for m in d.matches(line)
            ]
            for d, m in _dedup_line(raw):
                matched = m.group(0)
                if _allowed(matched, self.allow):
                    continue
                findings.append(
                    Finding(
                        detector=d.id,
                        severity=d.severity,
                        path=rel,
                        line=lineno,
                        column=m.start() + 1,
                        matched=redact(matched) if d.redact else matched,
                        message=d.message,
                    )
                )
        return 1
