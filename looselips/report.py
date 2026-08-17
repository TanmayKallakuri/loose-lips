"""Render scan results for terminals (with color) and machines (JSON)."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from itertools import groupby

from . import __version__
from .findings import Finding, Severity
from .scanner import ScanResult

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_SEV_COLOR = {
    Severity.HIGH: "\x1b[31m",  # red
    Severity.MEDIUM: "\x1b[33m",  # yellow
    Severity.LOW: "\x1b[36m",  # cyan
}


def _color_enabled(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if sys.platform == "win32":
        _enable_windows_ansi()
    return True


def _enable_windows_ansi() -> None:
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def render_text(result: ScanResult, fail_on: Severity, stream=None) -> str:
    stream = stream if stream is not None else sys.stdout
    color = _color_enabled(stream)

    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    lines: list[str] = []
    findings = sorted(result.findings, key=lambda f: (f.path, f.line, f.column))
    for path, group in groupby(findings, key=lambda f: f.path):
        lines.append(paint(path, _BOLD))
        for f in group:
            loc = f"{f.line}:{f.column}"
            sev = paint(f"{f.severity.name:<6}", _SEV_COLOR[f.severity])
            lines.append(
                f"  {loc:>7}  {sev}  {f.detector:<16} "
                f"{f.matched}  {paint('— ' + f.message, _DIM)}"
            )
        lines.append("")

    counts = Counter(f.severity for f in result.findings)
    if result.findings:
        breakdown = ", ".join(
            f"{counts[s]} {s.name.lower()}"
            for s in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
            if counts[s]
        )
        failing = sum(n for s, n in counts.items() if s >= fail_on)
        verdict = (
            f"{len(result.findings)} finding"
            f"{'s' if len(result.findings) != 1 else ''} ({breakdown}) — "
        )
        if failing:
            verdict += paint(
                f"failing on {fail_on.name.lower()} and above", _SEV_COLOR[Severity.HIGH]
            )
        else:
            verdict += f"all below the {fail_on.name.lower()} threshold"
        lines.append(verdict)
    else:
        lines.append(paint("all clear — nothing identifying found", "\x1b[32m"))
    lines.append(
        paint(
            f"scanned {result.files_scanned} files, skipped {result.files_skipped}",
            _DIM,
        )
    )
    return "\n".join(lines)


def render_json(result: ScanResult, root: str, fail_on: Severity) -> str:
    counts = Counter(f.severity for f in result.findings)
    return json.dumps(
        {
            "tool": "loose-lips",
            "version": __version__,
            "root": root,
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "fail_on": fail_on.name.lower(),
            "failed": any(f.severity >= fail_on for f in result.findings),
            "summary": {
                s.name.lower(): counts.get(s, 0)
                for s in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)
            },
            "findings": [f.to_dict() for f in result.findings],
        },
        indent=2,
    )


def failed(findings: tuple[Finding, ...], fail_on: Severity) -> bool:
    return any(f.severity >= fail_on for f in findings)
