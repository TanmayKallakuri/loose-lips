"""Command-line entry point: scan a path, or install the pre-push hook."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import ConfigError, load_config
from .findings import Severity
from .report import failed, render_json, render_text
from .scanner import Scanner

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_HOOK_BODY = """#!/bin/sh
# Installed by loose-lips (https://github.com/TanmayKallakuri/loose-lips)
# Blocks the push when personal info or secrets are found in the repo.
looselips . || {
    echo ""
    echo "push blocked by loose-lips — run 'looselips .' to review,"
    echo "allowlist false positives in .looselips.toml, or push with --no-verify"
    exit 1
}
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="looselips",
        description=(
            "Scan a directory for personal information and secrets "
            "before it goes public."
        ),
    )
    parser.add_argument("path", nargs="?", default=".", help="file or directory to scan")
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high"],
        help="lowest severity that makes the scan fail (default: medium, or "
        "the value from .looselips.toml)",
    )
    parser.add_argument(
        "--install-hook",
        action="store_true",
        help="install a git pre-push hook in the target repo and exit",
    )
    parser.add_argument(
        "--version", action="version", version=f"loose-lips {__version__}"
    )
    return parser


def _install_hook(root: Path) -> int:
    hooks_dir = root / ".git" / "hooks"
    if not hooks_dir.is_dir():
        print(f"error: {root} is not a git repository", file=sys.stderr)
        return EXIT_ERROR
    hook = hooks_dir / "pre-push"
    if hook.exists() and "loose-lips" not in hook.read_text(
        encoding="utf-8", errors="replace"
    ):
        print(
            f"error: {hook} already exists and wasn't written by loose-lips; "
            "add 'looselips .' to it yourself",
            file=sys.stderr,
        )
        return EXIT_ERROR
    hook.write_text(_HOOK_BODY, encoding="utf-8", newline="\n")
    try:
        hook.chmod(hook.stat().st_mode | 0o111)
    except OSError:
        pass  # Windows; git runs hooks through sh regardless
    print(f"pre-push hook installed at {hook}")
    return EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path)
    if not root.exists():
        print(f"error: no such path: {root}", file=sys.stderr)
        return EXIT_ERROR

    if args.install_hook:
        return _install_hook(root)

    config_root = root if root.is_dir() else root.parent
    try:
        config = load_config(config_root)
    except ConfigError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR

    fail_on = Severity.parse(args.fail_on) if args.fail_on else config.fail_on
    result = Scanner(root, config=config).scan()

    if args.json:
        print(render_json(result, str(root), fail_on))
    else:
        print(render_text(result, fail_on))
    return EXIT_FINDINGS if failed(result.findings, fail_on) else EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
