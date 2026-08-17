"""Load .looselips.toml from the scan root.

Everything is optional; the file may not exist at all.

    [looselips]
    exclude = ["tests/**", "fixtures/*"]   # path globs, relative to root
    allow = ["alice@corp\\.example"]       # regexes; matched text is ignored
    disable = ["ipv4", "my-hostname"]      # detector ids to switch off
    fail_on = "medium"                     # low | medium | high
    watch = ["Alice Liddell"]              # extra personal terms to flag
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .detectors import BUILTIN_IDS, DYNAMIC_IDS
from .findings import Severity

CONFIG_FILENAME = ".looselips.toml"


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    exclude: tuple[str, ...] = ()
    allow: tuple[re.Pattern, ...] = ()
    disable: frozenset[str] = frozenset()
    fail_on: Severity = Severity.MEDIUM
    watch: tuple[str, ...] = field(default=())


def _string_list(raw: dict, key: str) -> tuple[str, ...]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"'{key}' must be a list of strings")
    return tuple(value)


def load_config(root: Path) -> Config:
    path = root / CONFIG_FILENAME
    if not path.is_file():
        return Config()
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{CONFIG_FILENAME}: {e}") from e
    section = raw.get("looselips", {})
    if not isinstance(section, dict):
        raise ConfigError("expected a [looselips] table")

    allow = []
    for pattern in _string_list(section, "allow"):
        try:
            allow.append(re.compile(pattern))
        except re.error as e:
            raise ConfigError(f"bad allow regex {pattern!r}: {e}") from e

    fail_on_raw = section.get("fail_on", "medium")
    if not isinstance(fail_on_raw, str):
        raise ConfigError("'fail_on' must be a string")
    try:
        fail_on = Severity.parse(fail_on_raw)
    except ValueError as e:
        raise ConfigError(str(e)) from e

    disable = frozenset(_string_list(section, "disable"))
    known = BUILTIN_IDS | DYNAMIC_IDS
    unknown = sorted(d for d in disable if d not in known and not d.startswith("watch-term-"))
    if unknown:
        raise ConfigError(
            f"unknown detector id(s) in 'disable': {', '.join(unknown)} "
            f"(known: {', '.join(sorted(known))})"
        )

    watch = tuple(t.strip() for t in _string_list(section, "watch"))
    too_short = [t for t in watch if len(t) < 3]
    if too_short:
        raise ConfigError(
            "'watch' terms must be at least 3 characters "
            f"(got {', '.join(repr(t) for t in too_short)})"
        )

    return Config(
        exclude=_string_list(section, "exclude"),
        allow=tuple(allow),
        disable=disable,
        fail_on=fail_on,
        watch=watch,
    )
