"""Detectors: each one knows how to spot a class of leak in a line of text.

Two groups:
  * built-in detectors — secrets, emails, home paths, IPs; the same for everyone
  * personal detectors — built at runtime from *this machine's* username, home
    directory, and hostname, so the tool catches the leaks that identify you
    specifically. Injectable via PersonalContext for tests.
"""

from __future__ import annotations

import getpass
import re
import socket
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .findings import Severity

Validator = Callable[[re.Match], bool]


@dataclass(frozen=True)
class Detector:
    id: str
    severity: Severity
    message: str
    pattern: re.Pattern
    redact: bool = False
    validator: Validator | None = None

    def matches(self, line: str) -> Iterator[re.Match]:
        for m in self.pattern.finditer(line):
            if self.validator is None or self.validator(m):
                yield m


def redact(text: str) -> str:
    """Keep just enough of a secret to recognise it, never enough to use it."""
    if len(text) <= 12:
        return text[:2] + "…"
    return f"{text[:5]}…{text[-2:]} ({len(text)} chars)"


# --- validators -------------------------------------------------------------

_PLACEHOLDER_VALUE = re.compile(
    r"(?i)(example|changeme|change[_-]me|placeholder|your[_-]|dummy|xxxx|\*\*\*"
    r"|<[^>]*>|\$\{|\{\{|%s|%\()"
)


def _not_placeholder(m: re.Match) -> bool:
    return not _PLACEHOLDER_VALUE.search(m.group("value"))


_IP_SKIP_PREFIXES = ("0.", "10.", "127.", "169.254.", "192.168.", "255.")
_IP_DOC_RANGES = ("192.0.2.", "198.51.100.", "203.0.113.")


def _interesting_ip(m: re.Match) -> bool:
    ip = m.group(0)
    octets = ip.split(".")
    if any(int(o) > 255 for o in octets):
        return False  # version string like 10.300.1.2, not an address
    if ip.startswith(_IP_SKIP_PREFIXES) or ip.startswith(_IP_DOC_RANGES):
        return False
    if ip.startswith("172.") and 16 <= int(octets[1]) <= 31:
        return False  # RFC 1918 private block
    return True


# --- built-in detectors -----------------------------------------------------

BUILTIN_DETECTORS: tuple[Detector, ...] = (
    Detector(
        id="private-key",
        severity=Severity.HIGH,
        message="private key material",
        pattern=re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    ),
    Detector(
        id="aws-access-key",
        severity=Severity.HIGH,
        message="AWS access key ID",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        redact=True,
    ),
    Detector(
        id="github-token",
        severity=Severity.HIGH,
        message="GitHub token",
        pattern=re.compile(
            r"\b(?:gh[poeusr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"
        ),
        redact=True,
    ),
    Detector(
        id="slack-token",
        severity=Severity.HIGH,
        message="Slack token",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        redact=True,
    ),
    Detector(
        id="anthropic-key",
        severity=Severity.HIGH,
        message="Anthropic API key",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        redact=True,
    ),
    Detector(
        id="openai-key",
        severity=Severity.HIGH,
        message="OpenAI API key",
        pattern=re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_-]{24,}\b"),
        redact=True,
    ),
    Detector(
        id="assigned-secret",
        severity=Severity.HIGH,
        message="secret assigned to a variable",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?key"
            r"|auth[_-]?token)\b\s*[:=]\s*[\"'](?P<value>[^\"']{8,})[\"']"
        ),
        redact=True,
        validator=_not_placeholder,
    ),
    Detector(
        id="jwt",
        severity=Severity.MEDIUM,
        message="JSON Web Token",
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"
        ),
        redact=True,
    ),
    Detector(
        id="home-path",
        severity=Severity.MEDIUM,
        message="home directory path (reveals a username)",
        pattern=re.compile(
            r"(?:[A-Za-z]:[\\/](?:Users|home)[\\/]|/(?:home|Users)/)"
            r"(?!Public\b|Default\b|All Users\b|Shared\b)[A-Za-z0-9._-]{2,}",
            re.IGNORECASE,
        ),
    ),
    Detector(
        id="email",
        severity=Severity.MEDIUM,
        message="email address",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    Detector(
        id="ipv4",
        severity=Severity.LOW,
        message="public IPv4 address",
        pattern=re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        validator=_interesting_ip,
    ),
)

# Detectors that recognise a specific credential format; when one of these
# matches inside a generic assigned-secret match, the specific one wins.
NAMED_SECRET_IDS = frozenset(
    {
        "private-key",
        "aws-access-key",
        "github-token",
        "slack-token",
        "anthropic-key",
        "openai-key",
        "jwt",
    }
)

BUILTIN_IDS = frozenset(d.id for d in BUILTIN_DETECTORS)
# Ids that only exist at runtime but are still valid in `disable = [...]`.
DYNAMIC_IDS = frozenset({"my-home-path", "my-username", "my-hostname"})

# Emails that identify nobody: RFC 2606 documentation domains and bot senders.
DEFAULT_ALLOW: tuple[str, ...] = (
    r"(?i)[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)?example\.(?:com|org|net)\b",
    r"(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.(?:test|invalid|example|localhost)\b",
    r"(?i)\bnoreply@",
    r"(?i)\b[a-z0-9._%+-]+@users\.noreply\.github\.com\b",
)


# --- personal detectors -----------------------------------------------------

# Usernames so generic they identify nobody; flagging them is pure noise.
_GENERIC_USERNAMES = frozenset(
    {"user", "admin", "root", "test", "dev", "guest", "runner", "ubuntu", "home"}
)


@dataclass(frozen=True)
class PersonalContext:
    """What identifies *this* machine's owner. Injectable for tests."""

    username: str | None = None
    home: str | None = None
    hostname: str | None = None
    extra_terms: tuple[str, ...] = field(default=())

    @classmethod
    def detect(cls, extra_terms: tuple[str, ...] = ()) -> "PersonalContext":
        try:
            username = getpass.getuser()
        except Exception:
            username = None
        try:
            hostname = socket.gethostname()
        except Exception:
            hostname = None
        try:
            home = str(Path.home())
        except Exception:  # no HOME/USERPROFILE, e.g. minimal containers
            home = None
        return cls(
            username=username,
            home=home,
            hostname=hostname,
            extra_terms=extra_terms,
        )


def _any_slash(literal: str) -> str:
    """Escape a path so either separator style matches."""
    parts = re.split(r"[\\/]+", literal)
    return r"[\\/]+".join(re.escape(p) for p in parts)


def build_personal_detectors(ctx: PersonalContext) -> tuple[Detector, ...]:
    detectors: list[Detector] = []
    if ctx.home and len(ctx.home) > 3:
        detectors.append(
            Detector(
                id="my-home-path",
                severity=Severity.MEDIUM,
                message="your home directory path",
                pattern=re.compile(_any_slash(ctx.home), re.IGNORECASE),
            )
        )
    if (
        ctx.username
        and len(ctx.username) >= 3
        and ctx.username.lower() not in _GENERIC_USERNAMES
    ):
        detectors.append(
            Detector(
                id="my-username",
                severity=Severity.MEDIUM,
                message="your OS username",
                pattern=re.compile(
                    rf"(?<![A-Za-z0-9]){re.escape(ctx.username)}(?![A-Za-z0-9])",
                    re.IGNORECASE,
                ),
            )
        )
    if ctx.hostname and len(ctx.hostname) >= 3:
        detectors.append(
            Detector(
                id="my-hostname",
                severity=Severity.LOW,
                message="your machine's hostname",
                pattern=re.compile(
                    rf"(?<![A-Za-z0-9]){re.escape(ctx.hostname)}(?![A-Za-z0-9])",
                    re.IGNORECASE,
                ),
            )
        )
    for i, term in enumerate(ctx.extra_terms):
        term = term.strip()
        if len(term) < 3:  # a 1-2 char term would flag nearly every line
            continue
        detectors.append(
            Detector(
                id=f"watch-term-{i + 1}",
                severity=Severity.MEDIUM,
                message=f"watched term {term!r}",
                pattern=re.compile(re.escape(term), re.IGNORECASE),
            )
        )
    return tuple(detectors)
