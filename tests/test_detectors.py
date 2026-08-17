"""Every detector: what it must catch, what it must leave alone.

All sample credentials here are fabricated or official documentation examples.
"""

import pytest

from looselips.detectors import (
    BUILTIN_DETECTORS,
    PersonalContext,
    build_personal_detectors,
    redact,
)
from looselips.findings import Severity

DETECTORS = {d.id: d for d in BUILTIN_DETECTORS}


def hits(detector_id, line, detectors=DETECTORS):
    return [m.group(0) for m in detectors[detector_id].matches(line)]


@pytest.mark.parametrize(
    "detector_id,line",
    [
        ("aws-access-key", "key = AKIAIOSFODNN7EXAMPLE"),  # AWS's own doc example
        ("github-token", "t = ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
        ("github-token", "t = github_pat_11ABCDEFG0123456789abc_x"),
        ("slack-token", "xoxb-123456789012-abcdefABCDEF"),
        ("anthropic-key", "sk-ant-api03-abcdefghijklmnopqrstuv"),
        ("openai-key", "sk-abcd1234efgh5678ijkl9012mnop"),
        ("private-key", "-----BEGIN RSA PRIVATE KEY-----"),
        ("private-key", "-----BEGIN OPENSSH PRIVATE KEY-----"),
        ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w"),
        ("assigned-secret", 'password = "hunter2hunter2"'),
        ("assigned-secret", "API_KEY: 'k9v27x8pq31zr45w'"),
        ("email", "written by bob@leakymail.com yesterday"),
        ("email", "contact: alice@example.com"),  # allowlisting is the scanner's job
        ("ipv4", "server at 8.8.8.8"),
        ("home-path", r"log at C:\Users\dave\out.log"),
        ("home-path", "cd /home/dave/project"),
        ("home-path", "in /Users/dave/Library"),
        ("home-path", "path C:/Users/dave/code"),
    ],
)
def test_catches(detector_id, line):
    assert hits(detector_id, line), f"{detector_id} missed: {line!r}"


@pytest.mark.parametrize(
    "detector_id,line",
    [
        ("aws-access-key", "AKIA-not-a-key"),
        ("openai-key", "sk-ant-api03-abcdefghijklmnopqrstuv"),  # anthropic, not openai
        ("assigned-secret", 'password = "changeme-please"'),
        ("assigned-secret", 'api_key = "${MY_API_KEY}"'),
        ("assigned-secret", 'secret = "<your-secret-here>"'),
        ("assigned-secret", 'password = "short"'),
        ("email", "not-an-email@nowhere"),
        ("ipv4", "10.0.0.1 or 192.168.1.5 or 127.0.0.1"),  # private / loopback
        ("ipv4", "203.0.113.9 is documentation"),
        ("ipv4", "version 10.300.1.2"),  # octet out of range
        ("home-path", r"C:\Users\Public\Desktop"),
        ("home-path", "/Users/Shared/stuff"),
        ("home-path", "/users/shared/stuff"),  # case-insensitive exclusion too
    ],
)
def test_leaves_alone(detector_id, line):
    assert not hits(detector_id, line), f"{detector_id} false positive: {line!r}"


def test_severities_make_sense():
    assert DETECTORS["aws-access-key"].severity is Severity.HIGH
    assert DETECTORS["email"].severity is Severity.MEDIUM
    assert DETECTORS["ipv4"].severity is Severity.LOW


class TestPersonalDetectors:
    def test_builds_three_detectors_from_full_context(self, ctx):
        ids = {d.id for d in build_personal_detectors(ctx)}
        assert ids == {"my-home-path", "my-username", "my-hostname"}

    def test_username_matches_word_but_not_substring_of_word(self, ctx):
        by_id = {d.id: d for d in build_personal_detectors(ctx)}
        username = by_id["my-username"]
        assert list(username.matches("built by alice today"))
        assert list(username.matches("Alice wrote this"))  # case-insensitive
        assert not list(username.matches("malice and chalice"))

    def test_home_path_matches_either_slash_direction(self, ctx):
        by_id = {d.id: d for d in build_personal_detectors(ctx)}
        home = by_id["my-home-path"]
        assert list(home.matches(r"file at C:\Users\alice\notes.txt"))
        assert list(home.matches("file at C:/Users/alice/notes.txt"))

    def test_hostname_is_case_insensitive(self, ctx):
        by_id = {d.id: d for d in build_personal_detectors(ctx)}
        assert list(by_id["my-hostname"].matches("deployed from alice-pc"))

    def test_generic_usernames_are_skipped(self):
        ctx = PersonalContext(username="admin", home="/home/admin", hostname=None)
        ids = {d.id for d in build_personal_detectors(ctx)}
        assert "my-username" not in ids

    def test_watch_terms_become_detectors(self):
        ctx = PersonalContext(extra_terms=("Project Chimera",))
        (d,) = build_personal_detectors(ctx)
        assert d.id == "watch-term-1"
        assert list(d.matches("the project chimera launch"))

    def test_tiny_watch_terms_are_dropped_not_weaponised(self):
        ctx = PersonalContext(extra_terms=(" ", "ab", ""))
        assert build_personal_detectors(ctx) == ()

    def test_detect_survives_a_homeless_environment(self, monkeypatch):
        import looselips.detectors as det

        def boom():
            raise RuntimeError("Could not determine home directory.")

        monkeypatch.setattr(det.Path, "home", staticmethod(boom))
        ctx = PersonalContext.detect()
        assert ctx.home is None


def test_redact_keeps_secrets_unusable():
    secret = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    out = redact(secret)
    assert secret not in out
    assert out.startswith("ghp_A")
    assert "40 chars" in out
