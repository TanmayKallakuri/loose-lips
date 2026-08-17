"""Scanner behaviour: walking, skipping, deduping, allowlisting."""

import re

from looselips.config import Config, load_config
from looselips.findings import Severity
from looselips.scanner import Scanner


def scan(root, ctx, config=None):
    return Scanner(root, config=config, personal=ctx).scan()


def write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_finds_leak_with_location(tmp_path, ctx):
    write(tmp_path, "notes.md", "line one\ncontact bob@leakymail.com here\n")
    result = scan(tmp_path, ctx)
    (f,) = result.findings
    assert (f.detector, f.path, f.line) == ("email", "notes.md", 2)
    assert f.column == 9
    assert result.files_scanned == 1


def test_own_home_path_reports_one_finding_not_three(tmp_path, ctx):
    """C:\\Users\\alice is a home path AND the user's home AND contains the
    username — the report should say it once, as the most specific thing."""
    write(tmp_path, "log.txt", r"wrote to C:\Users\alice\out.txt")
    result = scan(tmp_path, ctx)
    (f,) = result.findings
    assert f.detector == "my-home-path"


def test_username_alone_still_caught(tmp_path, ctx):
    write(tmp_path, "doc.md", "reviewed by alice last week")
    result = scan(tmp_path, ctx)
    (f,) = result.findings
    assert f.detector == "my-username"


def test_someone_elses_home_path_caught_generically(tmp_path, ctx):
    write(tmp_path, "build.log", "copied from /home/dave/artifacts")
    result = scan(tmp_path, ctx)
    (f,) = result.findings
    assert f.detector == "home-path"


def test_example_dot_com_emails_are_allowed_by_default(tmp_path, ctx):
    write(
        tmp_path,
        "docs.md",
        "write to alice@example.com or noreply@ci.leakymail.com\n"
        "or 12345+alice@users.noreply.github.com\n",
    )
    result = scan(tmp_path, ctx)
    assert result.findings == ()


def test_dependency_and_vcs_dirs_are_never_scanned(tmp_path, ctx):
    write(tmp_path, "node_modules/pkg/index.js", "email bob@leakymail.com")
    write(tmp_path, ".git/config", "email bob@leakymail.com")
    write(tmp_path, "__pycache__/mod.py", "email bob@leakymail.com")
    result = scan(tmp_path, ctx)
    assert result.findings == ()
    assert result.files_scanned == 0


def test_binary_and_oversized_files_are_skipped(tmp_path, ctx):
    (tmp_path / "blob.bin").write_bytes(b"bob@leakymail.com\x00\x01\x02")
    write(tmp_path, "big.txt", "bob@leakymail.com" + "x" * 1_100_000)
    result = scan(tmp_path, ctx)
    assert result.findings == ()
    assert result.files_skipped == 2


def test_config_exclude_globs(tmp_path, ctx):
    write(tmp_path, "fixtures/sample.txt", "bob@leakymail.com")
    write(tmp_path, "src/real.py", "bob@leakymail.com")
    config = Config(exclude=("fixtures/**",))
    result = scan(tmp_path, ctx, config)
    assert [f.path for f in result.findings] == ["src/real.py"]


def test_config_allow_regex_silences_a_match(tmp_path, ctx):
    write(tmp_path, "a.txt", "ok: bob@leakymail.com bad: eve@leakymail.com")
    config = Config(allow=(re.compile(r"bob@leakymail\.com"),))
    result = scan(tmp_path, ctx, config)
    (f,) = result.findings
    assert "eve" in f.matched


def test_config_disable_detector(tmp_path, ctx):
    write(tmp_path, "a.txt", "host 8.8.8.8")
    result = scan(tmp_path, ctx, Config(disable=frozenset({"ipv4"})))
    assert result.findings == ()


def test_watch_terms_from_config_are_flagged(tmp_path, ctx):
    write(tmp_path, "notes.md", "codename: Project Chimera")
    result = scan(tmp_path, ctx, Config(watch=("Project Chimera",)))
    (f,) = result.findings
    assert f.detector == "watch-term-1"
    assert f.severity is Severity.MEDIUM


def test_config_file_itself_is_not_scanned(tmp_path, ctx):
    write(
        tmp_path,
        ".looselips.toml",
        '[looselips]\nwatch = ["Project Chimera"]\n',
    )
    config = load_config(tmp_path)
    result = scan(tmp_path, ctx, config)
    assert result.findings == ()


def test_scanning_a_single_file(tmp_path, ctx):
    path = write(tmp_path, "one.txt", "bob@leakymail.com")
    result = Scanner(path, personal=ctx).scan()
    (f,) = result.findings
    assert f.path == "one.txt"


def test_named_token_inside_assignment_reports_once(tmp_path, ctx):
    token = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    write(tmp_path, "conf.py", f'api_key = "{token}"')
    result = scan(tmp_path, ctx)
    (f,) = result.findings
    assert f.detector == "github-token"


def test_utf16_files_are_scanned_not_skipped(tmp_path, ctx):
    (tmp_path / "log.txt").write_bytes(
        "contact bob@leakymail.com\n".encode("utf-16")
    )
    result = scan(tmp_path, ctx)
    (f,) = result.findings
    assert f.detector == "email"
    assert result.files_scanned == 1


def test_exclude_glob_prunes_the_directory_itself(tmp_path, ctx):
    from looselips.scanner import _excluded

    assert _excluded("fixtures", ("fixtures/**",))
    assert _excluded("fixtures/deep/file.txt", ("fixtures/**",))
    assert not _excluded("src/fixtures.py", ("fixtures/**",))


def test_secrets_are_redacted_in_findings(tmp_path, ctx):
    token = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    write(tmp_path, "conf.py", f"token = '{token}'")
    result = scan(tmp_path, ctx)
    assert all(token not in f.matched for f in result.findings)
    assert any(f.detector == "github-token" for f in result.findings)
