"""CLI contract: exit codes, JSON shape, config loading, hook install."""

import json

import pytest

from looselips.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main


@pytest.fixture
def leaky_dir(tmp_path):
    (tmp_path / "notes.md").write_text(
        "email bob@leakymail.com\n", encoding="utf-8"
    )
    return tmp_path


def test_clean_directory_exits_zero(tmp_path, capsys):
    (tmp_path / "safe.md").write_text("nothing to see\n", encoding="utf-8")
    assert main([str(tmp_path)]) == EXIT_CLEAN
    assert "all clear" in capsys.readouterr().out


def test_findings_fail_the_scan(leaky_dir, capsys):
    assert main([str(leaky_dir)]) == EXIT_FINDINGS
    out = capsys.readouterr().out
    assert "notes.md" in out
    assert "bob@leakymail.com" in out


def test_fail_on_high_lets_medium_findings_pass(leaky_dir):
    assert main([str(leaky_dir), "--fail-on", "high"]) == EXIT_CLEAN


def test_json_report(leaky_dir, capsys):
    code = main([str(leaky_dir), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert code == EXIT_FINDINGS
    assert report["failed"] is True
    assert report["summary"]["medium"] == 1
    (finding,) = report["findings"]
    assert finding["detector"] == "email"
    assert finding["path"] == "notes.md"


def test_config_file_sets_fail_threshold(leaky_dir):
    (leaky_dir / ".looselips.toml").write_text(
        '[looselips]\nfail_on = "high"\n', encoding="utf-8"
    )
    assert main([str(leaky_dir)]) == EXIT_CLEAN


def test_bad_config_is_a_usage_error(leaky_dir, capsys):
    (leaky_dir / ".looselips.toml").write_text(
        '[looselips]\nfail_on = "catastrophic"\n', encoding="utf-8"
    )
    assert main([str(leaky_dir)]) == EXIT_ERROR
    assert "severity" in capsys.readouterr().err


def test_missing_path_is_a_usage_error(tmp_path):
    assert main([str(tmp_path / "nope")]) == EXIT_ERROR


def test_install_hook(tmp_path, capsys):
    hooks = tmp_path / ".git" / "hooks"
    hooks.mkdir(parents=True)
    assert main([str(tmp_path), "--install-hook"]) == EXIT_CLEAN
    body = (hooks / "pre-push").read_text(encoding="utf-8")
    assert "looselips ." in body


def test_install_hook_refuses_to_clobber_foreign_hook(tmp_path, capsys):
    hooks = tmp_path / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "pre-push").write_text("#!/bin/sh\nmy own hook\n", encoding="utf-8")
    assert main([str(tmp_path), "--install-hook"]) == EXIT_ERROR
    assert "my own hook" in (hooks / "pre-push").read_text(encoding="utf-8")


def test_install_hook_outside_git_repo_fails(tmp_path):
    assert main([str(tmp_path), "--install-hook"]) == EXIT_ERROR


def test_install_hook_handles_non_utf8_existing_hook(tmp_path):
    hooks = tmp_path / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "pre-push").write_bytes(b"#!/bin/sh\n# caf\xe9 hook\n")
    assert main([str(tmp_path), "--install-hook"]) == EXIT_ERROR
