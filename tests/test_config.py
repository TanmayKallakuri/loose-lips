"""Config loading: defaults, validation, and helpful failure messages."""

import pytest

from looselips.config import ConfigError, load_config
from looselips.findings import Severity


def write_config(tmp_path, body):
    (tmp_path / ".looselips.toml").write_text(body, encoding="utf-8")


def test_missing_file_gives_defaults(tmp_path):
    config = load_config(tmp_path)
    assert config.fail_on is Severity.MEDIUM
    assert config.exclude == ()
    assert config.disable == frozenset()


def test_full_config_round_trip(tmp_path):
    write_config(
        tmp_path,
        '[looselips]\n'
        'exclude = ["tests/**"]\n'
        'allow = ["bob@leakymail\\\\.com"]\n'
        'disable = ["ipv4"]\n'
        'fail_on = "high"\n'
        'watch = ["Project Chimera"]\n',
    )
    config = load_config(tmp_path)
    assert config.exclude == ("tests/**",)
    assert config.allow[0].search("bob@leakymail.com")
    assert config.disable == frozenset({"ipv4"})
    assert config.fail_on is Severity.HIGH
    assert config.watch == ("Project Chimera",)


@pytest.mark.parametrize(
    "body,fragment",
    [
        ("not toml [", ".looselips.toml"),
        ('[looselips]\nallow = ["("]\n', "bad allow regex"),
        ('[looselips]\nexclude = "tests"\n', "list of strings"),
        ('[looselips]\nfail_on = "sideways"\n', "severity"),
        ('[looselips]\ndisable = ["ipv4s"]\n', "unknown detector"),
        ('[looselips]\nwatch = [" "]\n', "at least 3"),
    ],
)
def test_bad_configs_fail_with_context(tmp_path, body, fragment):
    write_config(tmp_path, body)
    with pytest.raises(ConfigError, match=fragment):
        load_config(tmp_path)
