from pathlib import Path

from serverscout.remote_commands import REMOTE_COMMANDS, missing_commands, probe_script


def test_probe_prints_only_missing_names(fake_conn):
    conn = fake_conn({"command -v": "nft\ncrontab\n"})
    assert missing_commands(conn) == frozenset({"nft", "crontab"})
    assert "sshd" in conn.calls[0]
    assert "/usr/sbin" in probe_script()


def test_readme_lists_every_remote_command():
    readme = Path("README.md").read_text(encoding="utf-8")
    section = readme.split("## Programs on the server", 1)[1]
    for name, package, _why in REMOTE_COMMANDS:
        assert f"`{name}`" in section
        assert f"`{package}`" in section
