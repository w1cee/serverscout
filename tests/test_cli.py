from click.testing import CliRunner

from serverscout.cli import scan


def test_help():
    result = CliRunner().invoke(scan, ["--help"])
    assert result.exit_code == 0
    assert "--host" in result.output
