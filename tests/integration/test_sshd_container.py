import json

import pytest
from click.testing import CliRunner

from serverscout import run_scan
from serverscout.cli import scan

pytestmark = pytest.mark.integration

ROOT_LOGIN = ("critical", "Root login with password is allowed (permitrootlogin = yes)")
EVIL_FILE = ("critical", "Executable file in /tmp: /tmp/evil.sh")


def _key(sshd: dict) -> str:
    return f"{sshd['host']}:{sshd['port']}"


def test_scan_finds_planted_issues(sshd, known_hosts):
    outcome = run_scan([{**sshd, "accept_new": True}], report=False)[_key(sshd)]
    assert outcome["status"] == "ok"
    assert ROOT_LOGIN in outcome["results"]["ssh_config"]
    assert EVIL_FILE in outcome["results"]["persistence"]


def test_unknown_host_key_is_rejected_by_default(sshd, known_hosts):
    outcome = run_scan([sshd], report=False)[_key(sshd)]
    assert outcome["status"] == "error"
    assert not known_hosts.exists()


def test_cli_json_and_exit_code(sshd, known_hosts):
    args = ["--host", sshd["host"], "--port", str(sshd["port"]), "--key", sshd["key"]]
    result = CliRunner().invoke(scan, [*args, "--accept-new", "--json"])
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data[_key(sshd)]["status"] == "ok"


def test_cli_inventory(sshd, known_hosts, tmp_path):
    inventory = tmp_path / "hosts.toml"
    inventory.write_text(
        f"""
[defaults]
key = "{sshd["key"].replace(chr(92), "/")}"
accept_new = true

[[hosts]]
host = "{sshd["host"]}"
port = {sshd["port"]}
groups = ["lab"]
""",
        encoding="utf-8",
    )
    result = CliRunner().invoke(scan, ["--inventory", str(inventory), "--group", "lab", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)[_key(sshd)]["status"] == "ok"
