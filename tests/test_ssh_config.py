import pytest

from serverscout.checks.ssh_config import SSHConfig


def sshd(fake_conn, root_login, pw_auth="no"):
    return fake_conn(
        {
            "'^permitrootlogin '": f"permitrootlogin {root_login}",
            "'^passwordauthentication '": f"passwordauthentication {pw_auth}",
            "'^port '": "port 22",
        }
    )


@pytest.mark.parametrize(
    "value",
    ["no", "prohibit-password", "without-password", "forced-commands-only"],
)
def test_safe_root_login_values_are_ok(fake_conn, value):
    severity, msg = SSHConfig(sshd(fake_conn, value))._check_root_login()
    assert severity == "ok"
    assert value in msg


def test_root_login_with_password_is_critical(fake_conn):
    severity, _ = SSHConfig(sshd(fake_conn, "yes", "yes"))._check_root_login()
    assert severity == "critical"


def test_root_login_with_keys_only_is_warn(fake_conn):
    severity, msg = SSHConfig(sshd(fake_conn, "yes", "no"))._check_root_login()
    assert severity == "warn"
    assert "password auth is off" in msg


def test_root_login_missing_from_sshd_output(fake_conn):
    finding = SSHConfig(fake_conn({"'^port '": "port 22"}))._check_root_login()
    assert finding == ("warn", "Could not retrieve permitrootlogin")


def test_check_reports_root_login_once(fake_conn):
    findings = SSHConfig(sshd(fake_conn, "no")).check()
    assert sum("permitrootlogin" in msg for _, msg in findings) == 1
