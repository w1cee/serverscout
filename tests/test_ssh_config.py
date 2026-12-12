import pytest

from serverscout.checks.ssh_config import SSHConfig, parse_config

MAIN = "cat /etc/ssh/sshd_config 2>"
INCLUDES = "cat /etc/ssh/sshd_config.d/*.conf"


def sshd_t(root_login, pw_auth="no", port="22"):
    return (
        f"permitrootlogin {root_login}\n"
        f"passwordauthentication {pw_auth}\n"
        "permitemptypasswords no\n"
        "x11forwarding no\n"
        f"port {port}\n"
    )


def root_login(root_value, pw_auth="no"):
    return SSHConfig(None)._check_root_login(parse_config(sshd_t(root_value, pw_auth)))


@pytest.mark.parametrize(
    "value",
    ["no", "prohibit-password", "without-password", "forced-commands-only"],
)
def test_safe_root_login_values_are_ok(value):
    severity, msg = root_login(value)
    assert severity == "ok"
    assert value in msg


def test_root_login_with_password_is_critical():
    assert root_login("yes", "yes")[0] == "critical"


def test_root_login_with_keys_only_is_warn():
    severity, msg = root_login("yes", "no")
    assert severity == "warn"
    assert "password auth is off" in msg


def test_root_login_missing_is_warn():
    finding = SSHConfig(None)._check_root_login({})
    assert finding == ("warn", "Could not retrieve permitrootlogin")


def test_uses_sshd_t_when_available(fake_conn):
    conn = fake_conn({"sshd -T": sshd_t("no", port="2222")})
    findings = SSHConfig(conn).check()
    assert ("ok", "Root login is disabled (permitrootlogin = no)") in findings
    assert ("ok", "SSH is running on non-default port 2222") in findings
    assert not any("cat /etc/ssh" in call for call in conn.calls)


def test_falls_back_to_config_file_without_root(fake_conn):
    config = "PermitRootLogin no\nPasswordAuthentication no\nPort 2222\n"
    findings = SSHConfig(fake_conn({MAIN: config})).check()
    assert findings[0][0] == "ok"
    assert "parsed /etc/ssh/sshd_config" in findings[0][1]
    assert ("ok", "Root login is disabled (permitrootlogin = no)") in findings
    assert ("ok", "SSH is running on non-default port 2222") in findings


def test_file_defaults_apply_for_missing_keys(fake_conn):
    findings = SSHConfig(fake_conn({MAIN: "# nothing set\n"})).check()
    assert ("ok", "Root login is key-only (permitrootlogin = prohibit-password)") in findings
    assert any(sev == "warn" and "passwordauthentication = yes" in msg for sev, msg in findings)
    assert ("warn", "SSH is running on default port 22") in findings


def test_first_value_wins_in_file(fake_conn):
    config = "PermitRootLogin no\nPermitRootLogin yes\n"
    findings = SSHConfig(fake_conn({MAIN: config})).check()
    assert ("ok", "Root login is disabled (permitrootlogin = no)") in findings


def test_include_is_expanded_in_place(fake_conn):
    main = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
    conn = fake_conn({MAIN: main, INCLUDES: "PermitRootLogin no\n"})
    findings = SSHConfig(conn).check()
    assert ("ok", "Root login is disabled (permitrootlogin = no)") in findings


def test_match_blocks_are_ignored(fake_conn):
    config = "PermitRootLogin no\nMatch User bob\n  PermitRootLogin yes\n"
    findings = SSHConfig(fake_conn({MAIN: config})).check()
    assert ("ok", "Root login is disabled (permitrootlogin = no)") in findings


def test_unsafe_include_is_not_executed(fake_conn):
    conn = fake_conn({MAIN: "Include /etc/ssh/x;touch\nPermitRootLogin no\n"})
    SSHConfig(conn).check()
    assert not any("touch" in call for call in conn.calls)


def test_unreadable_config_is_one_warning(fake_conn):
    findings = SSHConfig(fake_conn()).check()
    assert len(findings) == 1
    assert findings[0][0] == "warn"
    assert "Could not read sshd config" in findings[0][1]
