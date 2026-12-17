from serverscout.checks.persistence import Persistence, peer_port

SS = "ss -tn state established"


def test_crontab_user_is_quoted(fake_conn):
    conn = fake_conn({"getent passwd": "bob; rm -rf /\n"})
    Persistence(conn).check()
    cron_calls = [c for c in conn.calls if c.startswith("crontab")]
    assert cron_calls == ["crontab -u 'bob; rm -rf /' -l 2>/dev/null"]


def test_peer_port_is_the_second_address():
    assert peer_port("tcp ESTAB 0 0 10.0.0.8:4444 203.0.113.5:51514") == 51514
    assert peer_port("tcp ESTAB 0 0 10.0.0.8:49821 203.0.113.5:4444") == 4444
    assert peer_port("ESTAB 0 0 [::1]:1 [2001:db8::5]:9999") == 9999
    assert peer_port("Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port") is None


def test_outgoing_peer_port_is_critical(fake_conn):
    ss = (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
        "tcp   ESTAB 0      0      10.0.0.8:49821     203.0.113.5:4444\n"
    )
    findings = Persistence(fake_conn({SS: ss})).check()
    assert any(
        sev == "critical" and "outgoing connection to port 4444" in msg for sev, msg in findings
    )


def test_missing_tools_are_not_a_clean_result(fake_conn):
    conn = fake_conn()
    conn.missing_commands = {"find", "getent", "ps", "ss", "ls", "crontab"}
    findings = Persistence(conn).check()
    text = " ".join(msg for _, msg in findings)
    assert "find is not installed" in text
    assert "getent or awk is not installed" in text
    assert "ps is not installed" in text
    assert "ss is not installed" in text
    assert "ls is not installed" in text
    assert "No executable files" not in text
    assert "No systemd user services" not in text


def test_local_listener_port_is_not_an_outgoing_connection(fake_conn):
    ss = (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
        "tcp   ESTAB 0      0      10.0.0.8:4444      203.0.113.5:51514\n"
    )
    findings = Persistence(fake_conn({SS: ss})).check()
    assert not any("4444" in msg or "outgoing" in msg for _, msg in findings)
