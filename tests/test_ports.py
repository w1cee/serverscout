from serverscout.checks.ports import Ports

SS_OUTPUT = """\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
tcp   LISTEN 0      244          0.0.0.0:5432      0.0.0.0:*
tcp   LISTEN 0      511        127.0.0.1:6379      0.0.0.0:*
"""


def test_exposed_postgres_is_critical(fake_conn):
    findings = Ports(fake_conn({"ss -tlnpu": SS_OUTPUT})).check_vulnerable_ports()
    assert ("critical", "TCP 5432 (PostgreSQL) is exposed to the internet") in findings


def test_localhost_only_is_ignored(fake_conn):
    findings = Ports(fake_conn({"ss -tlnpu": SS_OUTPUT})).check_vulnerable_ports()
    assert not any("6379" in msg for _, msg in findings)


def test_nothing_listening(fake_conn):
    findings = Ports(fake_conn({"ss -tlnpu": ""})).check_vulnerable_ports()
    assert findings == [("ok", "No dangerous open ports detected")]
