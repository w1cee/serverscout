import pytest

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


CLICKHOUSE_PORTS = {
    8123: "ClickHouse HTTP",
    8443: "ClickHouse HTTPS",
    9000: "ClickHouse native",
    9004: "ClickHouse MySQL protocol",
    9005: "ClickHouse PostgreSQL protocol",
    9009: "ClickHouse interserver HTTP",
    9440: "ClickHouse native TLS",
}


@pytest.mark.parametrize(("port", "name"), CLICKHOUSE_PORTS.items())
def test_exposed_clickhouse_ports_are_critical(fake_conn, port, name):
    ss = f"""\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096         0.0.0.0:{port}      0.0.0.0:*
"""
    findings = Ports(fake_conn({"ss -tlnpu": ss})).check_vulnerable_ports()
    assert ("critical", f"TCP {port} ({name}) is exposed to the internet") in findings
