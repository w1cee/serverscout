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


def ss_listen(*addrs, proto="tcp"):
    header = "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
    rows = [f"{proto}   LISTEN 0      128    {a}      *:*\n" for a in addrs]
    return header + "".join(rows)


@pytest.mark.parametrize("addr", ["[::]:5432", ":::5432", "*:5432", "0.0.0.0:5432"])
def test_wildcard_listeners_are_exposed(fake_conn, addr):
    findings = Ports(fake_conn({"ss -tlnpu": ss_listen(addr)})).check_vulnerable_ports()
    assert ("critical", "TCP 5432 (PostgreSQL) is exposed to the internet") in findings


@pytest.mark.parametrize(
    "addr",
    [
        "[::1]:5432",
        "127.0.0.1:5432",
        "10.0.0.5:5432",
        "172.16.5.5:5432",
        "192.168.1.9:5432",
        "[fd00::1]:5432",
        "[fe80::1]:5432",
    ],
)
def test_specific_addresses_are_not_exposed(fake_conn, addr):
    findings = Ports(fake_conn({"ss -tlnpu": ss_listen(addr)})).check_vulnerable_ports()
    assert findings == [("ok", "No dangerous open ports detected")]


def test_ipv4_and_ipv6_listener_reported_once(fake_conn):
    ss = ss_listen("0.0.0.0:5432", "[::]:5432")
    findings = Ports(fake_conn({"ss -tlnpu": ss})).check_vulnerable_ports()
    assert len(findings) == 1


def test_ipv6_udp_listener(fake_conn):
    ss = ss_listen("[::]:111", proto="udp")
    findings = Ports(fake_conn({"ss -tlnpu": ss})).check_vulnerable_ports()
    assert ("critical", "UDP 111 (RPC) is exposed to the internet") in findings


@pytest.mark.parametrize("addr", ["1.2.3.4:5432", "[2001:4860:4860::8888]:5432"])
def test_public_address_is_exposed(fake_conn, addr):
    findings = Ports(fake_conn({"ss -tlnpu": ss_listen(addr)})).check_vulnerable_ports()
    assert ("critical", "TCP 5432 (PostgreSQL) is exposed to the internet") in findings


def test_missing_ss_is_not_a_clean_result(fake_conn):
    conn = fake_conn()
    conn.missing_commands = {"ss"}
    findings = Ports(conn).check_vulnerable_ports()
    assert findings == [("warn", "ss is not installed; open ports were not checked")]


def test_malformed_address_does_not_crash(fake_conn):
    ss = ss_listen("garbage", "*:*", "0.0.0.0:5432")
    findings = Ports(fake_conn({"ss -tlnpu": ss})).check_vulnerable_ports()
    assert ("critical", "TCP 5432 (PostgreSQL) is exposed to the internet") in findings
