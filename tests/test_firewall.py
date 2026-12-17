from serverscout.checks.firewall import Firewall

HEADER = "num  target     prot opt source               destination\n"
ALLOW_SSH = "1    ACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:22\n"
IPT = "iptables -L"
IP6 = "ip6tables -L"
NFT = "nft list"

IPT_POLICY_DROP = "Chain INPUT (policy DROP)\n" + HEADER + ALLOW_SSH
IPT_OPEN = "Chain INPUT (policy ACCEPT)\n" + HEADER
IPT_BLOCKS_ONE_IP = (
    "Chain INPUT (policy ACCEPT)\n"
    + HEADER
    + "1    DROP       all  --  203.0.113.7          0.0.0.0/0\n"
)
IPT_CATCH_ALL = (
    "Chain INPUT (policy ACCEPT)\n"
    + HEADER
    + ALLOW_SSH
    + "2    DROP       all  --  0.0.0.0/0            0.0.0.0/0\n"
)

NFT_POLICY_DROP = (
    "table inet filter {\n"
    "\tchain input {\n"
    "\t\ttype filter hook input priority filter; policy drop;\n"
    "\t\ttcp dport 22 accept\n"
    "\t}\n"
    "}\n"
)
NFT_OPEN = NFT_POLICY_DROP.replace("policy drop", "policy accept")
NFT_CATCH_ALL = NFT_OPEN.replace(
    "\t\ttcp dport 22 accept\n",
    "\t\ttcp dport { 22, 80 } accept\n\t\tcounter packets 0 bytes 0 drop\n",
)
NFT_NO_INPUT = (
    "table ip nat {\n"
    "\tchain postrouting {\n"
    "\t\ttype nat hook postrouting priority 100; policy accept;\n"
    "\t}\n"
    "}\n"
)


def fw(fake_conn, **responses):
    return Firewall(fake_conn(responses)).check()


def test_iptables_policy_drop_is_ok(fake_conn):
    findings = fw(fake_conn, **{IPT: IPT_POLICY_DROP})
    assert findings[0] == ("ok", "iptables INPUT policy is DROP")


def test_iptables_open_policy_is_warn(fake_conn):
    assert fw(fake_conn, **{IPT: IPT_OPEN})[0][0] == "warn"


def test_iptables_single_ip_block_is_not_enough(fake_conn):
    assert fw(fake_conn, **{IPT: IPT_BLOCKS_ONE_IP})[0][0] == "warn"


def test_iptables_catch_all_rule_is_ok(fake_conn):
    findings = fw(fake_conn, **{IPT: IPT_CATCH_ALL})
    assert findings[0] == ("ok", "iptables INPUT ends with a catch-all DROP/REJECT rule")


def test_iptables_garbage_does_not_crash(fake_conn):
    assert fw(fake_conn, **{IPT: "iptables: not found"})[0][0] == "warn"


def test_nft_policy_drop_is_ok(fake_conn):
    assert fw(fake_conn, **{NFT: NFT_POLICY_DROP})[0][0] == "ok"


def test_nft_open_policy_is_warn(fake_conn):
    assert fw(fake_conn, **{NFT: NFT_OPEN})[0][0] == "warn"


def test_nft_catch_all_rule_is_ok(fake_conn):
    assert fw(fake_conn, **{NFT: NFT_CATCH_ALL})[0][0] == "ok"


def test_nft_without_input_chain_is_warn(fake_conn):
    assert fw(fake_conn, **{NFT: NFT_NO_INPUT})[0][0] == "warn"


def test_nft_input_is_not_hidden_by_iptables(fake_conn):
    findings = fw(fake_conn, **{IPT: IPT_POLICY_DROP, NFT: NFT_OPEN})
    assert ("ok", "iptables INPUT policy is DROP") in findings
    assert (
        "warn",
        "nftables input chain policy is accept and there is no catch-all drop",
    ) in findings


def test_nat_only_nft_is_quiet_when_iptables_filters(fake_conn):
    findings = fw(fake_conn, **{IPT: IPT_POLICY_DROP, NFT: NFT_NO_INPUT})
    assert not any("nftables" in msg for _, msg in findings)


def test_ip6tables_open_policy_beside_closed_iptables(fake_conn):
    findings = fw(fake_conn, **{IPT: IPT_POLICY_DROP, IP6: IPT_OPEN})
    assert ("ok", "iptables INPUT policy is DROP") in findings
    assert any("ip6tables INPUT policy is ACCEPT" in msg for _, msg in findings)


def test_ip6tables_catch_all_without_opt_column(fake_conn):
    rules = (
        "Chain INPUT (policy ACCEPT)\n"
        "num  target     prot opt source               destination\n"
        "1    DROP       all      ::/0                 ::/0\n"
    )
    findings = fw(fake_conn, **{IP6: rules})
    assert findings[0] == ("ok", "ip6tables INPUT ends with a catch-all DROP/REJECT rule")


def test_missing_firewall_tools_are_not_reported_as_absent_rules(fake_conn):
    conn = fake_conn({"id -u": "0"})
    conn.missing_commands = {"iptables", "ip6tables", "nft", "systemctl"}
    findings = Firewall(conn).check()
    text = " ".join(msg for _, msg in findings)
    assert "iptables, ip6tables and nft are not installed" in text
    assert "systemctl is not installed" in text
    assert "No firewall detected" not in text
    assert "fail2ban is not running" not in text


def test_one_firewall_tool_is_enough(fake_conn):
    conn = fake_conn({IPT: IPT_POLICY_DROP})
    conn.missing_commands = {"nft", "ip6tables"}
    findings = Firewall(conn).check()
    assert ("ok", "iptables INPUT policy is DROP") in findings
    assert not any("not installed" in msg for _, msg in findings)


def test_root_without_any_firewall_is_critical(fake_conn):
    findings = fw(fake_conn, **{"id -u": "0"})
    assert findings[0][0] == "critical"


def test_non_root_does_not_report_missing_firewall(fake_conn):
    findings = fw(fake_conn, **{"id -u": "1000"})
    assert findings[0][0] == "warn"
    assert "need root" in findings[0][1]


def test_non_root_with_ufw_service_is_ok(fake_conn):
    findings = fw(fake_conn, **{"id -u": "1000", "is-active ufw": "active"})
    assert findings[0] == ("ok", "Firewall service active: ufw (rules need root to read)")


def test_fail2ban_status(fake_conn):
    findings = fw(fake_conn, **{IPT: IPT_POLICY_DROP, "is-active fail2ban": "active"})
    assert findings[-1] == ("ok", "fail2ban is active")
    findings = fw(fake_conn, **{IPT: IPT_POLICY_DROP})
    assert findings[-1] == ("warn", "fail2ban is not running")
