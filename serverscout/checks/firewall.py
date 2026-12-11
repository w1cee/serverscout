class Firewall:
    def __init__(self, conn):
        self.conn = conn

    def check(self):
        findings = []

        iptables = self.conn.run("iptables -L INPUT -n --line-numbers 2>/dev/null")
        nft = self.conn.run("nft list ruleset 2>/dev/null")

        if not iptables and not nft:
            findings.append(("critical", "No firewall detected (neither iptables nor nftables)"))
            return findings

        if iptables:
            if "ACCEPT" in iptables and "DROP" not in iptables and "REJECT" not in iptables:
                findings.append(
                    ("warn", "iptables accepts all traffic, no DROP/REJECT rules found")
                )
            else:
                findings.append(("ok", "iptables is active with restrictive rules"))

        if nft and not iptables:
            findings.append(("ok", "nftables is active"))

        fail2ban = self.conn.run("systemctl is-active fail2ban 2>/dev/null")
        if fail2ban != "active":
            findings.append(("warn", "fail2ban is not running"))
        else:
            findings.append(("ok", "fail2ban is active"))

        return findings
