import re

INPUT_POLICY = re.compile(r"^Chain INPUT \(policy (\w+)")
NFT_INPUT_HOOK = re.compile(r"hook\s+input\b[^;]*;\s*policy\s+(\w+)")
NFT_COUNTER = re.compile(r"counter(\s+packets\s+\d+\s+bytes\s+\d+)?")
FIREWALL_SERVICES = ("ufw", "firewalld", "nftables")


def check_iptables(output: str):
    lines = output.splitlines()
    start = next((i for i, line in enumerate(lines) if INPUT_POLICY.match(line)), None)
    if start is None:
        return ("warn", "Could not parse iptables INPUT chain")

    policy = INPUT_POLICY.match(lines[start]).group(1)
    if policy in ("DROP", "REJECT"):
        return ("ok", f"iptables INPUT policy is {policy}")

    # rows: num target prot opt source destination (header line skipped)
    rules = [line.split() for line in lines[start + 2 :] if line.strip()]
    if rules:
        last = rules[-1]
        catch_all = (
            len(last) == 6
            and last[1] in ("DROP", "REJECT")
            and last[2] == "all"
            and last[4] == last[5] == "0.0.0.0/0"
        )
        if catch_all:
            return ("ok", "iptables INPUT ends with a catch-all DROP/REJECT rule")
    return ("warn", f"iptables INPUT policy is {policy} and there is no catch-all DROP/REJECT rule")


def _chain_body(ruleset: str, hook_pos: int) -> str:
    start = ruleset.rfind("{", 0, hook_pos)
    depth = 0
    for i in range(start, len(ruleset)):
        if ruleset[i] == "{":
            depth += 1
        elif ruleset[i] == "}":
            depth -= 1
            if depth == 0:
                return ruleset[start + 1 : i]
    return ruleset[start + 1 :]


def _nft_ends_with_catch_all(body: str) -> bool:
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if not lines:
        return False
    last = NFT_COUNTER.sub("", lines[-1]).strip()
    return last == "drop" or last.startswith("reject")


def check_nft(ruleset: str):
    hooks = list(NFT_INPUT_HOOK.finditer(ruleset))
    if not hooks:
        return ("warn", "nftables has no input filtering chain")

    for hook in hooks:
        if hook.group(1) in ("drop", "reject"):
            continue
        if not _nft_ends_with_catch_all(_chain_body(ruleset, hook.start())):
            return (
                "warn",
                f"nftables input chain policy is {hook.group(1)} and there is no catch-all drop",
            )
    return ("ok", "nftables input chain drops traffic by default")


class Firewall:
    def __init__(self, conn):
        self.conn = conn

    def _rules_unreadable(self):
        if self.conn.run("id -u") == "0":
            return ("critical", "No firewall detected (neither iptables nor nftables)")

        active = [
            name
            for name in FIREWALL_SERVICES
            if self.conn.run(f"systemctl is-active {name} 2>/dev/null") == "active"
        ]
        if active:
            return ("ok", f"Firewall service active: {', '.join(active)} (rules need root to read)")
        return ("warn", "Firewall rules need root to read, no ufw/firewalld/nftables service found")

    def check(self):
        iptables = self.conn.run("iptables -L INPUT -n --line-numbers 2>/dev/null")
        nft = self.conn.run("nft list ruleset 2>/dev/null")

        if iptables:
            findings = [check_iptables(iptables)]
        elif nft:
            findings = [check_nft(nft)]
        else:
            findings = [self._rules_unreadable()]

        fail2ban = self.conn.run("systemctl is-active fail2ban 2>/dev/null")
        if fail2ban != "active":
            findings.append(("warn", "fail2ban is not running"))
        else:
            findings.append(("ok", "fail2ban is active"))

        return findings
