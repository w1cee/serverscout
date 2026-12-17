import re

from ..remote_commands import absent

INPUT_POLICY = re.compile(r"^Chain INPUT \(policy (\w+)")
NFT_INPUT_HOOK = re.compile(r"hook\s+input\b[^;]*;\s*policy\s+(\w+)")
NFT_COUNTER = re.compile(r"counter(\s+packets\s+\d+\s+bytes\s+\d+)?")
FIREWALL_SERVICES = ("ufw", "firewalld", "nftables")
WILDCARD_ADDRS = {"0.0.0.0/0", "::/0"}
NO_INPUT_CHAIN = "nftables has no input filtering chain"


def _is_catch_all(fields: list[str]) -> bool:
    """True for a final DROP/REJECT of every address.

    ``iptables -L -n --line-numbers`` is ``num target prot opt source dest``.
    ``ip6tables`` often leaves ``opt`` blank, so the address pair shifts left,
    and the wildcard is ``::/0``.
    """
    if len(fields) < 5 or fields[1] not in ("DROP", "REJECT") or fields[2] != "all":
        return False
    if fields[3] == "--" and len(fields) >= 6:
        source, dest = fields[4], fields[5]
    else:
        source, dest = fields[3], fields[4]
    return source in WILDCARD_ADDRS and dest in WILDCARD_ADDRS


def check_iptables(output: str, backend: str = "iptables"):
    lines = output.splitlines()
    start = next((i for i, line in enumerate(lines) if INPUT_POLICY.match(line)), None)
    if start is None:
        return ("warn", f"Could not parse {backend} INPUT chain")

    policy = INPUT_POLICY.match(lines[start]).group(1)
    if policy in ("DROP", "REJECT"):
        return ("ok", f"{backend} INPUT policy is {policy}")

    # rows: num target prot opt source destination (header line skipped)
    rules = [line.split() for line in lines[start + 2 :] if line.strip()]
    if rules and _is_catch_all(rules[-1]):
        return ("ok", f"{backend} INPUT ends with a catch-all DROP/REJECT rule")
    return (
        "warn",
        f"{backend} INPUT policy is {policy} and there is no catch-all DROP/REJECT rule",
    )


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
        return ("warn", NO_INPUT_CHAIN)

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
        if absent(self.conn, "id"):
            return ("warn", "id is not installed; firewall rules were not checked")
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
        findings = []
        saw_tool = False
        if not absent(self.conn, "iptables"):
            saw_tool = True
            iptables = self.conn.run("iptables -L INPUT -n --line-numbers 2>/dev/null")
            if iptables:
                findings.append(check_iptables(iptables))
        if not absent(self.conn, "ip6tables"):
            saw_tool = True
            ip6tables = self.conn.run("ip6tables -L INPUT -n --line-numbers 2>/dev/null")
            if ip6tables:
                findings.append(check_iptables(ip6tables, "ip6tables"))
        if not absent(self.conn, "nft"):
            saw_tool = True
            nft = self.conn.run("nft list ruleset 2>/dev/null")
            if nft:
                nft_finding = check_nft(nft)
                # A ruleset with no filter hook is not a second warning when
                # iptables or ip6tables already described a filter. A real input
                # hook is always reported, even if iptables returned IPv4 rules.
                if nft_finding[1] != NO_INPUT_CHAIN or not findings:
                    findings.append(nft_finding)
        if not findings:
            if saw_tool:
                findings.append(self._rules_unreadable())
            else:
                findings.append(
                    (
                        "warn",
                        "iptables, ip6tables and nft are not installed; "
                        "firewall rules were not checked",
                    )
                )

        if absent(self.conn, "systemctl"):
            findings.append(("warn", "systemctl is not installed; fail2ban was not checked"))
        else:
            fail2ban = self.conn.run("systemctl is-active fail2ban 2>/dev/null")
            if fail2ban != "active":
                findings.append(("warn", "fail2ban is not running"))
            else:
                findings.append(("ok", "fail2ban is active"))

        return findings
