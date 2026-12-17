"""Commands serverscout runs on the scanned server.

The README section "Programs on the server" lists the same commands.
Firewall tools are alternatives: one of iptables, ip6tables, or nft is enough.
"""

REMOTE_COMMANDS: tuple[tuple[str, str, str], ...] = (
    ("ss", "iproute2", "listening ports and outgoing connections"),
    ("iptables", "iptables", "IPv4 firewall"),
    ("ip6tables", "iptables", "IPv6 firewall"),
    ("nft", "nftables", "nftables ruleset"),
    ("systemctl", "systemd", "fail2ban, ufw, firewalld, and nftables service state"),
    ("sshd", "openssh-server", "effective SSH configuration"),
    ("find", "findutils", "executables in /tmp and /var/tmp"),
    ("ps", "procps", "known malware process names"),
    ("getent", "libc-bin", "accounts for the crontab check"),
    ("awk", "mawk", "account filter"),
    ("crontab", "cron", "per-user crontabs"),
    ("id", "coreutils", "whether the scan is running as root"),
    ("cat", "coreutils", "sshd_config and shell startup files"),
    ("ls", "coreutils", "postgres user systemd units"),
)


def probe_script() -> str:
    """Shell snippet that prints the names of commands that are not installed.

    ``sshd`` and the firewall tools live in sbin, which a non-login SSH
    session often leaves off ``PATH``.
    """
    names = " ".join(name for name, _package, _why in REMOTE_COMMANDS)
    return (
        "PATH=$PATH:/usr/sbin:/usr/local/sbin:/sbin; "
        f"for c in {names}; do "
        'command -v "$c" >/dev/null || printf \'%s\\n\' "$c"; '
        "done"
    )


def missing_commands(conn) -> frozenset[str]:
    """Return command names from :data:`REMOTE_COMMANDS` that the server lacks."""
    out = conn.run(probe_script())
    return frozenset(line.strip() for line in out.splitlines() if line.strip())


def absent(conn, name: str) -> bool:
    """True when this scan already learned that ``name`` is not installed."""
    return name in getattr(conn, "missing_commands", ())
