import shlex

from ..remote_commands import absent
from .ports import parse_listener

# Remote service ports that show up in commodity backdoors. The peer port is
# what makes the connection outgoing; a local listener on the same number is not.
SUSPICIOUS_PEER_PORTS = {9999, 4444, 1337, 31337}


def peer_port(line: str) -> int | None:
    """Return the peer port from one ``ss`` row, or None if it cannot be read.

    ``ss`` prints the local address and then the peer address. Both look like
    ``host:port``. The peer is the second of those, with or without a leading
    Netid column (``tcp ESTAB ...`` versus ``ESTAB ...``).
    """
    ports = []
    for token in line.split():
        parsed = parse_listener(token)
        if parsed is not None:
            ports.append(parsed[1])
    if len(ports) < 2:
        return None
    return ports[1]


class Persistence:
    def __init__(self, conn):
        self.conn = conn

    def check(self):
        findings = []

        # check /tmp and /var/tmp for executable files
        if absent(self.conn, "find"):
            findings.append(("warn", "find is not installed; executables in /tmp were not checked"))
        else:
            tmp_exec = self.conn.run("find /tmp /var/tmp -type f -executable 2>/dev/null")
            if tmp_exec:
                for f in tmp_exec.splitlines():
                    findings.append(("critical", f"Executable file in /tmp: {f}"))
            else:
                findings.append(("ok", "No executable files found in /tmp"))

        # check crontab for all users with login shells
        if absent(self.conn, "getent") or absent(self.conn, "awk"):
            findings.append(("warn", "getent or awk is not installed; crontabs were not checked"))
        elif absent(self.conn, "crontab"):
            findings.append(("warn", "crontab is not installed; crontabs were not checked"))
        else:
            users = self.conn.run("getent passwd | awk -F: '$7 !~ /nologin|false/ {print $1}'")
            for user in users.splitlines():
                cron = self.conn.run(f"crontab -u {shlex.quote(user)} -l 2>/dev/null")
                if cron and "no crontab" not in cron:
                    for line in cron.splitlines():
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        findings.append(("warn", f"Crontab entry for {user}: {line}"))

        # check for suspicious systemd user services under postgres
        if absent(self.conn, "ls"):
            findings.append(
                ("warn", "ls is not installed; postgres user services were not checked")
            )
        else:
            pg_systemd = self.conn.run("ls /var/lib/postgresql/.config/systemd/user/ 2>/dev/null")
            if pg_systemd:
                findings.append(
                    ("critical", f"Systemd user services found under postgres: {pg_systemd}")
                )
            else:
                findings.append(("ok", "No systemd user services found under postgres"))

        # check .bashrc files for suspicious entries
        for user_home in ["/root", "/var/lib/postgresql"]:
            bashrc = self.conn.run(f"cat {user_home}/.bashrc 2>/dev/null")
            suspicious = [
                line
                for line in bashrc.splitlines()
                if any(x in line for x in ["curl", "wget", "bash -i", "/tmp", "nc ", "ncat"])
            ]
            if suspicious:
                findings.append(
                    ("critical", f"Suspicious entry in {user_home}/.bashrc: {suspicious[0]}")
                )

        # check for known malware process names
        malware_names = ["reflect_client", "reflect_restart", "kinsing", "kdevtmpfsi", "xmrig"]
        if absent(self.conn, "ps"):
            findings.append(("warn", "ps is not installed; process names were not checked"))
        else:
            procs = self.conn.run("ps aux")
            for name in malware_names:
                if name in procs:
                    findings.append(("critical", f"Suspicious process detected: {name}"))

        # -n keeps the port numeric. -p is omitted: the process column is not
        # needed and it hides rows from a non-root scan.
        if absent(self.conn, "ss"):
            findings.append(("warn", "ss is not installed; outgoing connections were not checked"))
        else:
            established = self.conn.run("ss -tn state established 2>/dev/null")
            for line in established.splitlines():
                port = peer_port(line)
                if port in SUSPICIOUS_PEER_PORTS:
                    findings.append(
                        (
                            "critical",
                            f"Suspicious outgoing connection to port {port}: {line.strip()}",
                        )
                    )

        return findings
