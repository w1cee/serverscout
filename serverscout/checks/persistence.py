class Persistence:
    def __init__(self, conn):
        self.conn = conn

    def check(self):
        findings = []

        # check /tmp and /var/tmp for executable files
        tmp_exec = self.conn.run("find /tmp /var/tmp -type f -executable 2>/dev/null")
        if tmp_exec:
            for f in tmp_exec.splitlines():
                findings.append(("critical", f"Executable file in /tmp: {f}"))
        else:
            findings.append(("ok", "No executable files found in /tmp"))

        # check crontab for all users with login shells
        users = self.conn.run("getent passwd | awk -F: '$7 !~ /nologin|false/ {print $1}'")
        for user in users.splitlines():
            cron = self.conn.run(f"crontab -u {user} -l 2>/dev/null")
            if cron and "no crontab" not in cron:
                for line in cron.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    findings.append(("warn", f"Crontab entry for {user}: {line}"))

        # check for suspicious systemd user services under postgres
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
        procs = self.conn.run("ps aux")
        for name in malware_names:
            if name in procs:
                findings.append(("critical", f"Suspicious process detected: {name}"))

        # check for outgoing connections on known malware ports
        suspicious_conns = self.conn.run(
            "ss -tnp state established 2>/dev/null | awk 'NR>1 {print $4, $5}'"
        )
        for line in suspicious_conns.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                dst = parts[1]
                try:
                    dst_port = int(dst.rsplit(":", 1)[-1])
                except ValueError:
                    continue
                if dst_port in (9999, 4444, 1337, 31337):
                    findings.append(("critical", f"Suspicious outgoing connection: {line}"))

        return findings
