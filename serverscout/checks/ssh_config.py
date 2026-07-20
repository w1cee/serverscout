class SSHConfig:
    def __init__(self, conn):
        self.conn = conn

    def _get(self, key: str) -> str:
        return self.conn.run(f"sshd -T 2>/dev/null | grep -i '^{key} '").split()[-1].lower()

    def check(self):
        findings = []

        checks = {
            "permitrootlogin":        ("prohibit-password", "warn",     "Root login allowed via password"),
            "passwordauthentication": ("no",                "warn",     "Password authentication is enabled"),
            "permitemptypasswords":   ("no",                "critical", "Empty passwords are permitted"),
            "x11forwarding":          ("no",                "warn",     "X11 forwarding is enabled"),
        }

        for key, (safe_val, severity, msg) in checks.items():
            try:
                val = self._get(key)
                if val != safe_val:
                    findings.append((severity, f"{msg} ({key} = {val})"))
                else:
                    findings.append(("ok", f"{key} = {val}"))
            except (IndexError, Exception):
                findings.append(("warn", f"Could not retrieve {key}"))

        port = self.conn.run("sshd -T 2>/dev/null | grep -i '^port '").split()[-1]
        if port == "22":
            findings.append(("warn", "SSH is running on default port 22"))
        else:
            findings.append(("ok", f"SSH is running on non-default port {port}"))

        return findings
