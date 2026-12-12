ROOT_LOGIN_KEY_ONLY = {"prohibit-password", "without-password"}


class SSHConfig:
    def __init__(self, conn):
        self.conn = conn

    def _get(self, key: str) -> str:
        return self.conn.run(f"sshd -T 2>/dev/null | grep -i '^{key} '").split()[-1].lower()

    def _check_root_login(self):
        try:
            val = self._get("permitrootlogin")
        except IndexError:
            return ("warn", "Could not retrieve permitrootlogin")

        if val == "no":
            return ("ok", "Root login is disabled (permitrootlogin = no)")
        if val in ROOT_LOGIN_KEY_ONLY:
            return ("ok", f"Root login is key-only (permitrootlogin = {val})")
        if val == "forced-commands-only":
            return (
                "ok",
                "Root login is limited to forced commands (permitrootlogin = forced-commands-only)",
            )
        if val != "yes":
            return ("warn", f"Unexpected permitrootlogin value: {val}")

        try:
            pw_auth = self._get("passwordauthentication")
        except IndexError:
            pw_auth = "unknown"

        if pw_auth == "no":
            return ("warn", "Root login is allowed, password auth is off (permitrootlogin = yes)")
        return ("critical", "Root login with password is allowed (permitrootlogin = yes)")

    def check(self):
        findings = [self._check_root_login()]

        checks = {
            "passwordauthentication": ("no", "warn", "Password authentication is enabled"),
            "permitemptypasswords": ("no", "critical", "Empty passwords are permitted"),
            "x11forwarding": ("no", "warn", "X11 forwarding is enabled"),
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
