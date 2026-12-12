import re

SSHD_T = "PATH=$PATH:/usr/sbin:/usr/local/sbin sshd -T 2>/dev/null"
SSHD_DIR = "/etc/ssh"
SSHD_CONFIG = f"{SSHD_DIR}/sshd_config"
SAFE_INCLUDE = re.compile(r"^[\w./*?\[\]-]+$")
MAX_INCLUDE_DEPTH = 5

# OpenSSH defaults, used only when parsing the config file
DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "x11forwarding": "no",
    "port": "22",
}

ROOT_LOGIN_KEY_ONLY = {"prohibit-password", "without-password"}

CHECKS = {
    "passwordauthentication": ("no", "warn", "Password authentication is enabled"),
    "permitemptypasswords": ("no", "critical", "Empty passwords are permitted"),
    "x11forwarding": ("no", "warn", "X11 forwarding is enabled"),
}


def parse_config(text: str) -> dict[str, list[str]]:
    """Parse 'key value' lines (sshd -T output or sshd_config) into key -> values."""
    config: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[\s=]+", line, maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            continue
        value = parts[1].split()[0].strip('"').lower()
        config.setdefault(parts[0].lower(), []).append(value)
    return config


class SSHConfig:
    def __init__(self, conn):
        self.conn = conn

    def _cat(self, pattern: str) -> str:
        pattern = pattern.strip('"')
        if not pattern.startswith("/"):
            pattern = f"{SSHD_DIR}/{pattern}"
        # the pattern comes from the scanned server, never pass it to the shell unchecked
        if not SAFE_INCLUDE.match(pattern):
            return ""
        return self.conn.run(f"cat {pattern} 2>/dev/null")

    def _expand_includes(self, text: str, depth: int = 0) -> str:
        out = []
        for line in text.splitlines():
            parts = line.split(None, 1)
            keyword = parts[0].lower() if parts else ""
            if keyword == "match":
                # conditional block, runs to the end of this file; not a global setting
                break
            if keyword == "include" and len(parts) == 2 and depth < MAX_INCLUDE_DEPTH:
                for pattern in parts[1].split():
                    out.append(self._expand_includes(self._cat(pattern), depth + 1))
            else:
                out.append(line)
        return "\n".join(out)

    def load(self):
        """Return (config, source) where source is 'sshd' or 'file', or None."""
        config = parse_config(self.conn.run(SSHD_T))
        if config.get("permitrootlogin"):
            return config, "sshd"

        text = self.conn.run(f"cat {SSHD_CONFIG} 2>/dev/null")
        if not text:
            return None
        config = parse_config(self._expand_includes(text))
        for key, value in DEFAULTS.items():
            config.setdefault(key, [value])
        return config, "file"

    @staticmethod
    def _value(config: dict, key: str) -> str | None:
        values = config.get(key)
        return values[0] if values else None

    def _check_root_login(self, config: dict):
        val = self._value(config, "permitrootlogin")
        if val is None:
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

        if self._value(config, "passwordauthentication") == "no":
            return ("warn", "Root login is allowed, password auth is off (permitrootlogin = yes)")
        return ("critical", "Root login with password is allowed (permitrootlogin = yes)")

    def check(self):
        loaded = self.load()
        if loaded is None:
            return [
                (
                    "warn",
                    "Could not read sshd config (sshd -T needs root and "
                    f"{SSHD_CONFIG} is not readable)",
                )
            ]

        config, source = loaded
        findings = []
        if source == "file":
            findings.append(
                ("ok", f"sshd -T needs root, parsed {SSHD_CONFIG} instead (Match blocks ignored)")
            )

        findings.append(self._check_root_login(config))

        for key, (safe_val, severity, msg) in CHECKS.items():
            val = self._value(config, key)
            if val is None:
                findings.append(("warn", f"Could not retrieve {key}"))
            elif val != safe_val:
                findings.append((severity, f"{msg} ({key} = {val})"))
            else:
                findings.append(("ok", f"{key} = {val}"))

        ports = config.get("port", [])
        if not ports:
            findings.append(("warn", "Could not retrieve port"))
        elif "22" in ports:
            findings.append(("warn", "SSH is running on default port 22"))
        else:
            findings.append(("ok", f"SSH is running on non-default port {', '.join(ports)}"))

        return findings
