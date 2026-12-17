from .engine import run_scan


def scan(servers: list[dict], report: bool = True) -> dict:
    """
    Scan one or more servers for security vulnerabilities.

    Args:
        servers: list of dicts with keys:
                 host (required unless local), user (default: root),
                 key, password, port (default: 22),
                 accept_new (default: False),
                 local (default: False) — run commands on this machine, no SSH
        report:  print Rich report to stdout (default: True)

    Returns:
        dict keyed by host:port, or ``localhost`` for a local scan

    Example:
        from serverscout import scan

        results = scan([
            {"host": "1.2.3.4", "key": "~/.ssh/id_rsa"},
            {"host": "5.6.7.8", "password": "mypass"},
        ])
    """
    return run_scan(servers, report=report)
