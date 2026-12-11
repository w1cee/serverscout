from rich.progress import Progress, SpinnerColumn, TextColumn

from .checks.firewall import Firewall
from .checks.persistence import Persistence
from .checks.ports import Ports
from .checks.ssh_config import SSHConfig
from .connector import Connector
from .reporter import Reporter


def scan(servers: list[dict], report: bool = True) -> dict:
    """
    Scan one or more servers for security vulnerabilities.

    Args:
        servers: list of dicts with keys:
                 host (required), user (default: root),
                 key, password, port (default: 22)
        report:  print Rich report to stdout (default: True)

    Returns:
        dict keyed by host with scan results per section

    Example:
        from serverscout import scan

        results = scan([
            {"host": "1.2.3.4", "key": "~/.ssh/id_rsa"},
            {"host": "5.6.7.8", "password": "mypass"},
        ])
    """
    all_results = {}

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        for server in servers:
            host = server["host"]
            task = progress.add_task(f"Connecting to {host}...", total=4)

            conn_args = {
                "host": host,
                "user": server.get("user", "root"),
                "key_path": server.get("key"),
                "password": server.get("password"),
                "port": server.get("port", 22),
                "accept_new": server.get("accept_new", False),
            }
            try:
                with Connector(**conn_args) as conn:
                    progress.update(task, description=f"[{host}] Checking ports...")
                    ports = Ports(conn).check_vulnerable_ports()
                    progress.advance(task)

                    progress.update(task, description=f"[{host}] Checking firewall...")
                    firewall = Firewall(conn).check()
                    progress.advance(task)

                    progress.update(task, description=f"[{host}] Checking SSH config...")
                    ssh = SSHConfig(conn).check()
                    progress.advance(task)

                    progress.update(task, description=f"[{host}] Checking persistence...")
                    persistence = Persistence(conn).check()
                    progress.advance(task)

                results = {
                    "ports": ports,
                    "firewall": firewall,
                    "ssh_config": ssh,
                    "persistence": persistence,
                }
                if report:
                    Reporter(host, results).render()
                all_results[host] = {"status": "ok", "results": results}

            except Exception as e:
                all_results[host] = {"status": "error", "error": str(e)}

    return all_results
