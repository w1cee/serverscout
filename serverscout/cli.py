import json
import click
from .connector import Connector
from .checks.ports import Ports
from .checks.firewall import Firewall
from .checks.ssh_config import SSHConfig
from .checks.persistence import Persistence
from .reporter import Reporter
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.console import Console

console = Console()


@click.command()
@click.option("--host",     required=True,                 help="Server IP or hostname")
@click.option("--user",     default="root",                help="SSH user (default: root)")
@click.option("--key",      default=None,                  help="Path to private key")
@click.option("--password", default=None,                  help="SSH password")
@click.option("--port",     default=22, show_default=True, help="SSH port")
@click.option("--json",     "as_json", is_flag=True,       help="Output results as JSON")
def scan(host, user, key, password, port, as_json):
    """Scan a remote server for security vulnerabilities and suspicious activity."""
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        task = progress.add_task(f"Connecting to {host}...", total=4)

        with Connector(host, user, key, password, port) as conn:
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
        "ports":       ports,
        "firewall":    firewall,
        "ssh_config":  ssh,
        "persistence": persistence,
    }

    if as_json:
        click.echo(json.dumps({host: {"status": "ok", "results": results}}, indent=2))
    else:
        Reporter(host, results).render()


if __name__ == "__main__":
    scan()
