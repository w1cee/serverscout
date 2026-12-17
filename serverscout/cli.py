import json
import sys

import click
from rich.console import Console

from .engine import exit_code, run_scan
from .inventory import InventoryError, load_inventory


@click.command()
@click.option("--host", default=None, help="Server IP or hostname")
@click.option(
    "--inventory",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="TOML file with several hosts (instead of --host)",
)
@click.option("--group", default=None, help="Only scan this group from the inventory")
@click.option("--user", default="root", help="SSH user (default: root)")
@click.option("--key", default=None, help="Path to private key")
@click.option("--password", default=None, help="SSH password")
@click.option("--port", default=22, show_default=True, help="SSH port")
@click.option(
    "--accept-new",
    is_flag=True,
    help="Trust and save unknown host keys (changed keys are still rejected)",
)
@click.option("--local", is_flag=True, help="Scan this machine without SSH")
@click.option("--json", "as_json", is_flag=True, help="Output results as JSON")
def scan(host, inventory, group, user, key, password, port, accept_new, local, as_json):
    """Scan servers for security vulnerabilities and suspicious activity."""
    if local:
        ssh_options = host or inventory or group or key or password or accept_new
        if ssh_options or user != "root" or port != 22:
            raise click.UsageError("--local scans this machine and does not take SSH options")
        servers = [{"host": "localhost", "local": True}]
    elif bool(host) == bool(inventory):
        raise click.UsageError("use exactly one of --host, --inventory, or --local")
    elif group and not inventory:
        raise click.UsageError("--group needs --inventory")
    elif inventory:
        try:
            servers = load_inventory(inventory, group)
        except InventoryError as e:
            raise click.UsageError(str(e)) from e
        if accept_new:
            servers = [{**s, "accept_new": True} for s in servers]
    else:
        servers = [
            {
                "host": host,
                "user": user,
                "key": key,
                "password": password,
                "port": port,
                "accept_new": accept_new,
            }
        ]

    results = run_scan(servers, report=not as_json)

    if as_json:
        click.echo(json.dumps(results, indent=2))
    else:
        err = Console(stderr=True)
        for name, outcome in results.items():
            if outcome["status"] == "error":
                err.print(f"[red]{name}: {outcome['error']}[/red]")

    sys.exit(max(exit_code(o) for o in results.values()))


if __name__ == "__main__":
    scan()
