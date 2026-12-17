from collections import Counter
from collections.abc import Callable

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from .checks.firewall import Firewall
from .checks.persistence import Persistence
from .checks.ports import Ports
from .checks.ssh_config import SSHConfig
from .connector import Connector, LocalConnector
from .inventory import target_key
from .remote_commands import missing_commands
from .reporter import Reporter

# (result key, progress label, runner)
CHECKS: tuple[tuple[str, str, Callable], ...] = (
    ("ports", "ports", lambda conn: Ports(conn).check_vulnerable_ports()),
    ("firewall", "firewall", lambda conn: Firewall(conn).check()),
    ("ssh_config", "SSH config", lambda conn: SSHConfig(conn).check()),
    ("persistence", "persistence", lambda conn: Persistence(conn).check()),
)


def open_connector(server: dict):
    """SSH to a remote host, or run commands locally when ``local`` is set."""
    if server.get("local"):
        return LocalConnector()
    return Connector(
        host=server["host"],
        user=server.get("user", "root"),
        key_path=server.get("key"),
        password=server.get("password"),
        port=server.get("port", 22),
        accept_new=server.get("accept_new", False),
    )


def scan_host(server: dict, on_step: Callable[[str], None] | None = None) -> dict:
    """Run all checks against one server and return its status and results."""
    try:
        with open_connector(server) as conn:
            if hasattr(conn, "run"):
                conn.missing_commands = missing_commands(conn)
            results = {}
            for key, label, run in CHECKS:
                if on_step:
                    on_step(label)
                results[key] = run(conn)
    except Exception as e:
        return {"status": "error", "error": str(e)}
    return {"status": "ok", "results": results}


def run_scan(servers: list[dict], report: bool = True) -> dict:
    """Scan servers one by one, keyed by host:port or ``localhost``. Optionally print the report."""
    all_results = {}
    progress_console = Console(stderr=True)
    prepared: list[tuple[dict, str | None, str | None]] = []
    for server in servers:
        try:
            prepared.append((server, target_key(server), None))
        except ValueError as exc:
            prepared.append((server, None, str(exc)))
    duplicates = {
        key for key, count in Counter(key for _, key, _ in prepared if key).items() if count > 1
    }
    invalid_n = 0

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=progress_console,
        transient=True,
    ) as progress:
        for server, key, problem in prepared:
            if key is None:
                invalid_n += 1
                all_results[f"<invalid-{invalid_n}>"] = {
                    "status": "error",
                    "error": problem or "server entry has no host",
                }
                continue
            if key in duplicates:
                all_results[key] = {"status": "error", "error": f"duplicate target {key}"}
                continue

            started = "Scanning" if server.get("local") else "Connecting to"
            task = progress.add_task(f"{started} {key}...", total=None)

            def on_step(label: str, host=key, task=task):
                progress.update(task, description=f"[{host}] Checking {label}...")

            outcome = scan_host(server, on_step)
            progress.remove_task(task)

            if report and outcome["status"] == "ok":
                Reporter(key, outcome["results"]).render()
            all_results[key] = outcome

    return all_results


def exit_code(outcome: dict) -> int:
    """0 clean, 1 findings (warn or critical), 2 scan error."""
    if outcome["status"] == "error":
        return 2
    for findings in outcome["results"].values():
        if any(severity != "ok" for severity, _ in findings):
            return 1
    return 0
