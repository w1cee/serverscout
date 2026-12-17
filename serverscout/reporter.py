from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

console = Console()

ICONS = {"ok": "✓", "warn": "⚠", "critical": "✗"}
COLORS = {"ok": "green", "warn": "yellow", "critical": "red"}
SCORES = {"ok": 0, "warn": 1, "critical": 3}

SECTION_NAMES = {
    "ports": "Ports",
    "firewall": "Firewall",
    "ssh_config": "SSH Config",
    "persistence": "Malware / Persistence",
}

VERDICTS = {
    "clean": "[bold green]All clean[/bold green]",
    "minor": "[bold yellow]Minor issues found[/bold yellow]",
    "attention": "[bold red]Needs attention[/bold red]",
    "critical": "[bold red on white]CRITICAL[/bold red on white]",
}


def score_findings(results: dict) -> tuple[int, str]:
    """Return ``(score, verdict)`` for one host.

    Verdict is ``clean``, ``minor``, ``attention``, or ``critical``.
    One critical scores 3. Warnings alone stay minor up to that score;
    a critical finding is never minor.
    """
    total = 0
    saw_critical = False
    for findings in results.values():
        for severity, _msg in findings:
            total += SCORES[severity]
            saw_critical = saw_critical or severity == "critical"
    if total == 0:
        return total, "clean"
    if not saw_critical and total <= 3:
        return total, "minor"
    if total <= 8:
        return total, "attention"
    return total, "critical"


class Reporter:
    def __init__(self, host: str, results: dict):
        self.host = host
        self.results = results

    def render(self):
        console.print(f"\n[bold]serverscout report — {self.host}[/bold]\n")

        for section, findings in self.results.items():
            table = Table(
                title=SECTION_NAMES.get(section, section),
                box=box.SIMPLE_HEAVY,
                show_header=False,
                padding=(0, 1),
            )
            table.add_column("", width=2)
            table.add_column("Description")

            for severity, msg in findings:
                color = COLORS[severity]
                icon = ICONS[severity]
                table.add_row(
                    Text(icon, style=f"bold {color}"),
                    Text(msg, style=color if severity != "ok" else "default"),
                )

            console.print(table)

        total_score, kind = score_findings(self.results)
        console.print(f"Total score: {total_score} — {VERDICTS[kind]}\n")
