from rich.console import Console
from rich.table import Table
from rich import box
from rich.text import Text

console = Console()

ICONS  = {"ok": "✓", "warn": "⚠", "critical": "✗"}
COLORS = {"ok": "green", "warn": "yellow", "critical": "red"}
SCORES = {"ok": 0, "warn": 1, "critical": 3}

SECTION_NAMES = {
    "ports":       "Ports",
    "firewall":    "Firewall",
    "ssh_config":  "SSH Config",
    "persistence": "Malware / Persistence",
}


class Reporter:
    def __init__(self, host: str, results: dict):
        self.host = host
        self.results = results

    def render(self):
        console.print(f"\n[bold]serverscout report — {self.host}[/bold]\n")

        total_score = 0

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
                icon  = ICONS[severity]
                table.add_row(
                    Text(icon, style=f"bold {color}"),
                    Text(msg,  style=color if severity != "ok" else "default"),
                )
                total_score += SCORES[severity]

            console.print(table)

        if total_score == 0:
            verdict = "[bold green]All clean[/bold green]"
        elif total_score <= 3:
            verdict = "[bold yellow]Minor issues found[/bold yellow]"
        elif total_score <= 8:
            verdict = "[bold red]Needs attention[/bold red]"
        else:
            verdict = "[bold red on white]CRITICAL[/bold red on white]"

        console.print(f"Total score: {total_score} — {verdict}\n")
