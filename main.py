import urllib.request
import json
from openai import OpenAI
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.markdown import Markdown
from rich.status import Status

console = Console()

client = OpenAI(
    base_url="http://localhost:11434/v1",
    api_key="ollama"
)

MODEL = "qwen3:8b"


def fetch_scan_data():
    """Fetch network scan JSON from the local backend server."""
    url = "http://localhost:8080/api/scan"
    with console.status(f"[bold cyan]Connecting to backend at {url}...", spinner="dots"):
        try:
            with urllib.request.urlopen(url) as response:
                return json.loads(response.read().decode())
        except Exception as e:
            console.print(f"[bold red]✗ Error connecting to backend:[/] {e}")
            console.print("[yellow]Make sure server.py is running![/]")
            raise SystemExit(1)


def render_scan_table(scan_result: dict):
    """Render the raw scan data as a table before AI enrichment."""
    table = Table(title=f"Hosts Up: {scan_result.get('hosts_up', 0)}  |  Subnet: {scan_result.get('subnet', '?')}")
    table.add_column("Host", style="bold cyan")
    table.add_column("Port", justify="right", style="magenta")
    table.add_column("Service", style="green")
    table.add_column("Banner", style="dim")

    data = scan_result.get("data", {})
    any_ports = False
    for host, ports in data.items():
        if not ports:
            continue
        any_ports = True
        for p in ports:
            table.add_row(host, str(p.get("port", "?")), p.get("service", "?"), p.get("banner", "") or "-")

    if any_ports:
        console.print(table)
    else:
        console.print("[yellow]No open ports found on any host.[/]")


def enrich_with_ai(scan_payload: dict) -> str:
    """Send network data to the local AI to generate clean human-readable descriptions."""
    prompt = f"""
    Analyze the following network scan results of local devices. For each IP address and its open ports,
    provide a brief, punchy description of what that device or service likely is or is used for.
    Keep descriptions short and technical.

    Scan Data:
    {scan_payload}
    """

    with console.status(f"[bold cyan]Asking {MODEL} to analyze discovered services...", spinner="dots"):
        try:
            response = client.chat.completions.create(
                model=MODEL,
                messages=[
                    {"role": "system", "content": "You are a network analysis assistant. Provide clean, structured descriptions for open network ports."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"[!] AI enrichment failed: {e}"


def main():
    console.rule("[bold blue]VERSCAN")

    scan_result = fetch_scan_data()
    render_scan_table(scan_result)

    console.print()
    ai_report = enrich_with_ai(scan_result)
    console.print(Panel(Markdown(ai_report), title="[bold green]AI Report", border_style="green"))


if __name__ == "__main__":
    main()