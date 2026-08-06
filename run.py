import argparse
import json
import threading
import time
import urllib.request
import urllib.parse
from typing import Optional

from openai import OpenAI
from rich.console import Console, Group
from rich.table import Table
from rich.panel import Panel
from rich.markdown import Markdown
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Prompt

console = Console()

client = OpenAI(
    base_url="http://localhost:11434/v1",
    api_key="ollama"
)

DEFAULT_MODEL = "qwen3:8b"
BACKEND_BASE = "http://localhost:8080"
BACKEND_URL = f"{BACKEND_BASE}/api/scan"
PROGRESS_URL = f"{BACKEND_BASE}/api/progress"
SUBNETS_URL = f"{BACKEND_BASE}/api/subnets"
POLL_INTERVAL = 0.4  # seconds between progress polls while a scan is running


def _fetch_progress_snapshot() -> dict:
    """Best-effort poll of /api/progress. Returns {} on any failure (e.g. the
    backend is momentarily busy servicing the scan itself) rather than
    raising, since a missed poll just means the bar doesn't move for a tick."""
    try:
        with urllib.request.urlopen(PROGRESS_URL, timeout=2) as r:
            return json.loads(r.read().decode())
    except Exception:
        return {}


def fetch_subnet_options() -> dict:
    """Fetches every candidate LAN subnet the backend found on the host
    machine, plus which one it'd recommend. Raises SystemExit on failure
    since there's nothing useful to do without the backend up."""
    try:
        with urllib.request.urlopen(SUBNETS_URL, timeout=5) as r:
            return json.loads(r.read().decode())
    except Exception as e:
        console.print(f"[bold red]✗ Could not reach backend for subnet list:[/] {e}")
        console.print("[yellow]Make sure server.py is running (as root, for -sS)![/]")
        raise SystemExit(1)


def choose_subnet() -> str:
    """Shows every subnet the backend detected and asks the user which one
    to scan, defaulting to the backend's recommendation if they just hit
    enter."""
    info = fetch_subnet_options()
    subnets = info.get("subnets", [])
    recommended = info.get("recommended")

    if not subnets:
        console.print(
            f"[yellow]Backend couldn't detect any network interfaces; "
            f"using fallback subnet {recommended}.[/]"
        )
        return recommended or "192.168.0.0/24"

    table = Table(title="Available subnets", box=None, pad_edge=False)
    table.add_column("#", justify="right", style="bold")
    table.add_column("Subnet", style="cyan")
    table.add_column("Interface", style="magenta")
    table.add_column("Local IP", style="green")
    table.add_column("Default route", style="yellow")

    default_choice = "1"
    for i, s in enumerate(subnets, start=1):
        is_recommended = s["cidr"] == recommended
        if is_recommended:
            default_choice = str(i)
        subnet_label = s["cidr"] + ("  [bold green](recommended)[/]" if is_recommended else "")
        table.add_row(
            str(i),
            subnet_label,
            s["iface"],
            s["ip"],
            "yes" if s["has_default_route"] else "",
        )
    console.print(table)

    choice = Prompt.ask(
        "Which subnet would you like to scan?",
        choices=[str(i) for i in range(1, len(subnets) + 1)],
        default=default_choice,
    )
    chosen = subnets[int(choice) - 1]
    console.print(f"[dim]Scanning {chosen['cidr']} via {chosen['iface']} ({chosen['ip']})...[/]")
    return chosen["cidr"]


DONE_STAGES = {"done", "error"}


def fetch_scan_data(host: Optional[str] = None, subnet: Optional[str] = None) -> dict:
    """Fetch network scan JSON from the local backend server, showing a live
    progress bar (with percentage) driven by polling /api/progress while the
    actual /api/scan request runs in a background thread.
    If `host` is given, only that host is (re)scanned much faster
    than a full subnet sweep. If `subnet` is given, it overrides the
    backend's own default/recommended subnet for a full sweep."""
    url = BACKEND_URL
    params = {}
    if host:
        params["host"] = host
    if subnet:
        params["subnet"] = subnet
    if params:
        url += "?" + urllib.parse.urlencode(params)

    result: dict = {}
    error: dict = {}

    def worker():
        try:
            with urllib.request.urlopen(url, timeout=1800) as response:
                result["data"] = json.loads(response.read().decode())
        except Exception as e:
            error["exc"] = e

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=40),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Connecting to backend...", total=None)
        known_total: Optional[int] = None

        while thread.is_alive():
            snap = _fetch_progress_snapshot()
            phase = snap.get("phase", "idle")
            hosts = snap.get("hosts", {}) or {}

            if phase == "discovering" or not hosts:
                progress.update(task, description="Discovering hosts on subnet...", total=None)
            else:
                total = len(hosts)
                done = sum(1 for h in hosts.values() if h.get("stage") in DONE_STAGES)
                if known_total != total:
                    progress.update(task, total=total)
                    known_total = total
                in_flight = [
                    h.get("status", "") for h in hosts.values()
                    if h.get("stage") not in DONE_STAGES and h.get("stage") != "queued"
                ]
                desc = in_flight[0] if in_flight else f"Scanning hosts ({done}/{total})..."
                progress.update(task, completed=done, description=desc[:80])

            time.sleep(POLL_INTERVAL)

        final_snap = _fetch_progress_snapshot()
        final_hosts = final_snap.get("hosts", {}) or {}
        final_total = len(final_hosts) if final_hosts else (known_total or 1)
        progress.update(task, total=final_total, completed=final_total, description="Scan complete")

    thread.join()

    if "exc" in error:
        console.print(f"[bold red]✗ Error connecting to backend:[/] {error['exc']}")
        console.print("[yellow]Make sure server.py is running (as root, for -sS)![/]")
        raise SystemExit(1)

    data = result.get("data", {})
    if "error" in data:
        console.print(f"[bold red]✗ Backend error:[/] {data['error']}")
        raise SystemExit(1)

    return data


CONFIDENCE_STYLE = {
    "high": "bold green",
    "medium": "bold yellow",
    "low": "dim red",
}


def _normalize_host_info(host_info) -> tuple[list[dict], Optional[str], Optional[dict]]:
    """Backend now returns {"open_ports": [...], "os_guess": ..., "device_guess": {...}}
    per host instead of a bare list — support both shapes just in case an
    older backend is still running."""
    if isinstance(host_info, dict):
        return (
            host_info.get("open_ports", []) or [],
            host_info.get("os_guess"),
            host_info.get("device_guess"),
        )
    return host_info or [], None, None


def _render_host_panel(host: str, ports: list[dict], os_guess: Optional[str], device_guess: Optional[dict]):
    """Builds one Panel per host: a small header line with the device/OS guess,
    plus a compact ports table underneath (or a one-line 'nothing open' note)."""
    header_bits = []
    if device_guess and isinstance(device_guess, dict):
        conf = device_guess.get("confidence", "low")
        style = CONFIDENCE_STYLE.get(conf, "dim")
        header_bits.append(f"[{style}]{device_guess.get('label', 'Unknown')}[/] [dim]({conf} confidence)[/]")
        if device_guess.get("reason"):
            header_bits.append(f"[dim italic]{device_guess['reason']}[/]")
    if os_guess:
        header_bits.append(f"[blue]OS:[/] {os_guess}")

    if ports:
        table = Table(box=None, pad_edge=False, show_edge=False)
        table.add_column("Port", justify="right", style="magenta", no_wrap=True)
        table.add_column("Service", style="green")
        table.add_column("Banner", style="dim")
        for p in ports:
            table.add_row(str(p.get("port", "?")), p.get("service", "?") or "-", p.get("banner", "") or "-")
        body = table
    else:
        body = "[dim]No open ports found.[/]"

    group = Group(*header_bits, "", body) if header_bits else Group(body)

    title = f"[bold cyan]{host}[/] [dim]({label_for_host(host)})[/]"
    border = "green" if ports else "dim"
    console.print(Panel(group, title=title, border_style=border, expand=False))


def label_for_host(ip: str) -> str:
    """Mirrors the backend's convention purely for display purposes."""
    try:
        last_octet = ip.rsplit('.', 1)[-1]
    except Exception:
        last_octet = ""
    return "Router" if last_octet == "1" else "Device"


def render_scan_table(scan_result: dict):
    """Render the scan results as one panel+table per host, instead of a
    single giant flat table — much easier to scan visually once you factor
    in OS/device guesses per host."""
    console.print(
        f"[bold]Hosts Up:[/] {scan_result.get('hosts_up', 0)}   "
        f"[bold]Subnet:[/] {scan_result.get('subnet', '?')}"
    )
    console.print()

    data = scan_result.get("data", {})
    if not data:
        console.print("[yellow]No hosts found.[/]")
        return

    # Show hosts with open ports first, then quiet hosts grouped at the end.
    hosts_with_ports = []
    hosts_without_ports = []
    for host, host_info in data.items():
        ports, os_guess, device_guess = _normalize_host_info(host_info)
        if ports:
            hosts_with_ports.append((host, ports, os_guess, device_guess))
        else:
            hosts_without_ports.append(host)

    for host, ports, os_guess, device_guess in hosts_with_ports:
        _render_host_panel(host, ports, os_guess, device_guess)

    if hosts_without_ports:
        console.print(Panel(
            f"[dim]{len(hosts_without_ports)} host(s) up with no open ports: {', '.join(hosts_without_ports)}[/]",
            border_style="dim",
            expand=False
        ))


def enrich_with_ai(scan_payload: dict, model: str) -> str:
    """Send network data to the local AI to generate clean human-readable descriptions."""
    prompt = f"""
    Analyze the following network scan results of local devices. For each IP address, its open ports,
    and any OS/device-type guesses already provided, give a brief, punchy description of what that
    device likely is and what it's used for. Treat the os_guess/device_guess fields as hints, not
    certainties — feel free to refine or override them if the port/banner evidence suggests otherwise.

    Important accuracy note: do NOT treat LLMNR (port 5355) as a Windows-exclusive signal. Modern Linux
    desktops (Fedora, Ubuntu, and most distros using systemd-resolved) also run LLMNR by default, so it
    is not a reliable OS fingerprint on its own. Only call a device "Windows" when you see actual
    Windows-specific ports/services (e.g. SMB on 445/139, RDP on 3389, RPC on 135), not LLMNR alone.
    If the only signal is LLMNR, say the OS is unclear rather than guessing Windows.

    Keep descriptions short and technical. If a host has no open ports, just note it's present with
    nothing listening.

    Scan Data:
    {scan_payload}
    """

    with console.status(f"[bold cyan]Asking {model} to analyze discovered services...", spinner="dots"):
        try:
            response = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": "You are a network analysis assistant. Provide clean, structured descriptions for open network ports."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.3
            )
            content = response.choices[0].message.content
            return content if content is not None else "(model returned no content)"
        except Exception as e:
            return f"**AI enrichment failed:** {e}\n\nRaw scan data is shown in the table above."


def parse_args():
    parser = argparse.ArgumentParser(description="VERSCAN — local network scanner + AI report")
    parser.add_argument("--host", help="Scan only this IP instead of the full subnet (faster)")
    parser.add_argument("--subnet", help="Subnet to scan in CIDR form (e.g. 192.168.1.0/24). "
                                          "Skips the interactive subnet prompt if given.")
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"Ollama model to use (default: {DEFAULT_MODEL})")
    parser.add_argument("--no-ai", action="store_true", help="Skip AI enrichment, just show the scan table")
    return parser.parse_args()


def main():
    args = parse_args()

    console.rule("[bold blue]VERSCAN")

    subnet: Optional[str] = None
    if not args.host:
        # A targeted single-host scan doesn't need a subnet at all. Otherwise,
        # use --subnet if given, or ask the user which one they want.
        subnet = args.subnet or choose_subnet()

    scan_result = fetch_scan_data(host=args.host, subnet=subnet)
    render_scan_table(scan_result)

    if args.no_ai:
        return

    console.print()
    ai_report = enrich_with_ai(scan_result, model=args.model)
    console.print(Panel(Markdown(ai_report), title="[bold green]AI Report", border_style="green"))


if __name__ == "__main__":
    main()