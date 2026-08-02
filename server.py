from bottle import route, run, response, request, FormsDict
import nmap
import json
import re
import threading
from typing import Optional, cast
from concurrent.futures import ThreadPoolExecutor, as_completed

SUBNET = "192.168.0.0/24"

# Fast-scan tuning — safe to push higher on a clean local LAN.
FAST_SCAN_ARGS = "-sS -p- -T4 -n --min-rate 1000 --max-retries 1"
VERSION_SCAN_ARGS = "-sV -n"
# -O needs root (same as -sS) and a handful of open+closed ports to work well.
# --osscan-guess relaxes nmap's confidence threshold so it still returns its
# best guess instead of giving up with "no matches".
OS_SCAN_ARGS = "-O --osscan-guess -n --max-os-tries 1"

_progress_lock = threading.Lock()
_progress: dict = {
    "phase": "idle",          # idle | discovering | scanning | done | error
    "subnet": SUBNET,
    "hosts": {}                # ip -> {"label": str, "status": str, "open_ports": int | None}
}


def label_for_host(ip: str) -> str:
    """Best-effort friendly label based on common LAN conventions."""
    try:
        last_octet = ip.rsplit('.', 1)[-1]
    except Exception:
        last_octet = ""
    if last_octet == "1":
        return f"Router ({ip})"
    return f"Device ({ip})"


def reset_progress(subnet: str):
    with _progress_lock:
        _progress["phase"] = "discovering"
        _progress["subnet"] = subnet
        _progress["hosts"] = {}


def set_phase(phase: str):
    with _progress_lock:
        _progress["phase"] = phase


def init_host_progress(hosts: list[str]):
    with _progress_lock:
        for h in hosts:
            _progress["hosts"][h] = {
                "label": label_for_host(h),
                "status": "Queued...",
                "stage": "queued",   # queued | port_scan | service_id | os_id | done | error
                "open_ports": None,
                "os_guess": None,
                "device_guess": None,
            }


def set_host_status(host: str, status: str, open_ports: Optional[int] = None,
                     stage: Optional[str] = None, os_guess: Optional[str] = None,
                     device_guess: Optional[dict] = None):
    with _progress_lock:
        if host not in _progress["hosts"]:
            _progress["hosts"][host] = {
                "label": label_for_host(host),
                "status": status,
                "stage": stage or "queued",
                "open_ports": open_ports,
                "os_guess": os_guess,
                "device_guess": device_guess,
            }
        else:
            _progress["hosts"][host]["status"] = status
            if open_ports is not None:
                _progress["hosts"][host]["open_ports"] = open_ports
            if stage is not None:
                _progress["hosts"][host]["stage"] = stage
            if os_guess is not None:
                _progress["hosts"][host]["os_guess"] = os_guess
            if device_guess is not None:
                _progress["hosts"][host]["device_guess"] = device_guess


def get_progress_snapshot() -> dict:
    with _progress_lock:
        # shallow copy is enough since we only ever replace values, not mutate nested dicts in place elsewhere
        return json.loads(json.dumps(_progress))


def discover_hosts(subnet: str) -> list[str]:
    """ARP-based discovery — more reliable than ICMP for phones/tablets
    that don't respond to ping but do respond to ARP."""
    set_phase("discovering")
    nm = nmap.PortScanner()
    nm.scan(hosts=subnet, arguments='-sn -PR')
    hosts: list[str] = []
    for h in nm.all_hosts():
        state: str = str(nm[h].state())
        if state == 'up':
            hosts.append(str(h))
    return hosts


def detect_os(host: str) -> Optional[str]:
    """Runs nmap's TCP/IP stack fingerprinting (-O). Requires root/CAP_NET_RAW,
    same as the SYN scan. Returns a short human-readable guess, or None if
    nmap couldn't get a confident-enough match (very common against modern
    phones/IoT gear that resist OS fingerprinting)."""
    nm = nmap.PortScanner()
    try:
        nm.scan(host, arguments=OS_SCAN_ARGS)
    except Exception:
        return None

    if host not in nm.all_hosts():
        return None

    matches = nm[host].get('osmatch', [])
    if not matches:
        return None

    best = matches[0]
    name = best.get('name', '')
    accuracy = best.get('accuracy', '0')
    if not name:
        return None
    return f"{name} (~{accuracy}% confidence)"


def _has(open_ports: list[dict], port: Optional[int] = None, service_kw: Optional[str] = None,
         banner_kw: Optional[str] = None) -> bool:
    for p in open_ports:
        if port is not None and p["port"] != port:
            continue
        if service_kw is not None and service_kw.lower() not in p.get("service", "").lower():
            continue
        if banner_kw is not None and banner_kw.lower() not in p.get("banner", "").lower():
            continue
        if port is None and service_kw is None and banner_kw is None:
            continue
        return True
    return False


def guess_device(open_ports: list[dict]) -> dict:
    """Returns {"label": str, "confidence": "high"|"medium"|"low", "reason": str}."""
    ports = {p["port"] for p in open_ports}
    banners = " | ".join(p.get("banner", "") for p in open_ports).lower()
    services = " | ".join(p.get("service", "") for p in open_ports).lower()

    def result(label, confidence, reason):
        return {"label": label, "confidence": confidence, "reason": reason}

    if not open_ports:
        return result("Unknown (no open ports)", "low", "Host is up but showed no open TCP ports — could be a phone/tablet with everything firewalled, or a device only reachable via UDP.")

    # --- Network infrastructure ---
    if ports & {23, 80, 443} and any(k in banners for k in ["router", "gateway", "openwrt", "dd-wrt", "ubiquiti", "mikrotik"]):
        return result("Router / gateway", "high", "Admin web/telnet ports plus router-branded banner.")
    if 1900 in ports or 5000 in ports and "upnp" in services:
        return result("Router / smart-home hub", "medium", "UPnP service exposed, common on consumer routers and hubs.")

    # --- Printers ---
    if ports & {9100, 631, 515}:
        return result("Network printer / scanner", "high", "JetDirect (9100), IPP (631), or LPD (515) printing ports open.")

    # --- Apple devices ---
    if ports & {62078} or ("apple" in banners) or (5353 in ports and 7000 in ports):
        return result("Apple device (iPhone/iPad/Mac)", "medium", "AirPlay/lockdownd-style ports (5353, 62078, 7000) typical of iOS/macOS.")
    if 548 in ports or "afp" in services:
        return result("Mac (AFP file sharing)", "high", "AFP (port 548) is macOS-specific.")

    # --- IP cameras / DVR / NVR ---
    if 554 in ports or "rtsp" in services or any(k in banners for k in ["hikvision", "dahua", "reolink", "camera"]):
        return result("IP camera / NVR", "high", "RTSP streaming port or camera-vendor banner detected.")

    # --- Windows ---
    if ports & {3389, 445, 139, 135}:
        extra = []
        if 3389 in ports:
            extra.append("RDP")
        if 445 in ports or 139 in ports:
            extra.append("SMB")
        if 135 in ports:
            extra.append("RPC")
        return result("Windows PC / server", "high", f"Classic Windows ports open: {', '.join(extra)}.")

    # --- LLMNR-only hosts: NOT a reliable Windows signal ---
    # Port 5355 (LLMNR) used to be a decent Windows tell, but modern Linux
    # desktops (Fedora, Ubuntu, etc.) running systemd-resolved implement
    # LLMNR too. Without SMB/RDP/RPC alongside it, this is genuinely
    # ambiguous — flag it as such instead of guessing an OS.
    if 5355 in ports and not (ports & {445, 139, 135, 3389}):
        return result(
            "Workstation (OS unclear)",
            "low",
            "Only LLMNR (5355) is open. This used to hint at Windows, but modern Linux "
            "(systemd-resolved, incl. Fedora/Ubuntu defaults) also runs LLMNR — not a reliable OS signal on its own."
        )

    # --- NAS ---
    if any(k in banners for k in ["synology", "qnap", "readynas"]) or (5000 in ports and 5001 in ports):
        return result("NAS (network storage)", "high", "Vendor banner or the 5000/5001 DSM-style admin ports typical of Synology/QNAP.")

    # --- Linux server / embedded ---
    if 22 in ports and (ports & {80, 443, 8080} or not (ports - {22, 80, 443, 8080})):
        return result("Linux server / embedded device", "medium", "SSH plus only web ports open is typical of a Linux box, NAS, or IoT device with a web UI.")

    # --- Smart TV / streaming box ---
    if any(k in banners for k in ["roku", "chromecast", "firetv", "samsung", "androidtv", "lg webos"]):
        return result("Smart TV / streaming device", "high", "Vendor banner matches a known TV/streaming platform.")
    if 8008 in ports or 8009 in ports:
        return result("Smart TV / Chromecast-like device", "medium", "Ports 8008/8009 are the Chromecast/Cast protocol.")

    # --- Game console ---
    if any(k in banners for k in ["xbox", "playstation", "nintendo"]):
        return result("Game console", "high", "Vendor banner matches a known console.")

    # --- VoIP / IoT catch-alls ---
    if 5060 in ports or "sip" in services:
        return result("VoIP phone / PBX", "medium", "SIP (5060) is a voice-over-IP signalling port.")

    if len(open_ports) == 1 and ports & {80, 443, 8080, 8443}:
        return result("IoT device with a web UI", "low", "Only a single web-admin port open — common for smart plugs, thermostats, cameras, etc. Too generic to say more without the banner.")

    return result("Unclassified device", "low", "Open ports didn't match any known fingerprint pattern.")


def scan_host(host: str) -> tuple[str, list[dict], Optional[str], dict]:
    """Two-phase port/service scan plus OS + device-type guessing for a single host.
    Returns (host, open_ports_list, os_guess, device_guess)."""
    nm = nmap.PortScanner()  # fresh instance per thread not thread-safe to share
    label = label_for_host(host)

    # fast SYN-only sweep across every port
    set_host_status(host, f"Scanning {label} — checking all 65,535 ports...", stage="port_scan")
    nm.scan(host, arguments=FAST_SCAN_ARGS)

    if host not in nm.all_hosts() or 'tcp' not in nm[host]:
        device_guess = guess_device([])
        set_host_status(host, f"{label}: no open ports found", open_ports=0, stage="done", device_guess=device_guess)
        return host, [], None, device_guess

    tcp_data: dict = cast(dict, nm[host]['tcp'])
    open_port_nums = [p for p, info in tcp_data.items() if info['state'] == 'open']

    if not open_port_nums:
        device_guess = guess_device([])
        set_host_status(host, f"{label}: no open ports found", open_ports=0, stage="done", device_guess=device_guess)
        return host, [], None, device_guess

    # version detection ONLY on the ports we know are open
    set_host_status(
        host,
        f"Found {len(open_port_nums)} open port(s) on {label} — identifying services...",
        open_ports=len(open_port_nums),
        stage="service_id"
    )
    port_str = ",".join(str(p) for p in sorted(open_port_nums))
    nm.scan(host, arguments=f'{VERSION_SCAN_ARGS} -p{port_str}')

    open_ports: list[dict] = []
    if host in nm.all_hosts() and 'tcp' in nm[host]:
        tcp_data = cast(dict, nm[host]['tcp'])
        for port, info in tcp_data.items():
            if info['state'] == 'open':
                product: str = str(info.get('product', '') or '')
                version: str = str(info.get('version', '') or '')
                name: str = str(info.get('name', '') or '')
                open_ports.append({
                    "port": port,
                    "service": name,
                    "banner": f"{product} {version}".strip()
                })
    open_ports = sorted(open_ports, key=lambda p: p["port"])

    # OS stack fingerprinting (best-effort, often inconclusive)
    set_host_status(
        host,
        f"{label}: identifying operating system...",
        stage="os_id"
    )
    os_guess = detect_os(host)

    # heuristic device-type guess from the ports/banners we found
    device_guess = guess_device(open_ports)

    status_suffix = f" — looks like: {device_guess['label']}"
    set_host_status(
        host,
        f"{label}: done — {len(open_ports)} open port(s){status_suffix}",
        open_ports=len(open_ports),
        stage="done",
        os_guess=os_guess,
        device_guess=device_guess
    )
    return host, open_ports, os_guess, device_guess


@route('/api/progress')
def get_progress():
    response.content_type = 'application/json'
    return json.dumps(get_progress_snapshot())


@route('/api/scan')
def scan_network():
    response.content_type = 'application/json'

    query_params: FormsDict = cast(FormsDict, request.query)
    target_host: Optional[str] = query_params.get('host') or None

    reset_progress(SUBNET)

    try:
        if target_host:
            active_hosts = [target_host]
            print(f"[SERVER] Targeted scan requested for {target_host}")
        else:
            print(f"[SERVER] Step 1: Discovering hosts on {SUBNET} (-sn -PR)...")
            active_hosts = discover_hosts(SUBNET)
            print(f"[SERVER] Found {len(active_hosts)} active host(s).")
    except Exception as e:
        set_phase("error")
        return json.dumps({"error": f"Discovery failed: {e}"})

    if not active_hosts:
        set_phase("done")
        return json.dumps({"subnet": SUBNET, "hosts_up": 0, "data": {}})

    set_phase("scanning")
    init_host_progress(active_hosts)
    print(f"[SERVER] Step 2: Scanning {len(active_hosts)} host(s) in parallel (full port range)...")

    network_data = {}
    try:
        with ThreadPoolExecutor(max_workers=min(len(active_hosts), 16)) as executor:
            futures = {executor.submit(scan_host, h): h for h in active_hosts}
            for future in as_completed(futures):
                host = futures[future]
                try:
                    host, open_ports, os_guess, device_guess = future.result()
                    network_data[host] = {
                        "open_ports": open_ports,
                        "os_guess": os_guess,
                        "device_guess": device_guess,
                    }
                    print(f"[SERVER]   -> {host}: {len(open_ports)} open port(s), "
                          f"os={os_guess or 'unknown'}, device={device_guess['label']}")
                except Exception as e:
                    set_host_status(host, f"Error scanning {label_for_host(host)}: {e}", open_ports=0, stage="error")
                    print(f"[SERVER]   -> {host}: scan error: {e}")
                    network_data[host] = {"open_ports": [], "os_guess": None, "device_guess": None}
    except Exception as e:
        set_phase("error")
        return json.dumps({"error": f"Scan failed: {e}"})

    set_phase("done")
    print("[SERVER] Scan complete. Sending JSON response.")
    return json.dumps({
        "subnet": SUBNET,
        "hosts_up": len(active_hosts),
        "data": network_data
    })


HTTP_SERVER_THREADS = 4


if __name__ == '__main__':
    print("[*] Starting VERSCAN backend on http://127.0.0.1:8080")
    print("[*] NOTE: -sS and -O require root privileges (run with sudo, or grant")
    print("           CAP_NET_RAW/CAP_NET_ADMIN to your python binary via setcap).")
    print(f"[*] Using Waitress with a fixed pool of {HTTP_SERVER_THREADS} threads "
          "(so /api/progress can respond while /api/scan is running).")

    run(host='127.0.0.1', port=8080, server='waitress', threads=HTTP_SERVER_THREADS)