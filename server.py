from bottle import route, run, response
import nmap
import json

@route('/api/scan')
def scan_network():
    response.content_type = 'application/json'
    subnet = "192.168.0.0/24"
    nm = nmap.PortScanner()
    
    print("[SERVER] Step 1: Running fast host discovery (-sP)...")
    try:
        nm.scan(hosts=subnet, arguments='-sP')
    except Exception as e:
        return json.dumps({"error": str(e)})
        
    active_hosts = [host for host in nm.all_hosts() if nm[host].state() == 'up']
    print(f"[SERVER] Found {len(active_hosts)} active hosts. Starting port scan...")
    
    network_data = {}
    
    # Scan ONLY the active hosts found, rather than all 256 IPs
    for host in active_hosts:
        print(f"[SERVER] Scanning ports for {host}...")
        nm.scan(host, arguments='-sS -sV --top-ports 20 -T4')
        
        open_ports = []
        if host in nm.all_hosts() and 'tcp' in nm[host]:
            for port in nm[host]['tcp']:
                if nm[host]['tcp'][port]['state'] == 'open':
                    open_ports.append({
                        "port": port,
                        "service": nm[host]['tcp'][port]['name'],
                        "banner": f"{nm[host]['tcp'][port]['product']} {nm[host]['tcp'][port]['version']}".strip()
                    })
        network_data[host] = open_ports
        
    print("[SERVER] Scan complete. Sending JSON response.")
    return json.dumps({
        "subnet": subnet,
        "hosts_up": len(active_hosts),
        "data": network_data
    })

if __name__ == '__main__':
    print("[*] Starting lightweight Bottle server on http://127.0.0.1:8080")
    run(host='127.0.0.1', port=8080, server='wsgiref')