#!/usr/bin/env python3
"""
Network Scanner
----------------
A multi-purpose network reconnaissance tool for LOCAL / AUTHORIZED networks.

Features:
  1. Host Discovery      -> ARP sweep to find live devices on the LAN
  2. Port Scanning       -> Threaded TCP connect scan on discovered/given hosts
  3. Service Detection   -> Banner grabbing on open ports
  4. MAC Vendor Lookup   -> Identify device manufacturer from MAC OUI

IMPORTANT / LEGAL NOTE:
  Only run this against networks and devices you own or have explicit
  permission to test. Unauthorized scanning of networks you do not control
  may be illegal in your jurisdiction.

Requirements:
  pip install scapy requests
  Run with admin/root privileges (needed for raw ARP packets).

Usage examples:
  sudo python3 network_scanner.py --discover 192.168.1.0/24
  sudo python3 network_scanner.py --target 192.168.1.5 --ports 1-1000
  sudo python3 network_scanner.py --discover 192.168.1.0/24 --scan-ports 1-1024
"""

import argparse
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from scapy.all import ARP, Ether, srp
except ImportError:
    print("[!] scapy not installed. Run: pip install scapy")
    sys.exit(1)

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt",
}


# --------------------------------------------------------------------------
# 1. HOST DISCOVERY (ARP Sweep)
# --------------------------------------------------------------------------
def discover_hosts(ip_range, timeout=2):
    """Send ARP requests across the given CIDR range and return live hosts."""
    print(f"[*] Discovering hosts on {ip_range} ...")
    arp_request = ARP(pdst=ip_range)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    answered, _ = srp(packet, timeout=timeout, verbose=False)

    hosts = []
    for _, received in answered:
        hosts.append({"ip": received.psrc, "mac": received.hwsrc})

    return hosts


# --------------------------------------------------------------------------
# 2. MAC VENDOR LOOKUP
# --------------------------------------------------------------------------
def get_vendor(mac):
    """Look up device manufacturer from MAC address using an online API.
    Falls back gracefully if there's no internet access or requests isn't installed.
    """
    if not HAS_REQUESTS:
        return "Unknown (requests not installed)"
    try:
        resp = requests.get(f"https://api.macvendors.com/{mac}", timeout=3)
        if resp.status_code == 200:
            return resp.text
        return "Unknown"
    except requests.RequestException:
        return "Unknown (offline)"


# --------------------------------------------------------------------------
# 3. PORT SCANNING + SERVICE DETECTION
# --------------------------------------------------------------------------
def grab_banner(sock):
    """Try to read a service banner from an open socket."""
    try:
        sock.settimeout(1)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner if banner else None
    except Exception:
        return None


def scan_port(ip, port, timeout=0.5):
    """Attempt a TCP connect to a single port. Returns dict if open, else None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "unknown")
                banner = grab_banner(sock)
                return {"port": port, "service": service, "banner": banner}
    except Exception:
        pass
    return None


def scan_host(ip, port_range=(1, 1024), max_threads=200):
    """Threaded port scan of a single host across a port range."""
    start, end = port_range
    open_ports = []

    print(f"[*] Scanning {ip} (ports {start}-{end}) ...")
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {
            executor.submit(scan_port, ip, port): port
            for port in range(start, end + 1)
        }
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])
    return open_ports


# --------------------------------------------------------------------------
# HELPERS
# --------------------------------------------------------------------------
def parse_port_range(port_str):
    """Parse '1-1024' or '80' into a (start, end) tuple."""
    if "-" in port_str:
        start, end = port_str.split("-")
        return int(start), int(end)
    port = int(port_str)
    return port, port


def print_hosts(hosts):
    print(f"\n{'IP Address':<18}{'MAC Address':<20}{'Vendor'}")
    print("-" * 60)
    for h in hosts:
        vendor = get_vendor(h["mac"]) if HAS_REQUESTS else "N/A"
        print(f"{h['ip']:<18}{h['mac']:<20}{vendor}")
        time.sleep(0.3)  # be polite to the free vendor API


def print_open_ports(ip, ports):
    if not ports:
        print(f"    No open ports found on {ip}")
        return
    print(f"\n    Open ports on {ip}:")
    print(f"    {'PORT':<8}{'SERVICE':<12}{'BANNER'}")
    for p in ports:
        banner = p["banner"] if p["banner"] else "-"
        print(f"    {p['port']:<8}{p['service']:<12}{banner}")


# --------------------------------------------------------------------------
# MAIN
# --------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Python Network Scanner")
    parser.add_argument("--discover", metavar="CIDR",
                         help="Discover live hosts, e.g. 192.168.1.0/24")
    parser.add_argument("--target", metavar="IP",
                         help="Single target IP to port scan")
    parser.add_argument("--ports", metavar="RANGE", default="1-1024",
                         help="Port range for --target, e.g. 1-1000 (default 1-1024)")
    parser.add_argument("--scan-ports", metavar="RANGE",
                         help="Also port scan every host found by --discover")
    args = parser.parse_args()

    if not args.discover and not args.target:
        parser.print_help()
        sys.exit(1)

    # Mode 1: Host discovery (optionally + port scan every host)
    if args.discover:
        hosts = discover_hosts(args.discover)
        if not hosts:
            print("[!] No hosts found. Try running with sudo/admin privileges.")
            return

        print(f"[+] Found {len(hosts)} live host(s).")
        print_hosts(hosts)

        if args.scan_ports:
            port_range = parse_port_range(args.scan_ports)
            for h in hosts:
                open_ports = scan_host(h["ip"], port_range)
                print_open_ports(h["ip"], open_ports)

    # Mode 2: Direct target port scan
    if args.target:
        port_range = parse_port_range(args.ports)
        open_ports = scan_host(args.target, port_range)
        print_open_ports(args.target, open_ports)


if __name__ == "__main__":
    main()
